//! wsa-dns: the DNS filter.
//!
//! DNS answers crossing the bridge are queued to this program by the firewall (nftables `queue ... bypass`,
//! so if this program is not running, answers simply pass: fail-open). Each answer is checked against the
//! client's policy and, when needed, rewritten (block page / SafeSearch / ECH stripped). Every lookup is
//! logged as one JSON line - the raw material of the activity timeline.

mod dnsrw;
mod lists;
mod packet;
mod policy;

use dnsrw::{Action, SafeTargets};
use policy::{Config, Policy, Verdict};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, LineWriter, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "/etc/wsa/filter.toml";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load(path: &Path) -> Result<(Config, Policy), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg = Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let policy = cfg.build(&mut |m| eprintln!("wsa-dns: {m}"));
    Ok((cfg, policy))
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    if args.first().map(String::as_str) == Some("--config") && args.len() >= 2 {
        path = PathBuf::from(args.remove(1));
        args.remove(0);
    }
    let (cfg, policy) = match load(&path) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("wsa-dns: {e}");
            return ExitCode::FAILURE;
        }
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => run(path, cfg, policy),
        ["check"] => {
            println!(
                "config OK: {} groups, {} listed domains",
                policy.groups.len(),
                policy.lists.len()
            );
            ExitCode::SUCCESS
        }
        ["why", ip, name] => match ip.parse::<IpAddr>() {
            Ok(ip) => {
                println!("{}", why(&policy, ip, name));
                ExitCode::SUCCESS
            }
            Err(_) => ExitCode::from(2),
        },
        _ => {
            eprintln!("usage: wsa-dns [--config FILE] [check | why CLIENT-IP NAME]");
            ExitCode::from(2)
        }
    }
}

/// JSON answer to "would NAME be blocked for CLIENT, and why?" (used by the block page).
fn why(policy: &Policy, ip: IpAddr, name: &str) -> String {
    let Some(g) = policy.group_for(ip) else {
        return serde_json::json!({"blocked": false, "group": null}).to_string();
    };
    let (blocked, category) = match policy.decide(g, name) {
        Verdict::Block { category } => (true, Some(category)),
        _ => (false, None),
    };
    serde_json::json!({"blocked": blocked, "category": category, "group": g.name, "name": name})
        .to_string()
}

fn spawn_safe_resolver(safe: Arc<RwLock<SafeTargets>>) {
    std::thread::spawn(move || {
        loop {
            let mut fresh = SafeTargets::default();
            for t in dnsrw::SAFE_TARGETS {
                if let Ok(addrs) = (t, 443).to_socket_addrs() {
                    let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                    if !ips.is_empty() {
                        fresh.0.insert(t.to_string(), ips);
                    }
                }
            }
            if let Ok(mut s) = safe.write() {
                // keep old addresses for targets that failed to resolve this round
                for (k, v) in fresh.0 {
                    s.0.insert(k, v);
                }
            }
            std::thread::sleep(Duration::from_secs(600));
        }
    });
}

fn spawn_socket(path: PathBuf, policy: Arc<RwLock<Policy>>) {
    let _ = fs::remove_file(&path);
    if let Some(d) = path.parent() {
        let _ = fs::create_dir_all(d);
    }
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("wsa-dns: socket {}: {e}", path.display());
            return;
        }
    };
    // anyone local may ask "why is X blocked" (the block page runs unprivileged)
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o666));
    }
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let policy = Arc::clone(&policy);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut line = String::new();
                if BufReader::new(&stream).read_line(&mut line).is_err() {
                    return;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                let reply = match (parts.as_slice(), policy.read()) {
                    (["why", ip, name], Ok(p)) => match ip.parse() {
                        Ok(ip) => why(&p, ip, name),
                        Err(_) => r#"{"error":"bad address"}"#.into(),
                    },
                    _ => r#"{"error":"usage: why CLIENT-IP NAME"}"#.into(),
                };
                let _ = (&stream).write_all(format!("{reply}\n").as_bytes());
            });
        }
    });
}

fn spawn_heartbeat(path: PathBuf, last_loop: Arc<AtomicU64>) {
    if let Some(d) = path.parent() {
        let _ = fs::create_dir_all(d);
    }
    std::thread::spawn(move || {
        loop {
            // only while the packet loop is really turning (it wakes at least every second)
            if now_secs().saturating_sub(last_loop.load(Ordering::Relaxed)) <= 5 {
                let _ = fs::write(&path, now_secs().to_string());
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

fn open_log(path: &Path) -> Option<LineWriter<fs::File>> {
    if let Some(d) = path.parent() {
        let _ = fs::create_dir_all(d);
    }
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(f) => Some(LineWriter::new(f)),
        Err(e) => {
            eprintln!(
                "wsa-dns: log {}: {e} (continuing without a log)",
                path.display()
            );
            None
        }
    }
}

fn run(path: PathBuf, cfg: Config, policy: Policy) -> ExitCode {
    let policy = Arc::new(RwLock::new(policy));
    let safe = Arc::new(RwLock::new(SafeTargets::default()));
    let reload = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let last_loop = Arc::new(AtomicU64::new(now_secs()));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload));
    for s in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        let _ = signal_hook::flag::register(s, Arc::clone(&stop));
    }

    let mut queue = match nfq::Queue::open() {
        Ok(q) => q,
        Err(e) => {
            eprintln!("wsa-dns: cannot open the packet queue (are we root?): {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = queue.bind(cfg.queue) {
        eprintln!("wsa-dns: cannot bind queue {}: {e}", cfg.queue);
        return ExitCode::FAILURE;
    }
    // if we fall behind, the kernel lets packets through instead of dropping them
    let _ = queue.set_fail_open(cfg.queue, true);
    queue.set_nonblocking(true);

    spawn_safe_resolver(Arc::clone(&safe));
    spawn_socket(cfg.socket.clone(), Arc::clone(&policy));
    spawn_heartbeat(cfg.heartbeat_file.clone(), Arc::clone(&last_loop));
    let mut log = open_log(&cfg.log_file);
    eprintln!("wsa-dns: filtering DNS answers on queue {}", cfg.queue);

    while !stop.load(Ordering::Relaxed) {
        last_loop.store(now_secs(), Ordering::Relaxed);
        if reload.swap(false, Ordering::Relaxed) {
            match load(&path) {
                Ok((_, p)) => {
                    if let Ok(mut w) = policy.write() {
                        *w = p;
                    }
                    log = open_log(&cfg.log_file); // also reopens after log rotation
                    eprintln!("wsa-dns: config reloaded");
                }
                Err(e) => eprintln!("wsa-dns: reload failed, keeping the old config: {e}"),
            }
        }
        let mut pfd = libc::pollfd {
            fd: queue.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the duration of the call.
        if unsafe { libc::poll(&mut pfd, 1, 1000) } <= 0 {
            continue;
        }
        loop {
            let mut msg = match queue.recv() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("wsa-dns: queue error: {e}");
                    break;
                }
            };
            let new = handle(msg.get_payload(), &policy, &safe, log.as_mut());
            if let Some(bytes) = new {
                msg.set_payload(bytes);
            }
            msg.set_verdict(nfq::Verdict::Accept);
            if let Err(e) = queue.verdict(msg) {
                eprintln!("wsa-dns: verdict failed: {e}");
            }
        }
    }
    eprintln!("wsa-dns: stopping");
    ExitCode::SUCCESS
}

/// Check one queued packet; Some(new packet) when it must be changed. Never drops anything.
fn handle(
    pkt: &[u8],
    policy: &RwLock<Policy>,
    safe: &RwLock<SafeTargets>,
    log: Option<&mut LineWriter<fs::File>>,
) -> Option<Vec<u8>> {
    let udp = packet::parse(pkt)?;
    if udp.src_port != 53 {
        return None;
    }
    let p = policy.read().ok()?;
    let s = safe.read().ok()?;
    let out = dnsrw::process(udp.payload, udp.dst, &p, &s)?;
    if let Some(log) = log {
        let (action, category) = match &out.action {
            Action::Pass => ("pass", None),
            Action::Block { category } => ("block", Some(category.as_str())),
            Action::SafeSearch => ("safesearch", None),
            Action::EchStripped => ("ech-stripped", None),
            Action::Canary => ("canary", None),
        };
        let line = serde_json::json!({
            "t": now_secs(), "client": udp.dst.to_string(), "server": udp.src.to_string(),
            "group": out.group, "name": out.qname, "type": out.qtype,
            "action": action, "category": category, "answers": out.answers,
        });
        let _ = writeln!(log, "{line}");
    }
    out.rewritten.map(|b| udp.with_payload(&b))
}
