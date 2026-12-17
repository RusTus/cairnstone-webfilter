//! wsa-dns: the DNS and connection filter.
//!
//! The firewall queues two kinds of packets crossing the bridge to this program (nftables `queue ... bypass`,
//! so if this program is not running, everything simply passes: fail-open):
//! - DNS answers (queue 0): checked against the client's policy and, when needed, rewritten (block page /
//!   SafeSearch / ECH stripped). Every lookup is logged as one JSON line.
//! - The first packets of HTTPS / QUIC / DNS-over-TLS connections (queue 1): the site name in the TLS
//!   handshake is checked against the same policy; blocked connections are dropped and the client gets a
//!   TCP reset. Every connection is logged. Together: the raw material of the activity timeline.

mod apps;
mod awayfilter;
mod blockhttps;
mod conntrack;
mod divert;
mod dnsrw;
mod dnsserver;
mod downloads;
mod fdwatch;
mod flows;
mod h2proxy;
mod inbound;
mod inspect;
mod limits;
mod lists;
mod packet;
mod policy;
mod proxy;
mod quic;
mod scan;
mod schedule;
mod tls;
mod watch;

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
use std::sync::mpsc::Receiver;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Packet mark for "block this connection": the firewall re-checks the packet, marks the connection and
/// drops it and everything after it.
const BLOCK_MARK: u32 = 0x5753;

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

/// The LAN-side bridge port's name (None: no bridge set up). With two pairs this is the first pair's.
fn lan_name(cfg: &Config) -> Option<String> {
    lan_names(cfg).into_iter().next()
}

/// Every LAN-side bridge port: the first pair's, and a second pair's (a 4-port bypass card) if set up.
fn lan_names(cfg: &Config) -> Vec<String> {
    match &cfg.lan_port {
        Some(n) => vec![n.clone()],
        None => fs::read_to_string("/etc/wsa/bridge")
            .map(|t| bridge_lans(&t))
            .unwrap_or_default(),
    }
}

/// The lan= and lan2= ports named in /etc/wsa/bridge.
fn bridge_lans(text: &str) -> Vec<String> {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
            .filter(|v| !v.is_empty())
    };
    [get("lan="), get("lan2=")].into_iter().flatten().collect()
}

/// Interface indexes of the LAN-side bridge ports (empty: unknown, check connections from both sides).
fn lan_ifindexes(cfg: &Config) -> Vec<u32> {
    let mut out = vec![];
    for name in lan_names(cfg) {
        let Ok(c) = std::ffi::CString::new(name.clone()) else {
            continue;
        };
        // SAFETY: a valid NUL-terminated string.
        let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if i == 0 {
            eprintln!("wsa-dns: LAN port {name} not found");
        } else {
            out.push(i);
        }
    }
    if out.is_empty() {
        eprintln!("wsa-dns: no LAN port known; checking connections from both sides");
    }
    out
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
                policy.limits.load(&cfg.limits_file);
                println!("{}", why(&policy, ip, name));
                ExitCode::SUCCESS
            }
            Err(_) => ExitCode::from(2),
        },
        ["explain", ip, name] => match ip.parse::<IpAddr>() {
            Ok(ip) => {
                policy.assign.load(&cfg.assign_file);
                policy.limits.load(&cfg.limits_file);
                println!("{}", policy.explain(ip, name));
                ExitCode::SUCCESS
            }
            Err(_) => ExitCode::from(2),
        },
        ["away-filter", out] => match awayfilter::for_policy(&policy) {
            Ok(f) => {
                let bytes = f.to_bytes();
                let tmp = format!("{out}.tmp");
                match fs::write(&tmp, &bytes).and_then(|_| fs::rename(&tmp, out)) {
                    Ok(()) => {
                        println!(
                            "{}",
                            serde_json::json!({"names": f.names, "bytes": bytes.len(),
                                "categories": f.categories})
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("wsa-dns: {out}: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(e) => {
                eprintln!("wsa-dns: {e}");
                ExitCode::FAILURE
            }
        },
        ["explain-all", name] => {
            println!("{}", policy.explain_all(name));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "usage: wsa-dns [--config FILE] [check | why | explain CLIENT-IP NAME | explain-all NAME | away-filter FILE]"
            );
            ExitCode::from(2)
        }
    }
}

/// JSON answer to "would NAME be blocked for CLIENT, and why?" (used by the block page).
fn why(policy: &Policy, ip: IpAddr, name: &str) -> String {
    let Some(g) = policy.group_for(ip) else {
        return serde_json::json!({"blocked": false, "group": null}).to_string();
    };
    let (blocked, warn, category) = match policy.decide_for(g, ip, name) {
        Verdict::Block { category } => (true, false, Some(category)),
        Verdict::Warn { category } => (true, true, Some(category)),
        _ => (false, false, None),
    };
    // what matched, for the block page: the list entry ("casino.example") and the step that stopped it
    let (mut entry, mut step) = (None, None);
    if blocked {
        let ex = policy.explain(ip, name);
        if let Some(s) = ex["steps"]
            .as_array()
            .and_then(|a| a.iter().find(|s| s["result"] == "stop"))
        {
            entry = s["entry"].as_str().map(str::to_string);
            step = s["step"].as_str().map(str::to_string);
        }
    }
    serde_json::json!({"blocked": blocked, "warn": warn, "category": category, "group": g.name,
        "name": name, "audit": policy.audit_for(g), "minutes": policy.warn_secs / 60, "entry": entry, "step": step,
        "from": if blocked { policy.redirects.came_from(ip, name) } else { None }})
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

/// The warning page's Continue: open NAME for CLIENT for a while, and log it ("continue").
fn continue_to(policy: &Policy, ip: IpAddr, name: &str, log_file: &Path) -> String {
    let Some(g) = policy.group_for(ip) else {
        return r#"{"ok":false}"#.into();
    };
    let Verdict::Warn { category } = policy.decide_for(g, ip, name) else {
        return r#"{"ok":false}"#.into();
    };
    policy.passes.grant(ip, name, policy.warn_secs);
    let line = serde_json::json!({
        "t": now_secs(), "client": ip.to_string(), "server": null, "group": g.name, "name": name,
        "type": "continue", "action": "continue", "category": category, "answers": [],
    });
    if let Ok(mut f) = fs::OpenOptions::new().append(true).open(log_file) {
        let _ = writeln!(f, "{line}");
    }
    serde_json::json!({"ok": true, "minutes": policy.warn_secs / 60}).to_string()
}

fn spawn_socket(path: PathBuf, policy: Arc<RwLock<Policy>>, log_file: PathBuf) {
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
            let log_file = log_file.clone();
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
                    (["explain", ip, name], Ok(p)) => match ip.parse() {
                        Ok(ip) => p.explain(ip, name).to_string(),
                        Err(_) => r#"{"error":"bad address"}"#.into(),
                    },
                    (["explain-all", name], Ok(p)) => p.explain_all(name).to_string(),
                    (["redirects", name], Ok(p)) => {
                        serde_json::json!({"name": name, "to": p.redirects.targets(name)})
                            .to_string()
                    }
                    (["needs", name], Ok(p)) => {
                        let parts: Vec<_> = p
                            .redirects
                            .parts(name)
                            .into_iter()
                            .map(|(h, t, n, b)| {
                                serde_json::json!({"host": h, "last": t, "count": n, "blocked": b})
                            })
                            .collect();
                        serde_json::json!({"name": name, "parts": parts}).to_string()
                    }
                    (["continue", ip, name], Ok(p)) => match ip.parse() {
                        Ok(ip) => continue_to(&p, ip, name, &log_file),
                        Err(_) => r#"{"error":"bad address"}"#.into(),
                    },
                    _ => r#"{"error":"usage: why|explain|continue CLIENT-IP NAME"}"#.into(),
                };
                let _ = (&stream).write_all(format!("{reply}\n").as_bytes());
            });
        }
    });
}

/// Re-read the AD group assignments whenever the web UI rewrites them.
fn spawn_assign(path: PathBuf, assign: policy::Assign) {
    spawn_reread(path, move |f| assign.load(f));
}

/// Call `load` now and whenever the file changes (checked every 5 seconds).
fn spawn_reread(path: PathBuf, load: impl Fn(&std::path::Path) + Send + 'static) {
    std::thread::spawn(move || {
        let mut seen = None;
        loop {
            let m = fs::metadata(&path).and_then(|m| m.modified()).ok();
            if m != seen {
                seen = m;
                load(&path);
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

type Loaded = (Result<(Config, Policy), String>, Duration);

/// Read the config and its lists on a side thread; the result comes back on the channel.
fn spawn_load(path: PathBuf) -> Receiver<Loaded> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let r = load(&path);
        let _ = tx.send((r, started.elapsed()));
    });
    rx
}

/// Put a newly read policy in place, keeping what lives between reloads. The lock is held only for the swap; the
/// old policy (its lists can be millions of names) is freed on a side thread.
fn swap_policy(policy: &RwLock<Policy>, mut p: Policy) {
    let old = match policy.write() {
        Ok(mut w) => {
            p.passes = w.passes.clone(); // Continue choices survive a reload
            p.redirects = w.redirects.clone();
            p.assign = w.assign.clone();
            p.limits = w.limits.clone();
            p.protected_ips = w.protected_ips.clone();
            p.except_ips = w.except_ips.clone();
            std::mem::replace(&mut *w, p)
        }
        Err(_) => return,
    };
    std::thread::spawn(move || drop(old));
}

/// Packets handled before the main loop goes round again (reload, saving, the alive mark).
const BATCH: usize = 4096;

fn spawn_heartbeat(path: PathBuf, last_loop: Arc<AtomicU64>) {
    if let Some(d) = path.parent() {
        let _ = fs::create_dir_all(d);
    }
    std::thread::spawn(move || {
        loop {
            // only while the packet loop is really turning (it wakes at least every second)
            if now_secs().saturating_sub(last_loop.load(Ordering::Relaxed)) <= 5
                && let Err(e) = fs::write(&path, now_secs().to_string())
            {
                fdwatch::note(&e);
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

    let limit = fdwatch::raise_limit();
    if limit < 4096 {
        eprintln!(
            "wsa-dns: only {limit} open files allowed (LimitNOFILE); busy networks need more"
        );
    }
    fdwatch::spawn();
    let mut queue = match nfq::Queue::open() {
        Ok(q) => q,
        Err(e) => {
            eprintln!("wsa-dns: cannot open the packet queue (are we root?): {e}");
            return ExitCode::FAILURE;
        }
    };
    for q in [cfg.queue, cfg.flow_queue] {
        if let Err(e) = queue.bind(q) {
            eprintln!("wsa-dns: cannot bind queue {q}: {e}");
            return ExitCode::FAILURE;
        }
        // if we fall behind, the kernel lets packets through instead of dropping them
        let _ = queue.set_fail_open(q, true);
    }
    queue.set_nonblocking(true);
    let resets = ResetSender::open();
    let mut lan = lan_ifindexes(&cfg);
    let mut flows = flows::Flows::default();
    let log_generation = Arc::new(AtomicU64::new(0));
    let open: conntrack::OpenFlows = Default::default();
    if spawn_usage(
        Arc::clone(&open),
        cfg.flow_log_file.clone(),
        Arc::clone(&log_generation),
    ) {
        flows.open = Some(open);
    } else {
        eprintln!(
            "wsa-dns: no conntrack events (nf_conntrack_netlink); bytes per connection not logged"
        );
    }

    spawn_safe_resolver(Arc::clone(&safe));
    spawn_socket(
        cfg.socket.clone(),
        Arc::clone(&policy),
        cfg.log_file.clone(),
    );
    spawn_heartbeat(cfg.heartbeat_file.clone(), Arc::clone(&last_loop));
    // proxy mode (off until Settings, Proxy turns it on)
    let mut sh = proxy::Shared::new(
        Arc::clone(&policy),
        cfg.flow_log_file.clone(),
        Arc::clone(&log_generation),
    );
    sh.inspect_conf = cfg.inspect_file.clone();
    let shared = Arc::new(sh);
    proxy::spawn(cfg.proxy_file.clone(), Arc::clone(&shared));
    // HTTPS to the box's own address (blocked names): the block page with the inspection CA for inspected groups
    blockhttps::spawn(Arc::clone(&shared));
    // DNS server mode (off until Settings, Network turns it on): answers checked like those crossing the bridge
    {
        let (policy, safe, path, generation) = (
            Arc::clone(&policy),
            Arc::clone(&safe),
            cfg.log_file.clone(),
            Arc::clone(&log_generation),
        );
        let log = std::sync::Mutex::new((open_log(&path), generation.load(Ordering::Relaxed)));
        let check: Arc<dnsserver::Check> =
            Arc::new(move |answer: &[u8], client: IpAddr, server: IpAddr| {
                let mut l = log.lock().ok()?;
                let g = generation.load(Ordering::Relaxed);
                if l.1 != g {
                    *l = (open_log(&path), g); // reload or log rotation: reopen
                }
                check_answer(
                    answer,
                    client,
                    server,
                    &policy,
                    &safe,
                    l.0.as_mut(),
                    false,
                    false,
                )
            });
        dnsserver::spawn(cfg.dns_server_file.clone(), dnsserver::STATUS.into(), check);
    }
    // Watch only (off until Settings, Network turns it on): copies from a mirror port, checked and logged only
    {
        let (policy, safe, generation) = (
            Arc::clone(&policy),
            Arc::clone(&safe),
            Arc::clone(&log_generation),
        );
        let (dns_path, flow_path) = (cfg.log_file.clone(), cfg.flow_log_file.clone());
        let mut seen = generation.load(Ordering::Relaxed);
        let (mut dns_log, mut flow_log) = (open_log(&dns_path), open_log(&flow_path));
        let mut wflows = flows::Flows::default();
        watch::spawn(cfg.watch_file.clone(), move |ip, kind| {
            let g = generation.load(Ordering::Relaxed);
            if g != seen {
                seen = g;
                (dns_log, flow_log) = (open_log(&dns_path), open_log(&flow_path));
            }
            match kind {
                watch::Kind::DnsAnswer => {
                    if let Some(u) = packet::parse(ip) {
                        check_answer(
                            u.payload,
                            u.dst,
                            u.src,
                            &policy,
                            &safe,
                            dns_log.as_mut(),
                            true,
                            false,
                        );
                    }
                }
                watch::Kind::Outbound => {
                    let Ok(p) = policy.read() else { return };
                    let now = Instant::now();
                    let event = if let Some(seg) = packet::parse_tcp(ip) {
                        wflows.tcp(&seg, &p, now).1
                    } else if let Some(udp) = packet::parse(ip) {
                        if udp.dst_port == 443 {
                            wflows.quic(&udp, &p, now).1
                        } else {
                            wflows.udp(&udp, &p, now).1
                        }
                    } else {
                        None
                    };
                    if let (Some(log), Some(e)) = (flow_log.as_mut(), event) {
                        let line = serde_json::json!({
                            "t": now_secs(), "client": e.client.to_string(), "server": e.server.to_string(),
                            "port": e.port, "proto": e.proto, "sni": e.sni, "alpn": e.alpn, "ech": e.ech,
                            "group": e.group, "action": watched(e.action), "category": e.category, "app": e.app,
                            "how": e.how, "watch": true,
                        });
                        let _ = writeln!(log, "{line}");
                    }
                }
                watch::Kind::Other => {}
            }
        });
    }
    // HTTPS inspection on the bridge (off until Settings turns it on)
    divert::teardown();
    let divert = divert::spawn(Arc::clone(&shared), lan_name(&cfg));
    if let Ok(p) = policy.read() {
        spawn_assign(cfg.assign_file.clone(), p.assign.clone());
        let limits = p.limits.clone();
        spawn_reread(cfg.limits_file.clone(), move |f| limits.load(f));
    }
    let mut log = open_log(&cfg.log_file);
    let mut flow_log = open_log(&cfg.flow_log_file);
    let mut inbound = inbound::Inbound::default();
    let mut inbound_saved = Instant::now();
    eprintln!(
        "wsa-dns: DNS answers on queue {}, connections on queue {}",
        cfg.queue, cfg.flow_queue
    );

    let mut loading: Option<Receiver<Loaded>> = None;
    while !stop.load(Ordering::Relaxed) {
        last_loop.store(now_secs(), Ordering::Relaxed);
        if inbound_saved.elapsed() >= Duration::from_secs(60) {
            inbound.save(&cfg.inbound_file);
            inbound_saved = Instant::now();
        }
        // Reload: the lists (millions of names) are read on a side thread, so lookups and new connections never wait
        // for them (they used to: a pause of seconds at each policy change, list download and log rotation).
        if loading.is_none() && reload.swap(false, Ordering::Relaxed) {
            loading = Some(spawn_load(path.clone()));
        }
        if let Some(rx) = &loading {
            match rx.try_recv() {
                Ok((Ok((c, p)), took)) => {
                    loading = None;
                    swap_policy(&policy, p);
                    lan = lan_ifindexes(&c);
                    log = open_log(&cfg.log_file); // also reopens after log rotation
                    flow_log = open_log(&cfg.flow_log_file);
                    log_generation.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "wsa-dns: config reloaded (read in {:.1} s)",
                        took.as_secs_f64()
                    );
                }
                Ok((Err(e), _)) => {
                    loading = None;
                    eprintln!("wsa-dns: reload failed, keeping the old config: {e}");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    loading = None;
                    eprintln!("wsa-dns: reload failed, keeping the old config");
                }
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
        // Drain what is queued, but in bounded batches: the loop must keep showing it is alive while busy. (It used
        // to mark itself alive only between batches, and a queue that never emptied at busy times looked like a
        // stall: the guard switched the relays to bypass and back, a link drop each time.)
        for _ in 0..BATCH {
            last_loop.store(now_secs(), Ordering::Relaxed);
            let mut msg = match queue.recv() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("wsa-dns: queue error: {e}");
                    break;
                }
            };
            if msg.get_queue_num() == cfg.flow_queue {
                // only connections started from the LAN side (not visitors to your own servers)
                let from_lan = lan.is_empty() || lan.contains(&msg.get_physindev());
                // ...those are let through, and counted: what is open to the internet
                if !from_lan {
                    inbound.packet(msg.get_payload(), now_secs());
                }
                // web on port 80 is queued for the count above only (its names are checked through DNS)
                let web80 = packet::parse_tcp(msg.get_payload()).is_some_and(|s| s.dst_port == 80);
                // a device to inspect on the bridge: its first connection waits for the firewall to divert it
                if from_lan
                    && divert.on.load(Ordering::Relaxed)
                    && let Some(seg) = packet::parse_tcp(msg.get_payload())
                    && seg.syn
                    && seg.dst_port == 443
                    && divert.syn(seg.src, &shared)
                {
                    msg.set_verdict(nfq::Verdict::Drop);
                    if let Err(e) = queue.verdict(msg) {
                        eprintln!("wsa-dns: verdict failed: {e}");
                    }
                    continue;
                }
                let block = from_lan
                    && !web80
                    && handle_flow(
                        &msg,
                        &policy,
                        &mut flows,
                        flow_log.as_mut(),
                        resets.as_ref(),
                    );
                if block {
                    msg.set_nfmark(BLOCK_MARK);
                    msg.set_verdict(nfq::Verdict::Repeat);
                } else {
                    msg.set_verdict(nfq::Verdict::Accept);
                }
            } else {
                let new = handle(msg.get_payload(), &policy, &safe, log.as_mut());
                if let Some(bytes) = new {
                    msg.set_payload(bytes);
                }
                msg.set_verdict(nfq::Verdict::Accept);
            }
            if let Err(e) = queue.verdict(msg) {
                eprintln!("wsa-dns: verdict failed: {e}");
            }
        }
    }
    divert::teardown();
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
    check_answer(
        udp.payload,
        udp.dst,
        udp.src,
        policy,
        safe,
        log,
        false,
        divert::running(),
    )
    .map(|b| udp.with_payload(&b))
}

/// Watch only blocks nothing: what would be blocked or warned is logged as "audit" (Would block).
fn watched(action: &'static str) -> &'static str {
    match action {
        "block" | "warn" => "audit",
        a => a,
    }
}

/// Check one DNS answer for the device it is going to (crossing the bridge, or from DNS server mode); Some(new
/// answer) when it must be changed. Logged. `warn_inline`: see `dnsrw::process_inline` (answers crossing the
/// bridge while inspection on the bridge runs).
#[allow(clippy::too_many_arguments)]
fn check_answer(
    payload: &[u8],
    client: IpAddr,
    server: IpAddr,
    policy: &RwLock<Policy>,
    safe: &RwLock<SafeTargets>,
    log: Option<&mut LineWriter<fs::File>>,
    watch: bool,
    warn_inline: bool,
) -> Option<Vec<u8>> {
    // this box's own lookups (through a DNS server across its own bridge): never changed
    if proxy::is_own(client) {
        return None;
    }
    let p = policy.read().ok()?;
    let s = safe.read().ok()?;
    let out = dnsrw::process_inline(payload, client, &p, &s, warn_inline)?;
    let app = p.apps.by_name(&out.qname);
    // addresses of protected apps (Teams, Zoom...): never stopped by another app's greeting or port rule
    if let Some(a) = app.filter(|a| p.apps.is_protected(a)) {
        for ip in out.answers.iter().filter_map(|x| x.parse::<IpAddr>().ok()) {
            p.protected_ips.add(ip, a);
        }
    }
    // addresses of names a group excepted from an app rule (its own IT company's server)
    if let Some(g) = p.groups.iter().find(|g| g.name == out.group) {
        for a in g.app_except.apps_for_name(&out.qname) {
            for ip in out.answers.iter().filter_map(|x| x.parse::<IpAddr>().ok()) {
                p.except_ips.add(ip, &g.name, a);
            }
        }
    }
    if let Some(log) = log {
        let (action, category) = match &out.action {
            Action::Pass => ("pass", None),
            Action::Block { category } => ("block", Some(category.as_str())),
            Action::Audit { category } => ("audit", Some(category.as_str())),
            Action::Warn { category } => ("warn", Some(category.as_str())),
            Action::Passed { category } => ("pass", Some(category.as_str())),
            Action::Monitor { category } => ("monitor", Some(category.as_str())),
            Action::SafeSearch => ("safesearch", None),
            Action::EchStripped => ("ech-stripped", None),
            Action::Canary => ("canary", None),
            Action::Through => ("through", None),
        };
        let action = if watch { watched(action) } else { action };
        let line = serde_json::json!({
            "t": now_secs(), "client": client.to_string(), "server": server.to_string(),
            "group": out.group, "name": out.qname, "type": out.qtype,
            "action": action, "category": category, "answers": out.answers, "app": app,
        });
        let _ = writeln!(log, "{line}");
    }
    out.rewritten
}

/// Log bytes and duration of allowed connections when they end. The listener has its own handle on the
/// connection log, reopened when `generation` changes (reload / log rotation).
fn spawn_usage(open: conntrack::OpenFlows, path: PathBuf, generation: Arc<AtomicU64>) -> bool {
    let mut log = open_log(&path);
    let mut seen = generation.load(Ordering::Relaxed);
    conntrack::listen(move |e| {
        let Some(f) = open.lock().ok().and_then(|mut m| {
            (m.get(&e.key)?.proto == e.proto)
                .then(|| m.remove(&e.key))
                .flatten()
        }) else {
            return;
        };
        let g = generation.load(Ordering::Relaxed);
        if g != seen {
            seen = g;
            log = open_log(&path);
        }
        if let Some(log) = log.as_mut() {
            let line = serde_json::json!({
                "t": now_secs(), "client": e.key.0.to_string(), "server": e.key.2.to_string(),
                "port": e.key.3, "proto": if f.proto == 17 { "quic" } else { "tls" }, "sni": f.sni, "group": f.group, "action": "end",
                "bytes_up": e.bytes_orig, "bytes_down": e.bytes_reply,
                "secs": f.started.elapsed().as_secs(),
            });
            let _ = writeln!(log, "{line}");
        }
    })
}

/// Check one queued connection packet (client to server); true: block the connection.
fn handle_flow(
    msg: &nfq::Message,
    policy: &RwLock<Policy>,
    flows: &mut flows::Flows,
    log: Option<&mut LineWriter<fs::File>>,
    resets: Option<&ResetSender>,
) -> bool {
    let Ok(p) = policy.read() else {
        return false;
    };
    let pkt = msg.get_payload();
    let now = Instant::now();
    // this box's own connections crossing its own bridge (its management port on the LAN): never filtered
    if packet::parse_tcp(pkt)
        .map(|s| s.src)
        .or(packet::parse(pkt).map(|u| u.src))
        .is_some_and(proxy::is_own)
    {
        return false;
    }
    let (decision, event, seg) = if let Some(seg) = packet::parse_tcp(pkt) {
        let (d, e) = flows.tcp(&seg, &p, now);
        (d, e, Some(seg))
    } else if let Some(udp) = packet::parse(pkt) {
        let (d, e) = if udp.dst_port == 443 {
            flows.quic(&udp, &p, now)
        } else {
            flows.udp(&udp, &p, now)
        };
        (d, e, None)
    } else {
        return false;
    };
    if let (Some(log), Some(e)) = (log, event) {
        let line = serde_json::json!({
            "t": now_secs(), "client": e.client.to_string(), "server": e.server.to_string(),
            "port": e.port, "proto": e.proto, "sni": e.sni, "alpn": e.alpn, "ech": e.ech,
            "group": e.group, "action": e.action, "category": e.category, "app": e.app, "how": e.how,
        });
        let _ = writeln!(log, "{line}");
    }
    match decision {
        flows::Decision::Accept => false,
        flows::Decision::Block { reset } => {
            if let (true, Some(seg), Some(r)) = (reset, seg, resets) {
                let port = match msg.get_physindev() {
                    0 => msg.get_indev(),
                    i => i,
                };
                if let Some(mac) = msg.get_hw_addr() {
                    r.send(port, mac, &packet::tcp_reset_reply(&seg));
                }
            }
            true
        }
    }
}

/// Sends TCP resets straight out of the bridge port the client is on (the bridge has no IP address, so
/// the normal network stack cannot).
struct ResetSender {
    fd: std::os::fd::OwnedFd,
}

impl ResetSender {
    fn open() -> Option<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: plain socket(2); the result is checked before use and owned from then on.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            eprintln!(
                "wsa-dns: no raw socket for resets ({}); blocked connections will time out instead",
                std::io::Error::last_os_error()
            );
            return None;
        }
        // SAFETY: fd is a fresh, valid descriptor we own.
        Some(Self {
            fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
        })
    }

    fn send(&self, ifindex: u32, dst_mac: &[u8], ip_packet: &[u8]) {
        if ifindex == 0 || dst_mac.len() < 6 || ip_packet.is_empty() {
            return;
        }
        let proto: u16 = if ip_packet[0] >> 4 == 6 {
            0x86dd
        } else {
            0x0800
        };
        // SAFETY: sockaddr_ll is plain data; all-zero is a valid starting value.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto.to_be();
        addr.sll_ifindex = ifindex as i32;
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&dst_mac[..6]);
        // SAFETY: valid fd, buffer and address with their exact lengths.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                ip_packet.as_ptr().cast(),
                ip_packet.len(),
                0,
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if n < 0 {
            eprintln!(
                "wsa-dns: reset not sent: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lan_ports_of_both_pairs() {
        let one = "wan=enp1s0\nlan=enp2s0\nconfirmed=yes\n";
        assert_eq!(super::bridge_lans(one), ["enp2s0"]);
        let two = format!("{one}wan2=enp3s0f2\nlan2=enp3s0f3\nconfirmed2=no\n");
        assert_eq!(super::bridge_lans(&two), ["enp2s0", "enp3s0f3"]);
        assert!(super::bridge_lans("").is_empty());
    }

    #[test]
    fn reload_off_the_packet_thread() {
        use std::time::Duration;
        let dir = std::env::temp_dir().join(format!("wsa-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("filter.toml");
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/filter.default.toml"))
                .unwrap()
                .replace("@BLOCK_IPV4@", "192.0.2.1");
        std::fs::write(&path, text).unwrap();
        // read on a side thread, delivered on the channel
        let rx = super::spawn_load(path.clone());
        let (r, _) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let (_, fresh) = r.unwrap();
        // what lives between reloads is kept by the swap
        let (_, first) = super::load(&path).unwrap();
        let client: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        first.passes.grant(client, "games.example", 600);
        let policy = std::sync::RwLock::new(first);
        super::swap_policy(&policy, fresh);
        assert!(policy.read().unwrap().passes.has(client, "games.example"));
        // a config that does not load: an error, the old policy stays
        let rx = super::spawn_load(dir.join("missing.toml"));
        let (r, _) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(r.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
