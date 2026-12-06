//! DNS server mode (Settings, Network, "How this box is connected"): devices use this box as their DNS server
//! (the network's DHCP server hands it out). Each question is passed on to the upstream DNS servers (the domain
//! controllers or the router) and the answer goes through the same check as answers crossing the bridge
//! (dnsrw), for the device that asked. Off unless CONF says so.
//!
//! CONF (JSON, written by the web interface, read every few seconds): enabled, upstream (addresses), allow (who may
//! ask; private networks by default, so the box never becomes an open resolver for the internet).
//! STATUS (JSON, for the web interface): listening, error, answered, failed, since.

use ipnet::IpNet;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CONF: &str = "/etc/wsa/dnsserver.json";
pub const STATUS: &str = "/run/wsa/dnsserver.json";
/// Questions being answered at once (a small office asks a few dozen a second at most).
const MAX_INFLIGHT: usize = 512;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);

/// Check an answer for a device: (answer, device, upstream server) -> the rewritten answer, or None to pass it.
pub type Check = dyn Fn(&[u8], IpAddr, IpAddr) -> Option<Vec<u8>> + Send + Sync;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerConf {
    pub enabled: bool,
    pub upstream: Vec<IpAddr>,
    pub allow: Vec<IpNet>,
    pub port: u16,
    /// The upstream servers' port (53; another only in tests).
    pub upstream_port: u16,
}

impl Default for ServerConf {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream: Vec::new(),
            allow: [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
                "169.254.0.0/16",
                "127.0.0.0/8",
                "fc00::/7",
                "fe80::/10",
                "::1/128",
            ]
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
            port: 53,
            upstream_port: 53,
        }
    }
}

impl ServerConf {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// The upstream servers to use: never this box itself (that would be a loop).
    fn upstreams(&self, local: &[IpAddr]) -> Vec<IpAddr> {
        self.upstream
            .iter()
            .copied()
            .filter(|a| !a.is_loopback() && !a.is_unspecified() && !local.contains(a))
            .collect()
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        self.allow.iter().any(|n| n.contains(&ip))
    }
}

#[derive(Default)]
struct Counters {
    answered: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
}

struct Running {
    stop: Arc<AtomicBool>,
    port: u16,
}

/// Watch CONF and run the server while it is on.
pub fn spawn(conf_path: PathBuf, status_path: PathBuf, check: Arc<Check>) {
    std::thread::spawn(move || {
        let shared = Arc::new(RwLock::new((ServerConf::default(), Vec::<IpAddr>::new())));
        let counters = Arc::new(Counters::default());
        let inflight = Arc::new(AtomicUsize::new(0));
        let mut running: Option<Running> = None;
        let mut error: Option<String> = None;
        let mut since = 0u64;
        loop {
            let c = ServerConf::load(&conf_path);
            let ups = c.upstreams(&crate::proxy::local_addrs());
            let want = c.enabled && !ups.is_empty();
            let port = c.port;
            if let Ok(mut w) = shared.write() {
                *w = (c.clone(), ups.clone());
            }
            if running.as_ref().is_some_and(|r| !want || r.port != port) {
                if let Some(r) = running.take() {
                    r.stop.store(true, Ordering::Relaxed);
                }
                eprintln!("wsa-dns: DNS server off");
            }
            if want && running.is_none() {
                match start(port, &shared, &counters, &inflight, &check) {
                    Ok(stop) => {
                        eprintln!("wsa-dns: DNS server on port {port}, asking {ups:?}");
                        running = Some(Running { stop, port });
                        error = None;
                        since = now_secs();
                    }
                    Err(e) => {
                        let msg = format!("cannot listen on port {port}: {e}");
                        if error.as_deref() != Some(msg.as_str()) {
                            eprintln!("wsa-dns: DNS server: {msg}");
                        }
                        error = Some(msg);
                    }
                }
            }
            if !want {
                error = (c.enabled && ups.is_empty())
                    .then(|| "no upstream DNS server (other than this box) is set".to_string());
            }
            let st = serde_json::json!({
                "enabled": c.enabled, "listening": running.is_some(), "error": error,
                "since": if running.is_some() { since } else { 0 },
                "answered": counters.answered.load(Ordering::Relaxed),
                "failed": counters.failed.load(Ordering::Relaxed),
                "refused": counters.refused.load(Ordering::Relaxed),
                "t": now_secs(),
            });
            let tmp = status_path.with_extension("tmp");
            // (readable by the web interface: the filter's umask would leave it root-only)
            if std::fs::write(&tmp, st.to_string()).is_ok()
                && std::fs::set_permissions(
                    &tmp,
                    std::os::unix::fs::PermissionsExt::from_mode(0o644),
                )
                .is_ok()
            {
                let _ = std::fs::rename(&tmp, &status_path);
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

/// The settings and the upstream servers to ask.
type Shared = Arc<RwLock<(ServerConf, Vec<IpAddr>)>>;

fn start(
    port: u16,
    shared: &Shared,
    counters: &Arc<Counters>,
    inflight: &Arc<AtomicUsize>,
    check: &Arc<Check>,
) -> std::io::Result<Arc<AtomicBool>> {
    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    let udp = UdpSocket::bind(addr)?;
    let tcp = TcpListener::bind(addr)?;
    udp.set_read_timeout(Some(Duration::from_secs(1)))?;
    tcp.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (stop, shared, counters, inflight, check) = (
            Arc::clone(&stop),
            Arc::clone(shared),
            Arc::clone(counters),
            Arc::clone(inflight),
            Arc::clone(check),
        );
        std::thread::spawn(move || serve_udp(udp, stop, shared, counters, inflight, check));
    }
    {
        let (stop, shared, counters, inflight, check) = (
            Arc::clone(&stop),
            Arc::clone(shared),
            Arc::clone(counters),
            Arc::clone(inflight),
            Arc::clone(check),
        );
        std::thread::spawn(move || serve_tcp(tcp, stop, shared, counters, inflight, check));
    }
    Ok(stop)
}

fn serve_udp(
    sock: UdpSocket,
    stop: Arc<AtomicBool>,
    shared: Shared,
    counters: Arc<Counters>,
    inflight: Arc<AtomicUsize>,
    check: Arc<Check>,
) {
    let sock = Arc::new(sock);
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let (conf, ups) = match shared.read() {
            Ok(g) => g.clone(),
            Err(_) => continue,
        };
        if n < 12 || buf[2] & 0x80 != 0 {
            continue; // too short, or an answer (never answer answers)
        }
        if !conf.allowed(from.ip()) {
            counters.refused.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if inflight.fetch_add(1, Ordering::Relaxed) >= MAX_INFLIGHT {
            inflight.fetch_sub(1, Ordering::Relaxed);
            counters.failed.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let query = buf[..n].to_vec();
        let (sock, counters, inflight, check) = (
            Arc::clone(&sock),
            Arc::clone(&counters),
            Arc::clone(&inflight),
            Arc::clone(&check),
        );
        std::thread::spawn(move || {
            let reply = match ask_udp(&query, &ups, conf.upstream_port) {
                Some((answer, server)) => {
                    counters.answered.fetch_add(1, Ordering::Relaxed);
                    check(&answer, from.ip(), server).unwrap_or(answer)
                }
                None => {
                    counters.failed.fetch_add(1, Ordering::Relaxed);
                    servfail(&query).unwrap_or_default()
                }
            };
            if !reply.is_empty() {
                let _ = sock.send_to(&reply, from);
            }
            inflight.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

fn serve_tcp(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    shared: Shared,
    counters: Arc<Counters>,
    inflight: Arc<AtomicUsize>,
    check: Arc<Check>,
) {
    while !stop.load(Ordering::Relaxed) {
        let (stream, from) = match listener.accept() {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(_) => continue,
        };
        let conf_ok = shared
            .read()
            .map(|g| g.0.allowed(from.ip()))
            .unwrap_or(false);
        if !conf_ok {
            counters.refused.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if inflight.fetch_add(1, Ordering::Relaxed) >= MAX_INFLIGHT {
            inflight.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (shared, counters, inflight, check) = (
            Arc::clone(&shared),
            Arc::clone(&counters),
            Arc::clone(&inflight),
            Arc::clone(&check),
        );
        std::thread::spawn(move || {
            let _ = tcp_client(stream, from.ip(), &shared, &counters, &check);
            inflight.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// One TCP client: questions until it closes or goes quiet.
fn tcp_client(
    mut s: TcpStream,
    client: IpAddr,
    shared: &Shared,
    counters: &Counters,
    check: &Arc<Check>,
) -> std::io::Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    loop {
        let query = read_msg(&mut s)?;
        if query.len() < 12 || query[2] & 0x80 != 0 {
            return Ok(());
        }
        let (ups, port) = shared
            .read()
            .map(|g| (g.1.clone(), g.0.upstream_port))
            .unwrap_or_default();
        let reply = match ask_tcp(&query, &ups, port) {
            Some((answer, server)) => {
                counters.answered.fetch_add(1, Ordering::Relaxed);
                check(&answer, client, server).unwrap_or(answer)
            }
            None => {
                counters.failed.fetch_add(1, Ordering::Relaxed);
                servfail(&query).unwrap_or_default()
            }
        };
        write_msg(&mut s, &reply)?;
    }
}

fn read_msg(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut m = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut m)?;
    Ok(m)
}

fn write_msg(s: &mut TcpStream, m: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(m.len()).map_err(|_| std::io::ErrorKind::InvalidData)?;
    let mut out = Vec::with_capacity(m.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(m);
    s.write_all(&out)
}

/// Ask the upstream servers in turn over UDP; the first answer to this question wins.
fn ask_udp(query: &[u8], ups: &[IpAddr], port: u16) -> Option<(Vec<u8>, IpAddr)> {
    for &up in ups {
        let bind: SocketAddr = if up.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let Ok(s) = UdpSocket::bind(bind) else {
            continue;
        };
        if s.connect((up, port)).is_err() || s.send(query).is_err() {
            continue;
        }
        let end = Instant::now() + UPSTREAM_TIMEOUT;
        let mut buf = [0u8; 4096];
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
                break;
            }
            match s.recv(&mut buf) {
                Ok(n) if same_question(query, &buf[..n]) => return Some((buf[..n].to_vec(), up)),
                Ok(_) => continue, // something else (a late answer to another question): keep waiting
                Err(_) => break,
            }
        }
    }
    None
}

fn ask_tcp(query: &[u8], ups: &[IpAddr], port: u16) -> Option<(Vec<u8>, IpAddr)> {
    for &up in ups {
        let Ok(mut s) = TcpStream::connect_timeout(&(up, port).into(), UPSTREAM_TIMEOUT) else {
            continue;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(UPSTREAM_TIMEOUT));
        if write_msg(&mut s, query).is_err() {
            continue;
        }
        if let Ok(a) = read_msg(&mut s)
            && same_question(query, &a)
        {
            return Some((a, up));
        }
    }
    None
}

/// The answer is to this question: same ID, and it is an answer.
fn same_question(query: &[u8], answer: &[u8]) -> bool {
    answer.len() >= 12 && answer[..2] == query[..2] && answer[2] & 0x80 != 0
}

/// "Server failure" for a question no upstream server answered: the question back with QR set, RCODE 2.
fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }
    // the question: a name (labels) then type and class
    let mut i = 12;
    loop {
        let l = *query.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l & 0xC0 != 0 {
            return None; // (no compression in a question we would answer)
        }
        i += 1 + l;
    }
    let end = i + 4;
    let mut out = query.get(..end)?.to_vec();
    out[2] = (out[2] | 0x80) & !0x06; // an answer; not authoritative, not truncated
    out[3] = 0x80 | 2; // recursion available; server failure
    out[6..12].fill(0); // no answers, authority or additional records
    Some(out)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A question for example.com, type A, with an EDNS record.
    fn question(id: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        q.extend_from_slice(&[0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]);
        q
    }

    #[test]
    fn servfail_keeps_the_question_only() {
        let q = question(0x1234);
        let r = servfail(&q).unwrap();
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[3] & 0x0f, 2);
        assert_eq!(&r[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(r.ends_with(b"\x03com\x00\x00\x01\x00\x01"));
    }

    #[test]
    fn private_networks_only_by_default() {
        let c = ServerConf::default();
        assert!(c.allowed("192.168.1.20".parse().unwrap()));
        assert!(c.allowed("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!c.allowed("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn never_asks_itself() {
        let c = ServerConf {
            upstream: vec![
                "192.0.2.53".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ],
            ..Default::default()
        };
        assert_eq!(
            c.upstreams(&["192.0.2.1".parse().unwrap()]),
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
    }

    fn free_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// End to end on loopback ports: a fake upstream answers; the check rewrites the answer for the device that
    /// asked; a question nobody answers gets "server failure"; UDP and TCP.
    #[test]
    fn answers_through_the_check() {
        // a port free for both UDP and TCP (a free UDP port can be taken for TCP)
        let (up_port, up, upt) = (0..50)
            .find_map(|_| {
                let p = free_port();
                let u = UdpSocket::bind(("127.0.0.1", p)).ok()?;
                let t = TcpListener::bind(("127.0.0.1", p)).ok()?;
                Some((p, u, t))
            })
            .unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = up.recv_from(&mut b) {
                let mut a = b[..n].to_vec();
                a[2] |= 0x80;
                up.send_to(&a, from).unwrap();
            }
        });
        std::thread::spawn(move || {
            while let Ok((mut c, _)) = upt.accept() {
                let mut a = read_msg(&mut c).unwrap();
                a[2] |= 0x80;
                write_msg(&mut c, &a).unwrap();
            }
        });
        let port = free_port();
        let conf = ServerConf {
            enabled: true,
            port,
            upstream_port: up_port,
            ..Default::default()
        };
        let shared: Shared = Arc::new(RwLock::new((conf, vec!["127.0.0.1".parse().unwrap()])));
        let seen = Arc::new(RwLock::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        let check: Arc<Check> = Arc::new(move |a: &[u8], client: IpAddr, server: IpAddr| {
            seen2.write().unwrap().push((client, server));
            let mut b = a.to_vec();
            b.push(0xEE); // a mark the test can see
            Some(b)
        });
        let counters = Arc::new(Counters::default());
        let stop = start(
            port,
            &shared,
            &counters,
            &Arc::new(AtomicUsize::new(0)),
            &check,
        )
        .unwrap();

        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.send_to(&question(42), ("127.0.0.1", port)).unwrap();
        let mut b = [0u8; 512];
        let n = c.recv(&mut b).unwrap();
        assert!(same_question(&question(42), &b[..n]));
        assert_eq!(b[n - 1], 0xEE, "the answer went through the check");
        assert_eq!(
            seen.read().unwrap()[0].0,
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );

        let mut t = TcpStream::connect(("127.0.0.1", port)).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write_msg(&mut t, &question(43)).unwrap();
        let a = read_msg(&mut t).unwrap();
        assert!(same_question(&question(43), &a) && a.ends_with(&[0xEE]));

        // nobody answers: server failure
        shared.write().unwrap().1 = vec!["127.0.0.2".parse().unwrap()];
        shared.write().unwrap().0.upstream_port = free_port();
        c.send_to(&question(44), ("127.0.0.1", port)).unwrap();
        let n = c.recv(&mut b).unwrap();
        assert_eq!(b[3] & 0x0f, 2);
        assert_eq!(counters.answered.load(Ordering::Relaxed), 2);
        assert_eq!(counters.failed.load(Ordering::Relaxed), 1);
        let _ = n;
        stop.store(true, Ordering::Relaxed);
    }
}
