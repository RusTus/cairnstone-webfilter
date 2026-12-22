//! Proxy mode: an explicit web proxy (browsers set to use it, usually by Group Policy or a PAC / WPAD file),
//! deciding with the same policy as the bridge.
//!
//! - HTTPS (`CONNECT host:443`): the site name is checked, then the name in the TLS handshake too (so a
//!   tunnel opened to an allowed name cannot carry a blocked site). The traffic stays encrypted: no HTTPS
//!   inspection. A blocked HTTPS site gets a refusal, which browsers show as their own proxy error page.
//! - Plain HTTP (`GET http://host/path`): checked by name; a blocked or warned site is answered by the block
//!   page (relayed to it with the client's address in `X-WSA-Client`, which it trusts from this box only).
//! - `GET /proxy.pac` or `/wpad.dat` to the proxy itself: the browser setup file the web interface writes
//!   (`%ADDR%` in it becomes the address the browser reached us on).
//!
//! Settings: /etc/wsa/proxy.json (written by the web interface, re-read every few seconds; off by default).
//! Only clients in `allow` may use it (and this box itself). It never connects to this box's own addresses.
//! Every connection is logged like the bridge's (proto "proxy" or "http"), with bytes and time when it ends.

use crate::dnsrw::safe_search_target;
use crate::policy::{Policy, Verdict};
use crate::tls::{self, Hello};
use ipnet::IpNet;
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, LineWriter, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CONF: &str = "/etc/wsa/proxy.json";
const MAX_HEAD: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 4096;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// A write that cannot go out for this long ends the connection (the other side stopped reading).
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProxyConf {
    pub enabled: bool,
    pub port: u16,
    /// Who may use the proxy. Empty: nobody but this box.
    pub allow: Vec<IpNet>,
    /// Ports HTTPS tunnels (CONNECT) may go to.
    pub connect_ports: Vec<u16>,
    /// The block page's plain-HTTP address on this box.
    pub blockpage: SocketAddr,
    /// The browser setup file (PAC), written by the web interface.
    pub pac_file: PathBuf,
}

impl Default for ProxyConf {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 3128,
            allow: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
            connect_ports: vec![443],
            blockpage: "127.0.0.1:80".parse().unwrap(),
            pac_file: PathBuf::from("/etc/wsa/proxy.pac"),
        }
    }
}

impl ProxyConf {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|t| {
                serde_json::from_str(&t)
                    .map_err(|e| eprintln!("wsa-dns: proxy settings {}: {e}", path.display()))
                    .ok()
            })
            .unwrap_or_default()
    }

    pub fn allowed(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || self.allow.iter().any(|n| n.contains(&ip))
    }
}

/// What the proxy threads share.
pub struct Shared {
    pub policy: Arc<RwLock<Policy>>,
    pub conf: RwLock<ProxyConf>,
    /// This box's own addresses (never a destination).
    pub local: RwLock<Vec<IpAddr>>,
    /// Tests only: allow destinations on this box.
    pub(crate) dial_local: bool,
    /// HTTPS inspection (None: off), re-read when its files change.
    pub inspect: RwLock<Option<Arc<crate::inspect::Inspector>>>,
    pub inspect_conf: PathBuf,
    /// Tests only: the CAs to check sites with (else the system's).
    pub(crate) test_roots: Option<rustls::RootCertStore>,
    log_path: PathBuf,
    log: Mutex<(u64, Option<LineWriter<fs::File>>)>,
    generation: Arc<AtomicU64>,
    active: AtomicUsize,
}

impl Shared {
    pub fn new(policy: Arc<RwLock<Policy>>, log_path: PathBuf, generation: Arc<AtomicU64>) -> Self {
        Self {
            policy,
            conf: RwLock::new(ProxyConf::default()),
            local: RwLock::new(local_addrs()),
            dial_local: false,
            inspect: RwLock::new(None),
            inspect_conf: crate::inspect::CONF.into(),
            test_roots: None,
            log_path,
            log: Mutex::new((u64::MAX, None)),
            generation,
            active: AtomicUsize::new(0),
        }
    }

    pub(crate) fn write_log(&self, line: serde_json::Value) {
        let Ok(mut l) = self.log.lock() else { return };
        let g = self.generation.load(Ordering::Relaxed);
        if l.0 != g {
            l.1 = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log_path)
                .ok()
                .map(LineWriter::new);
            l.0 = g;
        }
        if let Some(w) = l.1.as_mut() {
            let _ = writeln!(w, "{line}");
        }
    }
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// This box's addresses (getifaddrs).
/// This box's own addresses (kept fresh every few seconds), for the checks that have no `Shared` at hand.
static OWN: std::sync::LazyLock<RwLock<Vec<IpAddr>>> =
    std::sync::LazyLock::new(|| RwLock::new(local_addrs()));

/// Is `ip` this box itself? Its own traffic is never filtered: where its management port is on the LAN, its own
/// connections (to the real site after Continue, updates, lookups) cross its own bridge like a device's.
pub fn is_own(ip: IpAddr) -> bool {
    ip.is_loopback() || OWN.read().is_ok_and(|o| o.contains(&ip.to_canonical()))
}

pub fn local_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut ifa: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a linked list we walk read-only and free once.
    unsafe {
        if libc::getifaddrs(&mut ifa) != 0 {
            return out;
        }
        let mut p = ifa;
        while !p.is_null() {
            let a = (*p).ifa_addr;
            if !a.is_null() {
                match (*a).sa_family as i32 {
                    libc::AF_INET => {
                        let s = &*(a as *const libc::sockaddr_in);
                        out.push(IpAddr::from(u32::from_be(s.sin_addr.s_addr).to_be_bytes()));
                    }
                    libc::AF_INET6 => {
                        let s = &*(a as *const libc::sockaddr_in6);
                        out.push(IpAddr::from(s.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            p = (*p).ifa_next;
        }
        libc::freeifaddrs(ifa);
    }
    out
}

/// Never tunnel to these: this box's own services, or nowhere.
pub(crate) fn forbidden(ip: IpAddr, local: &[IpAddr]) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || local.contains(&ip)
}

/// Start the proxy (it follows its settings file: on, off, a new port).
pub fn spawn(conf_path: PathBuf, shared: Arc<Shared>) {
    std::thread::spawn(move || {
        let mut listener: Option<(u16, TcpListener)> = None;
        let mut last_check = Instant::now() - Duration::from_secs(60);
        let mut inspect_seen = None;
        loop {
            if last_check.elapsed() >= Duration::from_secs(5) {
                last_check = Instant::now();
                // the block page's address goes in site certificates (where to fetch the revocation list)
                let block = shared.policy.read().ok().and_then(|p| {
                    p.block_ipv4
                        .map(IpAddr::V4)
                        .or(p.block_ipv6.map(IpAddr::V6))
                });
                let st = (crate::inspect::stamp(&shared.inspect_conf), block);
                if let Some(i) = shared.inspect.read().ok().and_then(|g| g.clone()) {
                    i.keep_crl();
                }
                if inspect_seen.as_ref() != Some(&st) {
                    // what changed, in the log: a reload that keeps coming back can then be traced to its file
                    if let Some(old) = &inspect_seen {
                        const PARTS: [&str; 5] = [
                            "settings",
                            "CA certificate",
                            "CA key",
                            "banking list",
                            "trusted CAs",
                        ];
                        let mut what: Vec<String> = PARTS
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| old.0.get(*i) != st.0.get(*i))
                            .map(|(i, n)| format!("{n} ({:?} -> {:?})", old.0.get(i), st.0.get(i)))
                            .collect();
                        if old.1 != st.1 {
                            what.push(format!("block address ({:?} -> {:?})", old.1, st.1));
                        }
                        eprintln!("wsa-dns: HTTPS inspection reloaded: {}", what.join(", "));
                    }
                    inspect_seen = Some(st);
                    let roots = shared
                        .test_roots
                        .clone()
                        .unwrap_or_else(crate::inspect::system_roots);
                    let ins =
                        match crate::inspect::Inspector::load(&shared.inspect_conf, roots, block) {
                            Ok(Some(i)) => {
                                eprintln!(
                                    "wsa-dns: HTTPS inspection on for {}",
                                    i.conf.groups.join(", ")
                                );
                                Some(Arc::new(i))
                            }
                            Ok(None) => None,
                            Err(e) => {
                                eprintln!("wsa-dns: HTTPS inspection off: {e}");
                                None
                            }
                        };
                    if let Ok(mut w) = shared.inspect.write() {
                        *w = ins;
                    }
                }
                let c = ProxyConf::load(&conf_path);
                let mine = local_addrs();
                if let Ok(mut o) = OWN.write() {
                    o.clone_from(&mine);
                }
                if let Ok(mut l) = shared.local.write() {
                    *l = mine;
                }
                let want = c.enabled.then_some(c.port);
                if listener.as_ref().map(|x| x.0) != want {
                    listener = None;
                    if let Some(port) = want {
                        match bind(port) {
                            Ok(l) => {
                                eprintln!("wsa-dns: proxy on port {port}");
                                listener = Some((port, l));
                            }
                            Err(e) => eprintln!("wsa-dns: proxy port {port}: {e}"),
                        }
                    } else {
                        eprintln!("wsa-dns: proxy off");
                    }
                }
                if let Ok(mut w) = shared.conf.write() {
                    *w = c;
                }
            }
            let Some((_, l)) = &listener else {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            };
            let mut pfd = libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the duration of the call.
            if unsafe { libc::poll(&mut pfd, 1, 1000) } <= 0 {
                continue;
            }
            loop {
                let (s, peer) = match l.accept() {
                    Ok(a) => a,
                    Err(e) => {
                        crate::fdwatch::note(&e);
                        break;
                    }
                };
                let _ = s.set_nonblocking(false);
                let sh = Arc::clone(&shared);
                if sh.active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
                    sh.active.fetch_sub(1, Ordering::Relaxed);
                    let _ = (&s).write_all(
                        b"HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    );
                    continue;
                }
                let held = crate::fdwatch::Held::new(&crate::fdwatch::PROXY_CONNS);
                let r = std::thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        let _held = held;
                        serve(s, peer, &sh);
                        sh.active.fetch_sub(1, Ordering::Relaxed);
                    });
                if r.is_err() {
                    shared.active.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    });
}

fn bind(port: u16) -> io::Result<TcpListener> {
    // [::] takes IPv4 too (unless the system turned that off; then IPv4 only)
    let l = TcpListener::bind(("::", port)).or_else(|_| TcpListener::bind(("0.0.0.0", port)))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

pub(crate) struct Request {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .any(|(_, v)| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    }
}

/// Read an HTTP head (request or response): the first line and the headers.
pub(crate) type Head = (String, Vec<(String, String)>);

pub(crate) fn read_head(r: &mut impl BufRead) -> io::Result<Option<Head>> {
    let mut first = String::new();
    let mut total = 0;
    loop {
        first.clear();
        let n = r.take(MAX_HEAD as u64).read_line(&mut first)?;
        if n == 0 {
            return Ok(None);
        }
        total += n;
        if !first.trim().is_empty() {
            break; // (a stray empty line before a request is allowed)
        }
        if total > 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty lines"));
        }
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        let n = r
            .take((MAX_HEAD - total.min(MAX_HEAD)) as u64)
            .read_line(&mut line)?;
        total += n;
        if n == 0 || total >= MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "head too long or cut off",
            ));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "folded header"));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad header"));
        };
        if k.is_empty() || k.contains([' ', '\t']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad header name",
            ));
        }
        headers.push((k.to_string(), v.trim().to_string()));
    }
    Ok(Some((
        first.trim_end_matches(['\r', '\n']).to_string(),
        headers,
    )))
}

pub(crate) fn parse_request(r: &mut impl BufRead) -> io::Result<Option<Request>> {
    let Some((line, headers)) = read_head(r)? else {
        return Ok(None);
    };
    let parts: Vec<&str> = line.split(' ').collect();
    let [method, target, version] = parts.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad request line",
        ));
    };
    if !version.starts_with("HTTP/1.")
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad request line",
        ));
    }
    Ok(Some(Request {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
    }))
}

/// "host:port" (IPv6 in brackets) into a lower-case host and a port.
pub fn split_authority(a: &str, default_port: u16) -> Option<(String, u16)> {
    let a = a.rsplit_once('@').map_or(a, |x| x.1); // no user:password@ in what we decide on
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (a.to_string(), default_port),
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b));
    (ok && port != 0).then_some((host, port))
}

/// "http://host:port/path?q" into (host, port, "/path?q").
pub fn split_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url
        .get(..7)?
        .eq_ignore_ascii_case("http://")
        .then(|| &url[7..])?;
    let (auth, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    let (h, p) = split_authority(auth, 80)?;
    Some((h, p, path))
}

/// allowed?, the log's action, the category, the group
pub type Outcome = (bool, &'static str, Option<String>, Option<String>);

/// The outcome for a site.
fn verdict(policy: &Policy, client: IpAddr, name: &str) -> Outcome {
    verdict_url(policy, client, name, None)
}

/// The outcome for a whole address (path entries count when the path is known).
pub fn verdict_url(policy: &Policy, client: IpAddr, name: &str, path: Option<&str>) -> Outcome {
    let Some(g) = policy.group_for(client) else {
        return (true, "allow", None, None);
    };
    let group = Some(g.name.clone());
    let v = match path {
        Some(p) => policy.decide_url(g, client, name, p),
        None => policy.decide_for(g, client, name),
    };
    outcome(policy, v, group)
}

/// A download's outcome (downloads.rs): None when no rule applies (also when the group has none at all).
pub fn verdict_download(
    policy: &Policy,
    client: IpAddr,
    site: &str,
    kind: crate::downloads::Kind,
) -> Option<Outcome> {
    let g = policy.group_for(client)?;
    let v = policy.decide_download(g, client, site, kind)?;
    Some(outcome(policy, v, Some(g.name.clone())))
}

/// Whether to look at this client's downloads at all.
pub fn checks_downloads(policy: &Policy, client: IpAddr) -> bool {
    policy
        .group_for(client)
        .is_some_and(Policy::checks_downloads)
}

fn outcome(policy: &Policy, v: Verdict, group: Option<String>) -> Outcome {
    let audits = |c: &str| {
        group
            .as_deref()
            .and_then(|n| policy.groups.iter().find(|g| g.name == n))
            .map_or(policy.audit, |g| policy.audits(g, c))
    };
    match v {
        Verdict::Allow | Verdict::AllowListed => (true, "allow", None, group),
        Verdict::Passed { category } => (true, "allow", Some(category), group),
        Verdict::Monitor { category } => (true, "monitor", Some(category), group),
        Verdict::Block { category } if audits(&category) => (true, "audit", Some(category), group),
        Verdict::Block { category } => (false, "block", Some(category), group),
        Verdict::Warn { category } => (false, "warn", Some(category), group),
    }
}

/// SafeSearch: for a group with it on, Google / Bing / YouTube / DuckDuckGo are reached at their safe
/// addresses (as the bridge does through DNS). The site's own name is still what the browser sees.
pub(crate) fn connect_name(policy: &Policy, client: IpAddr, host: &str) -> String {
    match policy.group_for(client) {
        Some(g) if g.safe_search && !policy.audit_for(g) => {
            safe_search_target(host).unwrap_or(host).to_string()
        }
        _ => host.to_string(),
    }
}

fn reply(s: &mut TcpStream, status: &str, text: &str) {
    let body = format!("{text}\n");
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
}

enum Dial {
    Ok(TcpStream, SocketAddr),
    Forbidden,
    Failed(String),
}

fn dial(name: &str, port: u16, local: &[IpAddr], any: bool) -> Dial {
    let addrs: Vec<SocketAddr> = match (name, port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(e) => return Dial::Failed(format!("{name}: {e}")),
    };
    let ok: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|a| any || !forbidden(a.ip(), local))
        .collect();
    if ok.is_empty() {
        return if addrs.is_empty() {
            Dial::Failed(format!("{name}: no address"))
        } else {
            Dial::Forbidden
        };
    }
    let mut last = String::new();
    for a in ok {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => return Dial::Ok(s, a),
            Err(e) => last = format!("{a}: {e}"),
        }
    }
    Dial::Failed(last)
}

fn serve(mut client: TcpStream, peer: SocketAddr, sh: &Shared) {
    let ip = peer.ip().to_canonical();
    let conf = match sh.conf.read() {
        Ok(c) => c.clone(),
        Err(_) => return,
    };
    if !conf.allowed(ip) {
        reply(
            &mut client,
            "403 Forbidden",
            "This proxy is not open to your address.",
        );
        return;
    }
    let _ = client.set_read_timeout(Some(HEAD_TIMEOUT));
    let _ = client.set_nodelay(true);
    let Ok(read_half) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(16 * 1024, read_half);
    let req = match parse_request(&mut reader) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(_) => {
            reply(
                &mut client,
                "400 Bad Request",
                "Not a request this proxy understands.",
            );
            return;
        }
    };
    if req.method == "CONNECT" {
        tunnel(client, reader, ip, &req, &conf, sh);
    } else if req.target.starts_with('/') {
        own_page(client, &req, &conf);
    } else {
        http(client, reader, ip, &req, &conf, sh);
    }
}

/// Requests to the proxy itself: the browser setup file.
fn own_page(mut client: TcpStream, req: &Request, conf: &ProxyConf) {
    let path = req.target.split('?').next().unwrap_or("");
    if !matches!(path, "/proxy.pac" | "/wpad.dat") || !matches!(req.method.as_str(), "GET" | "HEAD")
    {
        reply(
            &mut client,
            "404 Not Found",
            "This is a web proxy. Its browser setup file is /proxy.pac.",
        );
        return;
    }
    let Ok(text) = fs::read_to_string(&conf.pac_file) else {
        reply(
            &mut client,
            "404 Not Found",
            "No browser setup file yet (Settings, Proxy).",
        );
        return;
    };
    let addr = match client.local_addr().map(|a| a.ip().to_canonical()) {
        Ok(IpAddr::V6(a)) => format!("[{a}]"),
        Ok(a) => a.to_string(),
        Err(_) => "127.0.0.1".into(),
    };
    let body = text.replace("%ADDR%", &addr);
    let _ = write!(
        client,
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: max-age=300\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    if req.method == "GET" {
        let _ = client.write_all(body.as_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn log_conn(
    sh: &Shared,
    client: IpAddr,
    server: Option<SocketAddr>,
    port: u16,
    proto: &str,
    site: &str,
    group: &Option<String>,
    action: &str,
    category: &Option<String>,
    ech: bool,
) {
    sh.write_log(serde_json::json!({
        "t": now_secs(), "client": client.to_string(), "server": server.map(|s| s.ip().to_string()),
        "port": port, "proto": proto, "sni": site, "alpn": [], "ech": ech,
        "group": group, "action": action, "category": category,
    }));
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn log_end(
    sh: &Shared,
    client: IpAddr,
    server: SocketAddr,
    proto: &str,
    site: &str,
    group: &Option<String>,
    up: u64,
    down: u64,
    started: Instant,
) {
    sh.write_log(serde_json::json!({
        "t": now_secs(), "client": client.to_string(), "server": server.ip().to_string(),
        "port": server.port(), "proto": proto, "sni": site, "group": group, "action": "end",
        "bytes_up": up, "bytes_down": down, "secs": started.elapsed().as_secs(),
    }));
}

/// A download a rule applies to (downloads.rs): the outcome, what it is and its file name. Looked at only for
/// clients whose group has a download rule; the first bytes are peeked at, not taken.
#[allow(clippy::too_many_arguments)]
pub(crate) fn download_check(
    sh: &Shared,
    ip: IpAddr,
    site: &str,
    method: &str,
    path: &str,
    status: &str,
    headers: &[(String, String)],
    dest: Option<&str>,
    r: &mut impl BufRead,
) -> Option<(Outcome, crate::downloads::Kind, String)> {
    if !wants_download_check(sh, ip, method, status) {
        return None;
    }
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    // an empty answer ("Content-Length: 0", as upload sites send) has nothing to peek at: waiting for its first
    // bytes would wait until the site gave up on the connection
    let empty = !chunked
        && headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .is_some_and(|(_, v)| v.trim() == "0");
    let first = if empty { Vec::new() } else { peek(r, chunked) };
    download_verdict(sh, ip, site, path, headers, dest, &first)
}

/// Whether an answer is one a download rule may apply to (a successful answer to a device whose group has rules).
pub(crate) fn wants_download_check(sh: &Shared, ip: IpAddr, method: &str, status: &str) -> bool {
    let Some(code) = status.split(' ').nth(1).and_then(|c| c.parse::<u16>().ok()) else {
        return false;
    };
    if !(200..300).contains(&code) || code == 204 || method == "HEAD" {
        return false;
    }
    sh.policy.read().is_ok_and(|p| checks_downloads(&p, ip))
}

/// The download rule's decision for an answer, from its first bytes.
pub(crate) fn download_verdict(
    sh: &Shared,
    ip: IpAddr,
    site: &str,
    path: &str,
    headers: &[(String, String)],
    dest: Option<&str>,
    first: &[u8],
) -> Option<(Outcome, crate::downloads::Kind, String)> {
    let (kind, file) = crate::downloads::sniff_for(path, headers, first, dest)?;
    let o = verdict_download(&*sh.policy.read().ok()?, ip, site, kind)?;
    Some((o, kind, file))
}

/// What virus scanning made of an answer's body.
pub(crate) enum Scanned {
    /// Not scanned (off, not a file, too big, a trusted site, clamd busy): the body is still to be read.
    Skip,
    /// The body could not be read whole (the connection is to be closed).
    Broken,
    /// The body, read whole, and what was found in it: the outcome, file name and virus name.
    Done(Vec<u8>, Option<(Outcome, String, String)>),
}

/// Scan a file coming in (scan.rs). The body is read whole first (it is within the size limit), then handed to
/// clamd; when clamd cannot answer, the file goes through unscanned (fail-open).
#[allow(clippy::too_many_arguments)]
pub(crate) fn virus_check(
    sh: &Shared,
    ip: IpAddr,
    site: &str,
    method: &str,
    path: &str,
    status: &str,
    headers: &[(String, String)],
    r: &mut impl BufRead,
) -> Scanned {
    let Some((scan, n)) = scan_wanted(sh, site, method, status, headers) else {
        return Scanned::Skip;
    };
    let Some(_held) = crate::scan::hold(n) else {
        scan_trouble("too many files being scanned at once; some pass unscanned");
        return Scanned::Skip;
    };
    let mut body = Vec::with_capacity(n as usize);
    if r.take(n).read_to_end(&mut body).is_err() || body.len() as u64 != n {
        return Scanned::Broken;
    }
    let found = crate::scan::clamd(&scan.socket, &body, scan.timeout);
    let hit = scan_result(sh, ip, path, headers, found);
    Scanned::Done(body, hit)
}

/// Whether an answer is a file to scan: the scanning settings and its length.
pub(crate) fn scan_wanted(
    sh: &Shared,
    site: &str,
    method: &str,
    status: &str,
    headers: &[(String, String)],
) -> Option<(crate::scan::Scan, u64)> {
    let code: u16 = status
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) || code == 204 || method == "HEAD" {
        return None;
    }
    let p = sh.policy.read().ok()?;
    if !p.scan.on || p.trusted_downloads.has(site) {
        return None;
    }
    let n = crate::scan::wanted(&p.scan, headers)?;
    Some((p.scan.clone(), n))
}

/// What clamd found, as the outcome to act on (None: clean, or not scanned).
pub(crate) fn scan_result(
    sh: &Shared,
    ip: IpAddr,
    path: &str,
    headers: &[(String, String)],
    found: crate::scan::Found,
) -> Option<(Outcome, String, String)> {
    match found {
        crate::scan::Found::Clean => None,
        crate::scan::Found::Failed(e) => {
            scan_trouble(&format!("{e}; files pass unscanned"));
            None
        }
        crate::scan::Found::Virus(name) => {
            let p = sh.policy.read().ok();
            let g = p
                .as_ref()
                .and_then(|p| p.group_for(ip).map(|g| (p.audit_for(g), g.name.clone())));
            let audit = g
                .as_ref()
                .map_or(p.as_ref().is_none_or(|p| p.audit), |g| g.0);
            let group = g.map(|g| g.1);
            let o: Outcome = if audit {
                (true, "audit", Some("virus".into()), group)
            } else {
                (false, "block", Some("virus".into()), group)
            };
            Some((o, crate::scan::file_name(path, headers), name))
        }
    }
}

/// Too many files being scanned at once (said at most once a minute).
pub(crate) fn scan_busy() {
    scan_trouble("too many files being scanned at once; some pass unscanned");
}

/// A scanning problem, written to the journal at most once a minute.
fn scan_trouble(msg: &str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = now_secs();
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        eprintln!("wsa-dns: virus scanning: {msg}");
    }
}

/// The first bytes of a body already read into the buffer (one read if none yet); a chunk size line skipped.
fn peek(r: &mut impl BufRead, chunked: bool) -> Vec<u8> {
    let Ok(b) = r.fill_buf() else {
        return Vec::new();
    };
    let mut b = &b[..b.len().min(1024)];
    if chunked {
        match b.windows(2).position(|w| w == b"\r\n") {
            Some(i) => b = &b[i + 2..],
            None => return Vec::new(),
        }
    }
    b.to_vec()
}

/// A file name in a header: anything but plain letters, digits and . _ - as %XX.
fn header_safe(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"._-".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The block page for a download (asked of the block page server, as GET with the download named in
/// X-WSA-Download), as a whole HTTP answer; a plain 403 when the block page does not answer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn download_page(
    blockpage: SocketAddr,
    ip: IpAddr,
    site: &str,
    path: &str,
    scheme: &str,
    category: &str,
    file: &str,
    virus: Option<&str>,
    lang: Option<&str>,
) -> Vec<u8> {
    let fallback = || {
        let text = match virus {
            Some(v) => format!("{file} holds a virus ({v}) and is blocked here."),
            None => format!("Downloading {file} is blocked here."),
        };
        format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\
             Connection: close\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .into_bytes()
    };
    let Ok(mut bp) = TcpStream::connect_timeout(&blockpage, Duration::from_secs(5)) else {
        return fallback();
    };
    let _ = bp.set_read_timeout(Some(Duration::from_secs(15)));
    let path = if path.starts_with('/') && !path.contains(['\r', '\n', ' ']) {
        path
    } else {
        "/"
    };
    let lang = lang
        .filter(|l| !l.contains(['\r', '\n']))
        .map(|l| format!("Accept-Language: {l}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: {site}\r\n{lang}X-WSA-Client: {ip}\r\nX-WSA-Scheme: {scheme}\r\n\
         X-WSA-Download: category={category}; file={}{}\r\nConnection: close\r\n\r\n",
        header_safe(file),
        virus
            .map(|v| format!("; virus={}", header_safe(v)))
            .unwrap_or_default()
    );
    let mut answer = Vec::new();
    if bp.write_all(head.as_bytes()).is_err()
        || bp.read_to_end(&mut answer).is_err()
        || answer.is_empty()
    {
        return fallback();
    }
    answer
}

/// A download a rule caught or a file with a virus (blocked, or "audit" in audit mode), with its file name.
#[allow(clippy::too_many_arguments)]
pub(crate) fn log_download(
    sh: &Shared,
    client: IpAddr,
    server: Option<SocketAddr>,
    port: u16,
    proto: &str,
    site: &str,
    o: &Outcome,
    file: &str,
    virus: Option<&str>,
) {
    let mut line = serde_json::json!({
        "t": now_secs(), "client": client.to_string(), "server": server.map(|s| s.ip().to_string()),
        "port": port, "proto": proto, "sni": site, "alpn": [], "ech": false,
        "group": o.3, "action": o.1, "category": o.2, "file": file,
    });
    if let Some(v) = virus {
        line["virus"] = v.into();
    }
    sh.write_log(line);
}

/// HTTPS: CONNECT host:port.
fn tunnel(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    ip: IpAddr,
    req: &Request,
    conf: &ProxyConf,
    sh: &Shared,
) {
    let Some((host, port)) = split_authority(&req.target, 443) else {
        reply(&mut client, "400 Bad Request", "Bad CONNECT address.");
        return;
    };
    if !conf.connect_ports.contains(&port) {
        reply(
            &mut client,
            "403 Forbidden",
            "This proxy only opens HTTPS tunnels to the usual ports.",
        );
        return;
    }
    let (ok, action, category, group, target) = {
        let Ok(p) = sh.policy.read() else { return };
        let (ok, a, c, g) = verdict(&p, ip, &host);
        (ok, a, c, g, connect_name(&p, ip, &host))
    };
    let ins = sh.inspect.read().ok().and_then(|g| g.clone());
    let inspected = ins.as_ref().is_some_and(|i| i.group(group.as_deref()));
    if !ok {
        log_conn(
            sh, ip, None, port, "proxy", &host, &group, action, &category, false,
        );
        if let (true, Some(ins)) = (inspected, &ins) {
            // inspected: the block page (or the warning page), inside HTTPS
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .is_ok()
            {
                let first = reader.buffer().to_vec();
                let who = crate::inspect::Who {
                    sh,
                    ip,
                    site: &host,
                    group: &group,
                    blockpage: conf.blockpage,
                    log_paths: ins.conf.log_paths,
                    log_searches: ins.conf.log_searches,
                };
                crate::inspect::block_page(ins, &who, client, first);
            }
            return;
        }
        reply(
            &mut client,
            "403 Forbidden",
            &format!(
                "{host} is blocked here ({}).",
                category.as_deref().unwrap_or("policy")
            ),
        );
        return;
    }
    let local = sh.local.read().map(|l| l.clone()).unwrap_or_default();
    let (mut up, server) = match dial(&target, port, &local, sh.dial_local) {
        Dial::Ok(s, a) => (s, a),
        Dial::Forbidden => {
            reply(
                &mut client,
                "403 Forbidden",
                "This proxy does not connect to its own box.",
            );
            return;
        }
        Dial::Failed(e) => {
            reply(
                &mut client,
                "502 Bad Gateway",
                &format!("Could not connect: {e}"),
            );
            return;
        }
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .is_err()
    {
        return;
    }
    // the TLS handshake names the site again: check that name too
    let mut first: Vec<u8> = reader.buffer().to_vec();
    reader.consume(first.len());
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let mut hello = tls::parse(&first);
    let mut buf = [0u8; 16 * 1024];
    while hello == Hello::Incomplete && first.len() < 64 * 1024 {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => first.extend_from_slice(&buf[..n]),
        }
        hello = tls::parse(&first);
    }
    let (mut site, mut ech) = (host.clone(), false);
    let (mut action, mut category, mut group) = (action, category, group);
    if let Hello::Complete(h) = &hello {
        ech = h.ech;
        if let Some(sni) = h
            .sni
            .as_deref()
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
            && sni != host
        {
            let Ok(p) = sh.policy.read() else { return };
            let (ok2, a2, c2, g2) = verdict(&p, ip, &sni);
            site = sni;
            if !ok2 {
                drop(p);
                log_conn(
                    sh,
                    ip,
                    Some(server),
                    port,
                    "proxy",
                    &site,
                    &g2,
                    a2,
                    &c2,
                    ech,
                );
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
            if a2 != "allow" || c2.is_some() {
                (action, category, group) = (a2, c2, g2);
            }
        }
    }
    log_conn(
        sh,
        ip,
        Some(server),
        port,
        "proxy",
        &site,
        &group,
        action,
        &category,
        ech,
    );
    let started = Instant::now();
    if let (true, Some(ins)) = (inspected, &ins)
        && ins.exempt(&site).is_none()
    {
        let who = crate::inspect::Who {
            sh,
            ip,
            site: &site,
            group: &group,
            blockpage: conf.blockpage,
            log_paths: ins.conf.log_paths,
            log_searches: ins.conf.log_searches,
        };
        let (a, b) = crate::inspect::serve(ins, &who, client, first, up);
        log_end(sh, ip, server, "https", &site, &group, a, b, started);
        return;
    }
    if up.write_all(&first).is_err() {
        return;
    }
    let (a, b) = pipe(client, up);
    log_end(
        sh,
        ip,
        server,
        "proxy",
        &site,
        &group,
        a + first.len() as u64,
        b,
        started,
    );
}

/// Copy both ways until both sides are done (or idle too long). Returns (bytes up, bytes down).
pub(crate) fn pipe(client: TcpStream, server: TcpStream) -> (u64, u64) {
    let _ = client.set_read_timeout(Some(IDLE_TIMEOUT));
    let _ = server.set_read_timeout(Some(IDLE_TIMEOUT));
    // a side that stops reading cannot hold the connection (and its sockets) open for long
    let _ = client.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = server.set_write_timeout(Some(WRITE_TIMEOUT));
    let (Ok(c2), Ok(s2)) = (client.try_clone(), server.try_clone()) else {
        return (0, 0);
    };
    let up = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || copy_count(c2, s2));
    let down = copy_count(server, client);
    let up = up.ok().and_then(|h| h.join().ok()).unwrap_or(0);
    (up, down)
}

fn copy_count(mut from: TcpStream, mut to: TcpStream) -> u64 {
    let mut buf = [0u8; 16 * 1024];
    let mut n = 0u64;
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                if to.write_all(&buf[..k]).is_err() {
                    let _ = from.shutdown(Shutdown::Both);
                    break;
                }
                n += k as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                // idle too long or reset: end the whole connection
                let _ = to.shutdown(Shutdown::Both);
                let _ = from.shutdown(Shutdown::Both);
                return n;
            }
        }
    }
    // one side finished: end the whole connection (both legs, both ways). A half-closed connection used to wait
    // for the other side to finish too, holding both sockets.
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
    n
}

pub(crate) const HOP: [&str; 11] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "x-wsa-client",
    "x-wsa-scheme",
    "x-wsa-download",
];

/// Plain HTTP through the proxy: one request per connection (the answer says Connection: close).
fn http(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    ip: IpAddr,
    req: &Request,
    conf: &ProxyConf,
    sh: &Shared,
) {
    let Some((host, port, path)) = split_url(&req.target) else {
        reply(
            &mut client,
            "400 Bad Request",
            "Only http:// addresses go through this proxy like this (HTTPS uses CONNECT).",
        );
        return;
    };
    if port != 80 && port != 443 && port < 1024 {
        reply(
            &mut client,
            "403 Forbidden",
            "This proxy does not go to that port.",
        );
        return;
    }
    let te = req.header("transfer-encoding");
    let cl = req.header("content-length");
    if te.is_some() && cl.is_some() || te.is_some_and(|t| !t.eq_ignore_ascii_case("chunked")) {
        reply(&mut client, "400 Bad Request", "Unsupported request body.");
        return;
    }
    let length: Option<u64> = match cl {
        Some(v) => match v.parse() {
            Ok(n) => Some(n),
            Err(_) => {
                reply(&mut client, "400 Bad Request", "Bad Content-Length.");
                return;
            }
        },
        None => None,
    };
    let upgrade = req.has_token("connection", "upgrade") && req.header("upgrade").is_some();
    let (ok, action, category, group, target) = {
        let Ok(p) = sh.policy.read() else { return };
        let (ok, a, c, g) = verdict_url(&p, ip, &host, Some(&path));
        (ok, a, c, g, connect_name(&p, ip, &host))
    };
    let local = sh.local.read().map(|l| l.clone()).unwrap_or_default();
    // blocked or warned: the block page answers (it knows the client from X-WSA-Client)
    let (mut up, server, blocked) = if ok {
        match dial(&target, port, &local, sh.dial_local) {
            Dial::Ok(s, a) => (s, a, false),
            Dial::Forbidden => {
                reply(
                    &mut client,
                    "403 Forbidden",
                    "This proxy does not connect to its own box.",
                );
                return;
            }
            Dial::Failed(e) => {
                reply(
                    &mut client,
                    "502 Bad Gateway",
                    &format!("Could not connect: {e}"),
                );
                return;
            }
        }
    } else {
        match TcpStream::connect_timeout(&conf.blockpage, CONNECT_TIMEOUT) {
            Ok(s) => (s, conf.blockpage, true),
            Err(_) => {
                reply(
                    &mut client,
                    "403 Forbidden",
                    &format!(
                        "{host} is blocked here ({}).",
                        category.as_deref().unwrap_or("policy")
                    ),
                );
                return;
            }
        }
    };
    // the block page's own form posts (Continue, request access) are not new visits
    if !(blocked && path.starts_with("/__")) {
        log_conn(
            sh,
            ip,
            (!blocked).then_some(server),
            port,
            "http",
            &host,
            &group,
            action,
            &category,
            false,
        );
    }
    let host_header = if port == 80 {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut head = format!(
        "{} {} {}\r\nHost: {}\r\n",
        req.method, path, req.version, host_header
    );
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if lk == "host" || HOP.contains(&lk.as_str()) || (upgrade && lk == "upgrade") {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if blocked {
        head.push_str(&format!("X-WSA-Client: {ip}\r\n"));
    }
    if upgrade && !blocked {
        head.push_str(&format!(
            "Connection: Upgrade\r\nUpgrade: {}\r\n\r\n",
            req.header("upgrade").unwrap_or("")
        ));
    } else {
        head.push_str("Connection: close\r\n\r\n");
    }
    let started = Instant::now();
    if up.write_all(head.as_bytes()).is_err() {
        return;
    }
    if upgrade && !blocked {
        // WebSocket over plain HTTP: after the request, both ways as they come
        let rest = reader.buffer().to_vec();
        if !rest.is_empty() && up.write_all(&rest).is_err() {
            return;
        }
        let (a, b) = pipe(client, up);
        log_end(sh, ip, server, "http", &host, &group, a, b, started);
        return;
    }
    let _ = up.set_read_timeout(Some(IDLE_TIMEOUT));
    let _ = client.set_read_timeout(Some(IDLE_TIMEOUT));
    let sent = match (length, te.is_some()) {
        (Some(n), _) => io::copy(&mut (&mut reader).take(n), &mut up).ok(),
        (None, true) => copy_chunked(&mut reader, &mut up).ok(),
        _ => Some(0),
    };
    let Some(sent) = sent else { return };
    // the answer: its head with Connection: close, then everything until the server closes
    let Ok(up_read) = up.try_clone() else { return };
    let mut ur = BufReader::with_capacity(16 * 1024, up_read);
    let Ok(Some((status, headers))) = read_head(&mut ur) else {
        reply(
            &mut client,
            "502 Bad Gateway",
            "The site sent no proper answer.",
        );
        return;
    };
    if status.split(' ').nth(1).is_some_and(|c| c.starts_with('3'))
        && let Some((_, loc)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        && let Ok(p) = sh.policy.read()
    {
        p.redirects.note(ip, &host, loc);
    }
    if !blocked
        && let Some((o, _, file)) = download_check(
            sh,
            ip,
            &host,
            &req.method,
            &path,
            &status,
            &headers,
            req.header("sec-fetch-dest"),
            &mut ur,
        )
    {
        log_download(sh, ip, Some(server), port, "http", &host, &o, &file, None);
        if !o.0 {
            let page = download_page(
                conf.blockpage,
                ip,
                &host,
                &path,
                "http",
                o.2.as_deref().unwrap_or(""),
                &file,
                None,
                req.header("accept-language"),
            );
            let _ = client.write_all(&page);
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
    }
    // virus scanning: the file read whole and scanned first
    let mut scanned = None;
    if !blocked {
        match virus_check(
            sh,
            ip,
            &host,
            &req.method,
            &path,
            &status,
            &headers,
            &mut ur,
        ) {
            Scanned::Skip => {}
            Scanned::Broken => {
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
            Scanned::Done(body, hit) => {
                if let Some((o, file, virus)) = hit {
                    log_download(
                        sh,
                        ip,
                        Some(server),
                        port,
                        "http",
                        &host,
                        &o,
                        &file,
                        Some(&virus),
                    );
                    if !o.0 {
                        let page = download_page(
                            conf.blockpage,
                            ip,
                            &host,
                            &path,
                            "http",
                            "virus",
                            &file,
                            Some(&virus),
                            req.header("accept-language"),
                        );
                        let _ = client.write_all(&page);
                        let _ = client.shutdown(Shutdown::Both);
                        return;
                    }
                }
                scanned = Some(body);
            }
        }
    }
    let mut out = format!("{status}\r\n");
    for (k, v) in &headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "connection" | "keep-alive" | "proxy-connection"
        ) {
            continue;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    if client.write_all(out.as_bytes()).is_err() {
        return;
    }
    let mut got = 0;
    if let Some(b) = scanned {
        if client.write_all(&b).is_err() {
            return;
        }
        got = b.len() as u64;
    }
    got += io::copy(&mut ur, &mut client).unwrap_or(0);
    let _ = client.shutdown(Shutdown::Both);
    if !blocked {
        log_end(
            sh,
            ip,
            server,
            "http",
            &host,
            &group,
            sent + head.len() as u64,
            got + out.len() as u64,
            started,
        );
    }
}

/// Copy a chunked request body as it is (sizes, data, trailers).
pub(crate) fn copy_chunked(r: &mut impl BufRead, w: &mut impl Write) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let mut line = String::new();
        if r.take(1024).read_line(&mut line)? == 0 || !line.ends_with('\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk size"));
        }
        let size_hex = line.trim().split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size"))?;
        w.write_all(line.as_bytes())?;
        total += line.len() as u64;
        if size == 0 {
            // trailers, then the empty line
            loop {
                let mut t = String::new();
                if r.take(8192).read_line(&mut t)? == 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "trailers"));
                }
                w.write_all(t.as_bytes())?;
                total += t.len() as u64;
                if t.trim().is_empty() {
                    return Ok(total);
                }
            }
        }
        let n = io::copy(&mut r.take(size + 2), w)?;
        if n != size + 2 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk"));
        }
        total += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Config;
    use std::io::Cursor;

    #[test]
    fn authorities_and_urls() {
        assert_eq!(
            split_authority("Example.com:443", 443),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            split_authority("example.com", 443),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            split_authority("[2001:db8::1]:8443", 443),
            Some(("2001:db8::1".into(), 8443))
        );
        assert_eq!(
            split_authority("user:pw@casino.example:80", 80),
            Some(("casino.example".into(), 80))
        );
        assert_eq!(split_authority("bad host:443", 443), None);
        assert_eq!(split_authority("x:0", 443), None);
        assert_eq!(split_authority("[nonsense]:1", 443), None);
        assert_eq!(
            split_url("http://www.example.com/a/b?c=1"),
            Some(("www.example.com".into(), 80, "/a/b?c=1".into()))
        );
        assert_eq!(
            split_url("HTTP://x.example:8080"),
            Some(("x.example".into(), 8080, "/".into()))
        );
        assert_eq!(
            split_url("http://x.example?q"),
            Some(("x.example".into(), 80, "/?q".into()))
        );
        assert_eq!(split_url("https://x.example/"), None);
        assert_eq!(split_url("/local"), None);
    }

    #[test]
    fn request_parsing() {
        let mut r = Cursor::new(
            b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\nrest".to_vec(),
        );
        let q = parse_request(&mut r).unwrap().unwrap();
        assert_eq!(
            (q.method.as_str(), q.target.as_str()),
            ("CONNECT", "a.example:443")
        );
        assert_eq!(q.header("HOST"), Some("a.example:443"));
        let mut rest = String::new();
        r.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "rest");
        for bad in [
            &b"GET / HTTP/2\r\n\r\n"[..],
            b"get / HTTP/1.1\r\n\r\n",
            b"GET /\r\n\r\n",
            b"GET / HTTP/1.1\r\nNo colon\r\n\r\n",
            b"GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nA: b\r\n",
        ] {
            assert!(
                parse_request(&mut Cursor::new(bad.to_vec())).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(
            parse_request(&mut Cursor::new(Vec::new()))
                .unwrap()
                .is_none()
        );
        let big = format!("GET / HTTP/1.1\r\nA: {}\r\n\r\n", "x".repeat(MAX_HEAD));
        assert!(parse_request(&mut Cursor::new(big.into_bytes())).is_err());
    }

    #[test]
    fn chunked_bodies() {
        let body = b"4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nT: 1\r\n\r\nNEXT";
        let mut r = Cursor::new(body.to_vec());
        let mut out = Vec::new();
        copy_chunked(&mut r, &mut out).unwrap();
        assert_eq!(out, &body[..body.len() - 4]);
        assert!(copy_chunked(&mut Cursor::new(b"zz\r\n".to_vec()), &mut Vec::new()).is_err());
        assert!(
            copy_chunked(
                &mut Cursor::new(b"9\r\nshort\r\n".to_vec()),
                &mut Vec::new()
            )
            .is_err()
        );
    }

    #[test]
    fn settings_and_destinations() {
        let d = ProxyConf::default();
        assert!(!d.enabled);
        assert!(d.allowed("10.1.2.3".parse().unwrap()));
        assert!(d.allowed("127.0.0.1".parse().unwrap()));
        assert!(!d.allowed("203.0.113.9".parse().unwrap()));
        let c: ProxyConf = serde_json::from_str(
            r#"{"enabled": true, "port": 8080, "allow": ["192.0.2.0/24"], "extra": 1}"#,
        )
        .unwrap();
        assert_eq!(
            (c.enabled, c.port, c.connect_ports.clone()),
            (true, 8080, vec![443])
        );
        assert!(c.allowed("192.0.2.7".parse().unwrap()) && !c.allowed("10.0.0.1".parse().unwrap()));
        let local: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap()];
        assert!(forbidden("127.0.0.1".parse().unwrap(), &local));
        assert!(forbidden("::ffff:192.0.2.1".parse().unwrap(), &local));
        assert!(forbidden("0.0.0.0".parse().unwrap(), &local));
        assert!(!forbidden("192.0.2.2".parse().unwrap(), &local));
        assert!(!local_addrs().is_empty()); // at least loopback
    }

    #[test]
    fn same_decisions_as_the_bridge() {
        let c = Config::parse(
            "[[group]]\nname = \"Students\"\nsubnets = [\"10.1.0.0/16\"]\nblock_categories = [\"gambling\"]\nsafe_search = true\n\
             [[group]]\nname = \"Staff\"\nsubnets = [\"10.2.0.0/16\"]\nsafe_search = false",
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("gambling", "casino.example");
        let st: IpAddr = "10.1.0.5".parse().unwrap();
        let sf: IpAddr = "10.2.0.5".parse().unwrap();
        let v = verdict(&p, st, "www.casino.example");
        assert_eq!(
            (v.0, v.1, v.2.as_deref(), v.3.as_deref()),
            (false, "block", Some("gambling"), Some("Students"))
        );
        assert!(verdict(&p, sf, "www.casino.example").0);
        assert!(verdict(&p, "198.51.100.1".parse().unwrap(), "www.casino.example").0); // no group: unfiltered
        assert_eq!(verdict(&p, st, "dns.google").1, "block"); // encrypted DNS
        p.audit = true;
        let v = verdict(&p, st, "casino.example");
        assert_eq!((v.0, v.1), (true, "audit"));
        p.audit = false;
        for g in &mut p.groups {
            g.actions
                .insert("gambling".into(), crate::policy::Act::Warn);
        }
        assert_eq!(verdict(&p, st, "casino.example").1, "warn");
        p.passes.grant(st, "casino.example", 60);
        let v = verdict(&p, st, "casino.example");
        assert_eq!(
            (v.0, v.1, v.2.as_deref()),
            (true, "allow", Some("gambling"))
        );
        assert_eq!(
            connect_name(&p, st, "www.google.com"),
            "forcesafesearch.google.com"
        );
        assert_eq!(connect_name(&p, sf, "www.google.com"), "www.google.com");
        assert_eq!(connect_name(&p, st, "example.org"), "example.org");
    }

    /// A server that answers every connection with `answer` and hands over what it was sent.
    fn stub(answer: &'static [u8]) -> (SocketAddr, std::sync::mpsc::Receiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                s.set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    // a whole request: the head and its Content-Length body
                    if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n")
                        && answer != b""
                    {
                        let head = String::from_utf8_lossy(&got[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if got.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                let _ = s.write_all(answer);
                let _ = tx.send(got);
            }
        });
        (addr, rx)
    }

    fn ask(port: u16, req: &[u8]) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::parse(
            "[[group]]\nname = \"Students\"\nsubnets = [\"127.0.0.0/8\"]\nblock_categories = [\"gambling\"]",
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("gambling", "casino.example");
        // virus scanning on (a stand-in clamd): the answers below are files to it, scanned and found clean
        p.scan = crate::scan::Scan {
            on: true,
            socket: crate::scan::tests::fake_clamd(dir.path()),
            ..Default::default()
        };
        let mut eicar = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\n\r\n",
            crate::scan::tests::EICAR.len()
        )
        .into_bytes();
        eicar.extend_from_slice(crate::scan::tests::EICAR);
        let (bad, _bad_rx) = stub(Box::leak(eicar.into_boxed_slice()));
        let (site, site_rx) = stub(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nKeep-Alive: timeout=5\r\nConnection: keep-alive\r\n\r\nok");
        let (bp, bp_rx) = stub(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\n\r\nblocked");
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let pac = dir.path().join("proxy.pac");
        fs::write(
            &pac,
            "function FindProxyForURL(u, h) { return \"PROXY %ADDR%:3128; DIRECT\"; }",
        )
        .unwrap();
        let conf = dir.path().join("proxy.json");
        fs::write(
            &conf,
            serde_json::json!({"enabled": true, "port": port, "allow": [], "blockpage": bp.to_string(),
                "pac_file": pac, "connect_ports": [443, site.port()]})
            .to_string(),
        )
        .unwrap();
        let log = dir.path().join("flows.jsonl");
        let mut sh = Shared::new(
            Arc::new(RwLock::new(p)),
            log.clone(),
            Arc::new(AtomicU64::new(0)),
        );
        sh.dial_local = true;
        spawn(conf, Arc::new(sh));
        let t0 = Instant::now();
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(5), "proxy did not start");
            std::thread::sleep(Duration::from_millis(50));
        }

        // plain HTTP, allowed: origin-form upstream, our Host, Connection: close both ways
        let r = ask(port, format!("GET http://127.0.0.1:{}/a?b HTTP/1.1\r\nHost: evil.example\r\nProxy-Connection: keep-alive\r\nX-WSA-Client: 1.2.3.4\r\n\r\n", site.port()).as_bytes());
        assert!(
            r.starts_with("HTTP/1.1 200 OK\r\n") && r.ends_with("\r\n\r\nok"),
            "{r}"
        );
        assert!(
            r.contains("Connection: close")
                && !r.contains("keep-alive")
                && !r.contains("Keep-Alive"),
            "{r}"
        );
        let up = String::from_utf8(site_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(
            up.starts_with(&format!(
                "GET /a?b HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
                site.port()
            )),
            "{up}"
        );
        assert!(
            !up.contains("evil.example")
                && !up.contains("Proxy-Connection")
                && !up.contains("X-WSA-Client"),
            "{up}"
        );

        // a body by Content-Length
        let r = ask(
            port,
            format!(
                "POST http://127.0.0.1:{}/f HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
                site.port()
            )
            .as_bytes(),
        );
        assert!(r.ends_with("ok"), "{r}");
        let up = String::from_utf8(site_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(up.ends_with("\r\n\r\nhello"), "{up}");

        // plain HTTP, blocked: the block page answers, told who asked
        let r = ask(
            port,
            b"GET http://www.casino.example/x HTTP/1.1\r\nHost: www.casino.example\r\n\r\n",
        );
        assert!(
            r.starts_with("HTTP/1.1 403") && r.ends_with("blocked"),
            "{r}"
        );
        let up = String::from_utf8(bp_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(
            up.starts_with("GET /x HTTP/1.1\r\nHost: www.casino.example\r\n")
                && up.contains("X-WSA-Client: 127.0.0.1\r\n"),
            "{up}"
        );

        // plain HTTP, a file with a virus: the block page naming the file and the virus, logged
        let r = ask(
            port,
            format!(
                "GET http://127.0.0.1:{}/get/report.zip HTTP/1.1\r\n\r\n",
                bad.port()
            )
            .as_bytes(),
        );
        assert!(r.ends_with("blocked"), "{r}");
        let up = String::from_utf8(bp_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(
            up.contains(
                "X-WSA-Download: category=virus; file=report.zip; virus=Eicar-Test-Signature\r\n"
            ),
            "{up}"
        );

        // HTTPS: a blocked name is refused; a port outside the list too
        assert!(
            ask(port, b"CONNECT casino.example:443 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 403")
        );
        assert!(ask(port, b"CONNECT example.org:22 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 403"));

        // HTTPS: an allowed name whose handshake names a blocked site is cut off before anything reaches it
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut req = format!("CONNECT localhost:{} HTTP/1.1\r\n\r\n", site.port()).into_bytes();
        req.extend(crate::tls::tests::hello_record("www.casino.example", 0));
        s.write_all(&req).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
        assert!(
            site_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .is_empty()
        );

        // HTTPS: allowed both ways, the handshake goes through
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut req = format!("CONNECT localhost:{} HTTP/1.1\r\n\r\n", site.port()).into_bytes();
        let hello = crate::tls::tests::hello_record("fine.example", 0);
        req.extend(&hello);
        s.write_all(&req).unwrap();
        assert_eq!(site_rx.recv_timeout(Duration::from_secs(5)).unwrap(), hello);
        drop(s);

        // the browser setup file, with the address the browser used
        let r = ask(port, b"GET /proxy.pac HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(
            r.contains("application/x-ns-proxy-autoconfig")
                && r.contains("PROXY 127.0.0.1:3128; DIRECT"),
            "{r}"
        );
        assert!(ask(port, b"GET /other HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        assert!(ask(port, b"nonsense\r\n\r\n").starts_with("HTTP/1.1 400"));

        // everything is in the connection log
        std::thread::sleep(Duration::from_millis(300));
        let lines: Vec<serde_json::Value> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let has = |proto: &str, site: &str, action: &str| {
            lines
                .iter()
                .any(|l| l["proto"] == proto && l["sni"] == site && l["action"] == action)
        };
        assert!(has("http", "127.0.0.1", "allow") && has("http", "127.0.0.1", "end"));
        assert!(has("http", "www.casino.example", "block"));
        assert!(lines.iter().any(|l| l["category"] == "virus"
            && l["virus"] == "Eicar-Test-Signature"
            && l["file"] == "report.zip"
            && l["action"] == "block"));
        assert!(has("proxy", "casino.example", "block"));
        assert!(has("proxy", "www.casino.example", "block"));
        assert!(has("proxy", "fine.example", "allow"));
        assert!(
            lines
                .iter()
                .all(|l| l["client"] == "127.0.0.1" && l["group"] == "Students"),
            "{lines:?}"
        );
    }
}
