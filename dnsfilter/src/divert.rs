//! HTTPS inspection on the bridge (opt-in, Settings, HTTPS inspection, "On the bridge"): HTTPS from devices in
//! inspected groups is taken off the bridge and handed to this program, which treats it like a proxy connection
//! (inspect::serve). No device settings are needed beyond trusting the CA.
//!
//! How, with a bridge that has no address of its own on the network (only a private, never-announced 169.254
//! address, which the kernel's reverse-path check needs):
//! - The devices to inspect are in the nftables sets `clients4` (filled here as devices are seen; each entry
//!   checked against the policy again every few seconds). A device's first HTTPS connection after it joins the set
//!   loses its first packet (its retry, a second later, is the first to be inspected).
//! - Their new IPv4 connections to port 443 are re-addressed (DNAT, through br_netfilter) to ADDR:PORT on this
//!   box; the real destination comes back from the connection table (SO_ORIGINAL_DST).
//! - Answers leave through the bridge to the LAN port only, to the device's own MAC address (learned from its
//!   packets): the bridge has no address and no neighbours of its own, so a fixed placeholder gateway is used
//!   for routing and the bridge puts the right MAC address in.
//! - Their QUIC (UDP 443) is dropped (browsers use HTTPS over TCP instead), and so is their IPv6 HTTPS (browsers
//!   use IPv4 instead; inspection is IPv4 only for now).
//! - The site is reached from this box's own (management) address, like the proxy does.
//!
//! Fail-open: the rules are removed when this program stops (systemd ExecStopPost) or inspection on the bridge is
//! turned off, and nothing is diverted for a device unless its set entry was added by this program.

use crate::proxy::{self, Shared};
use crate::tls::{self, Hello};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};

/// Inspection on the bridge is running: warned sites are then shown their warning page inside the connection
/// (DNS answers them with their real address; see `dnsrw`), so Continue lets the next connection straight through.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Is inspection on the bridge running now?
pub fn running() -> bool {
    RUNNING.load(Ordering::Relaxed)
}
use std::time::{Duration, Instant};

/// Where diverted connections arrive (an address on the loopback device; never reachable from outside).
pub const ADDR: Ipv4Addr = Ipv4Addr::new(169, 254, 87, 2);
/// The bridge's own private address: without any address the kernel's reverse-path check (rp_filter, on in
/// Debian) refuses what arrives on it. Never announced (arp_ignore 8: the bridge answers no ARP at all).
pub const BRIDGE_ADDR: Ipv4Addr = Ipv4Addr::new(169, 254, 87, 3);
pub const PORT: u16 = 15443;
/// Packet mark of the answers (routing table MARK sends them to the bridge).
pub const MARK: u32 = 0x5756;
/// A placeholder next hop on the bridge, with a fixed MAC address the bridge replaces.
const GATEWAY: &str = "169.254.87.1";
const GATEWAY_MAC: &str = "02:57:53:00:00:01";
pub const TABLE: &str = "wsa_inspect";
/// Set entries last this long without traffic (each packet of a diverted device renews its entry, and the device is
/// added again within REFRESH). They used to run out 8 hours after a device was first added, whatever it was doing:
/// its open connections then went past the box mid-stream (broken for the device, left open here).
const SET_TIMEOUT: &str = "8h";
/// A device already added is added again after this long (in case its entry ran out while it was quiet).
const REFRESH: Duration = Duration::from_secs(3600);
/// A device's first connections are dropped (to be retried and diverted) only this long after it was added.
const SETTLE: Duration = Duration::from_secs(3);

/// Does the bridge carry the box's management address (a two-port box, `mgmt=` in the bridge state file)?
fn mgmt_on_bridge() -> bool {
    std::fs::read_to_string("/etc/wsa/bridge")
        .map(|t| t.lines().any(|l| l.starts_with("mgmt=")))
        .unwrap_or(false)
}

/// The bridge's own MAC address (frames to it are delivered to this box).
fn bridge_mac() -> Option<String> {
    std::fs::read_to_string("/sys/class/net/br0/address")
        .ok()
        .map(|m| m.trim().to_string())
        .filter(|m| m.len() == 17 && m.bytes().all(|b| b.is_ascii_hexdigit() || b == b':'))
}

/// The firewall rules for the LAN port `lan` (`mac`: the bridge's own address).
pub fn ruleset(lan: &str, mac: &str) -> String {
    format!(
        r#"table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
	set clients4 {{ type ipv4_addr; flags dynamic,timeout; timeout {SET_TIMEOUT}; }}
	chain pre {{
		type nat hook prerouting priority dstnat; policy accept;
		iifname "br0" ip saddr @clients4 tcp dport 443 update @clients4 {{ ip saddr }} counter dnat ip to {ADDR}:{PORT}
	}}
}}
table bridge {TABLE}
delete table bridge {TABLE}
table bridge {TABLE} {{
	set clients4 {{ type ipv4_addr; flags dynamic,timeout; timeout {SET_TIMEOUT}; }}
	set clients6 {{ type ipv6_addr; flags timeout; timeout {SET_TIMEOUT}; }}
	map mac4 {{ type ipv4_addr : ether_addr; flags dynamic,timeout; timeout {SET_TIMEOUT}; }}
	chain pre {{
		type filter hook prerouting priority -300; policy accept;
		iifname "{lan}" ip saddr @clients4 tcp dport 443 update @clients4 {{ ip saddr }} update @mac4 {{ ip saddr : ether saddr }} ether daddr set {mac} counter
	}}
	chain hold {{
		type filter hook forward priority -300; policy accept;
		iifname "{lan}" ip saddr @clients4 udp dport 443 counter drop
		iifname "{lan}" ip6 saddr @clients6 meta l4proto {{ tcp, udp }} th dport 443 counter drop
	}}
	chain answers {{
		type filter hook output priority 0; policy accept;
		meta mark {MARK:#x} oifname != "{lan}" counter drop
		meta mark {MARK:#x} ether daddr set ip daddr map @mac4 counter
	}}
}}
"#
    )
}

fn run(cmd: &str, args: &[&str], input: Option<&str>) -> Result<(), String> {
    let mut c = Command::new(cmd);
    c.args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("{cmd}: {e}"))?;
    if let (Some(t), Some(mut w)) = (input, child.stdin.take()) {
        let _ = w.write_all(t.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{cmd} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Routing for the answers, the arrival address, and the rules.
fn setup(lan: &str, mac: &str) -> Result<(), String> {
    setup_net()?;
    run("nft", &["-f", "-"], Some(&ruleset(lan, mac)))
}

/// The addresses and routing (also put back if the network service removes them).
fn setup_net() -> Result<(), String> {
    let table = MARK.to_string();
    let mark = format!("{MARK:#x}");
    // the bridge stays silent: no ARP answers, no address announcements. A two-port box has its management
    // address on the bridge, which must still answer ARP for it (1: only for addresses on the bridge itself).
    let ignore = if mgmt_on_bridge() { "1" } else { "8" };
    std::fs::write("/proc/sys/net/ipv4/conf/br0/arp_ignore", ignore)
        .map_err(|e| format!("br0 arp_ignore: {e}"))?;
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/br0/arp_announce", "2");
    run(
        "ip",
        &[
            "addr",
            "replace",
            &format!("{BRIDGE_ADDR}/32"),
            "dev",
            "br0",
            "scope",
            "link",
        ],
        None,
    )?;
    run(
        "ip",
        &["addr", "replace", &format!("{ADDR}/32"), "dev", "lo"],
        None,
    )?;
    while run(
        "ip",
        &["rule", "del", "fwmark", &mark, "lookup", &table],
        None,
    )
    .is_ok()
    {}
    run(
        "ip",
        &[
            "rule", "add", "fwmark", &mark, "lookup", &table, "pref", &table,
        ],
        None,
    )?;
    run(
        "ip",
        &[
            "neigh",
            "replace",
            GATEWAY,
            "lladdr",
            GATEWAY_MAC,
            "dev",
            "br0",
            "nud",
            "permanent",
        ],
        None,
    )?;
    run(
        "ip",
        &[
            "route", "replace", "default", "via", GATEWAY, "dev", "br0", "onlink", "table", &table,
        ],
        None,
    )?;
    // devices' addresses are routed elsewhere (the management port): the loose check is what applies
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/br0/rp_filter", "0");
    Ok(())
}

/// Are the addresses still there?
fn net_ok() -> bool {
    let l = proxy::local_addrs();
    l.contains(&IpAddr::V4(ADDR)) && l.contains(&IpAddr::V4(BRIDGE_ADDR))
}

/// Remove the rules (nothing is diverted any more).
pub fn teardown() {
    let _ = run("nft", &["delete", "table", "inet", TABLE], None);
    let _ = run("nft", &["delete", "table", "bridge", TABLE], None);
    if proxy::local_addrs().contains(&IpAddr::V4(BRIDGE_ADDR)) {
        let _ = run(
            "ip",
            &["addr", "del", &format!("{BRIDGE_ADDR}/32"), "dev", "br0"],
            None,
        );
    }
}

enum Msg {
    Add(IpAddr),
}

/// The devices being diverted, and the thread that keeps the firewall sets in step.
pub struct Divert {
    /// The rules are loaded (else nothing is diverted and no packet is held back).
    pub on: AtomicBool,
    /// Devices in the sets, and when they were added.
    known: Mutex<HashMap<IpAddr, Instant>>,
    tx: SyncSender<Msg>,
}

impl Divert {
    /// A device on the LAN side opens a TCP connection to port 443. true: drop this first packet (the device is
    /// being added for inspection; its retry is diverted).
    pub fn syn(&self, ip: IpAddr, sh: &Shared) -> bool {
        if !self.on.load(Ordering::Relaxed) || !inspected(ip, sh) {
            return false;
        }
        let now = Instant::now();
        let Ok(mut k) = self.known.lock() else {
            return false;
        };
        match k.get(&ip) {
            // added a while ago: add it again (its entry may have run out while it was quiet); this connection passes
            Some(t) if now.duration_since(*t) >= REFRESH => {
                if self.tx.try_send(Msg::Add(ip)).is_ok() {
                    k.insert(ip, now);
                }
                false
            }
            // just added: the set may not have it yet
            Some(t) => now.duration_since(*t) < SETTLE,
            None => {
                if self.tx.try_send(Msg::Add(ip)).is_err() {
                    return false;
                }
                k.insert(ip, now);
                true
            }
        }
    }
}

/// Is this device in a group inspected on the bridge?
fn inspected(ip: IpAddr, sh: &Shared) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() || sh.local.read().is_ok_and(|l| l.contains(&ip)) {
        return false;
    }
    let Some(ins) = sh.inspect.read().ok().and_then(|g| g.clone()) else {
        return false;
    };
    if !ins.conf.bridge {
        return false;
    }
    let Ok(p) = sh.policy.read() else {
        return false;
    };
    ins.group(p.group_for(ip).map(|g| g.name.as_str()))
}

fn set_cmd(op: &str, ip: IpAddr) -> Vec<(String, Vec<String>)> {
    let el = match ip {
        IpAddr::V4(a) => format!("{{ {a} }}"),
        IpAddr::V6(a) => format!("{{ {a} }}"),
    };
    let fams: &[&str] = match ip {
        IpAddr::V4(_) => &["inet", "bridge"],
        IpAddr::V6(_) => &["bridge"],
    };
    let set = if ip.is_ipv4() { "clients4" } else { "clients6" };
    fams.iter()
        .map(|f| {
            (
                "nft".to_string(),
                vec![
                    op.to_string(),
                    "element".into(),
                    f.to_string(),
                    TABLE.into(),
                    set.into(),
                    el.clone(),
                ],
            )
        })
        .collect()
}

fn set_op(op: &str, ip: IpAddr) -> Result<(), String> {
    for (c, a) in set_cmd(op, ip) {
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        run(&c, &a, None)?;
    }
    Ok(())
}

/// Start: the listener for diverted connections and the thread that keeps the rules and sets in step with the
/// settings. `lan`: the LAN port's name (None: no bridge, nothing to do).
pub fn spawn(sh: Arc<Shared>, lan: Option<String>) -> Arc<Divert> {
    let (tx, rx) = sync_channel::<Msg>(256);
    let d = Arc::new(Divert {
        on: AtomicBool::new(false),
        known: Mutex::new(HashMap::new()),
        tx,
    });
    let Some(lan) = lan else {
        return d;
    };
    let dd = Arc::clone(&d);
    let sh2 = Arc::clone(&sh);
    std::thread::spawn(move || {
        let mut listening = false;
        let mut mac_used = String::new();
        let mut last = Instant::now() - Duration::from_secs(60);
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Msg::Add(ip)) => {
                    if let Err(e) = set_op("add", ip) {
                        eprintln!("wsa-dns: inspection on the bridge: {e}");
                        if let Ok(mut k) = dd.known.lock() {
                            k.remove(&ip);
                        }
                    }
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return,
            }
            if last.elapsed() < Duration::from_secs(5) {
                continue;
            }
            last = Instant::now();
            let want = sh2
                .inspect
                .read()
                .ok()
                .and_then(|g| g.clone())
                .is_some_and(|i| i.conf.bridge);
            let on = dd.on.load(Ordering::Relaxed);
            if want && !on {
                // (the arrival address must exist before the listener can bind it: rules first)
                mac_used = bridge_mac().unwrap_or_default();
                match setup(&lan, &mac_used) {
                    Ok(()) => {
                        if !listening {
                            match listen(Arc::clone(&sh2)) {
                                Ok(()) => listening = true,
                                Err(e) => eprintln!(
                                    "wsa-dns: inspection on the bridge: {ADDR}:{PORT}: {e}"
                                ),
                            }
                        }
                        if listening {
                            eprintln!("wsa-dns: HTTPS inspection on the bridge (LAN port {lan})");
                            if let Ok(mut k) = dd.known.lock() {
                                k.clear();
                            }
                            dd.on.store(true, Ordering::Relaxed);
                            RUNNING.store(true, Ordering::Relaxed);
                        } else {
                            teardown();
                        }
                    }
                    Err(e) => {
                        eprintln!("wsa-dns: inspection on the bridge not started: {e}");
                        teardown();
                    }
                }
            } else if !want && on {
                dd.on.store(false, Ordering::Relaxed);
                RUNNING.store(false, Ordering::Relaxed);
                teardown();
                if let Ok(mut k) = dd.known.lock() {
                    k.clear();
                }
                eprintln!("wsa-dns: HTTPS inspection on the bridge off");
            } else if on && bridge_mac().unwrap_or_default() != mac_used {
                // the bridge's address changed (ports added or replaced): load the rules again
                dd.on.store(false, Ordering::Relaxed);
                last = Instant::now() - Duration::from_secs(60);
            } else if on && !net_ok() {
                if let Err(e) = setup_net() {
                    eprintln!("wsa-dns: inspection on the bridge: {e}");
                }
            } else if on {
                // devices whose group changed (or is no longer inspected) leave the sets
                let gone: Vec<IpAddr> = dd
                    .known
                    .lock()
                    .map(|k| k.keys().copied().collect::<Vec<IpAddr>>())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|ip| !inspected(*ip, &sh2))
                    .collect();
                for ip in gone {
                    let _ = set_op("delete", ip);
                    if let Ok(mut k) = dd.known.lock() {
                        k.remove(&ip);
                    }
                }
            }
        }
    });
    d
}

/// Diverted connections open at once (each holds two sockets and a thread).
const MAX_CONNECTIONS: usize = 8192;

fn listen(sh: Arc<Shared>) -> io::Result<()> {
    let l = TcpListener::bind(SocketAddrV4::new(ADDR, PORT))?;
    let mark = MARK as libc::c_int;
    // SAFETY: setsockopt on our own socket with a pointer to a live int.
    let rc = unsafe {
        libc::setsockopt(
            l.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    std::thread::spawn(move || {
        for s in l.incoming() {
            let s = match s {
                Ok(s) => s,
                Err(e) => {
                    crate::fdwatch::note(&e);
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            if crate::fdwatch::BRIDGE_CONNS.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                // closed at once: the device tries again (and the busiest moments pass)
                continue;
            }
            let held = crate::fdwatch::Held::new(&crate::fdwatch::BRIDGE_CONNS);
            let sh = Arc::clone(&sh);
            let _ = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let _held = held;
                    if let Ok(peer) = s.peer_addr() {
                        serve(s, peer, &sh);
                    }
                });
        }
    });
    Ok(())
}

/// Where the device was really connecting to (the connection table keeps it).
pub fn original_dst(s: &TcpStream) -> Option<SocketAddr> {
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: SO_ORIGINAL_DST (80) fills a sockaddr_in of `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_IP,
            80,
            &mut a as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || a.sin_family as i32 != libc::AF_INET {
        return None;
    }
    Some(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
        u16::from_be(a.sin_port),
    )))
}

/// One diverted connection: the site name from its TLS handshake, the policy, then the block page, inspection,
/// or (exempt sites) passed on unopened.
fn serve(client: TcpStream, peer: SocketAddr, sh: &Shared) {
    let ip = peer.ip().to_canonical();
    let Some(dst) = original_dst(&client) else {
        return;
    };
    serve_to(client, ip, dst, sh);
}

pub(crate) fn serve_to(mut client: TcpStream, ip: IpAddr, dst: SocketAddr, sh: &Shared) {
    let Some((first, sni, ech)) = read_hello(&mut client) else {
        return;
    };
    serve_hello(client, first, sni, ech, ip, dst, sh, true);
}

/// The device's TLS greeting: what it sent so far, the site name (lower case) and whether it used ECH.
/// None when nothing came.
pub(crate) fn read_hello(client: &mut TcpStream) -> Option<(Vec<u8>, Option<String>, bool)> {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let mut first = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let mut hello = Hello::Incomplete;
    while hello == Hello::Incomplete && first.len() < 64 * 1024 {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => first.extend_from_slice(&buf[..n]),
        }
        hello = tls::parse(&first);
    }
    if first.is_empty() {
        return None;
    }
    let (sni, ech) = match &hello {
        Hello::Complete(h) => (
            h.sni
                .as_deref()
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase()),
            h.ech,
        ),
        _ => (None, false),
    };
    Some((first, sni, ech))
}

/// After the greeting: the block page, inspection, or (exempt sites) passed on unopened. `bridge`: only when
/// inspection on the bridge is on (the bridge's own connections); false: whenever the device's group is inspected
/// (a connection to the box's own address, blockhttps.rs).
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_hello(
    client: TcpStream,
    first: Vec<u8>,
    sni: Option<String>,
    ech: bool,
    ip: IpAddr,
    dst: SocketAddr,
    sh: &Shared,
    bridge: bool,
) {
    let blockpage = sh
        .conf
        .read()
        .map(|c| c.blockpage)
        .unwrap_or_else(|_| proxy::ProxyConf::default().blockpage);
    let ins = sh.inspect.read().ok().and_then(|g| g.clone());
    let site = sni.clone().unwrap_or_else(|| dst.ip().to_string());
    let (ok, action, category, group) = match &sni {
        Some(n) => match sh.policy.read() {
            Ok(p) => proxy::verdict_url(&p, ip, n, None),
            Err(_) => return,
        },
        None => match sh.policy.read() {
            Ok(p) => (true, "allow", None, p.group_for(ip).map(|g| g.name.clone())),
            Err(_) => return,
        },
    };
    let inspected = sni.is_some()
        && ins
            .as_ref()
            .is_some_and(|i| (i.conf.bridge || !bridge) && i.group(group.as_deref()));
    if !ok {
        proxy::log_conn(
            sh, ip, None, 443, "https", &site, &group, action, &category, ech,
        );
        if let (true, Some(ins)) = (inspected, &ins) {
            let who = crate::inspect::Who {
                sh,
                ip,
                site: &site,
                group: &group,
                blockpage,
                log_paths: ins.conf.log_paths,
                log_searches: ins.conf.log_searches,
            };
            crate::inspect::block_page(ins, &who, client, first);
        } else {
            let _ = client.shutdown(Shutdown::Both);
        }
        return;
    }
    let local = sh.local.read().map(|l| l.clone()).unwrap_or_default();
    if !sh.dial_local && proxy::forbidden(dst.ip(), &local) {
        return;
    }
    let Ok(mut up) = TcpStream::connect_timeout(&dst, Duration::from_secs(10)) else {
        return;
    };
    let _ = up.set_nodelay(true);
    // both legs: keepalive, and closed together when one ends, both go quiet, or the device has too many
    let _watched = crate::fdwatch::watch(ip, &client, &up);
    let started = Instant::now();
    if let (true, Some(ins)) = (inspected, &ins)
        && ins.exempt(&site).is_none()
    {
        proxy::log_conn(
            sh,
            ip,
            Some(dst),
            443,
            "https",
            &site,
            &group,
            action,
            &category,
            ech,
        );
        let who = crate::inspect::Who {
            sh,
            ip,
            site: &site,
            group: &group,
            blockpage,
            log_paths: ins.conf.log_paths,
            log_searches: ins.conf.log_searches,
        };
        let (a, b) = crate::inspect::serve(ins, &who, client, first, up);
        proxy::log_end(sh, ip, dst, "https", &site, &group, a, b, started);
        return;
    }
    // not opened (exempt, or no site name): passed on as it is
    proxy::log_conn(
        sh,
        ip,
        Some(dst),
        443,
        "tls",
        &site,
        &group,
        action,
        &category,
        ech,
    );
    if up.write_all(&first).is_err() {
        return;
    }
    let (a, b) = proxy::pipe(client, up);
    proxy::log_end(
        sh,
        ip,
        dst,
        "tls",
        &site,
        &group,
        a + first.len() as u64,
        b,
        started,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_name_the_lan_port() {
        let r = ruleset("enp3s0", "02:00:00:00:00:09");
        assert!(r.contains(r#"iifname "enp3s0" ip saddr @clients4 tcp dport 443 update @clients4 { ip saddr } update @mac4"#));
        assert!(r.contains("ether daddr set 02:00:00:00:00:09 counter"));
        assert!(r.contains("update @clients4 { ip saddr } counter dnat ip to 169.254.87.2:15443"));
        assert!(r.contains("set clients4 { type ipv4_addr; flags dynamic,timeout; timeout 8h; }"));
        assert!(r.contains(r#"meta mark 0x5756 oifname != "enp3s0" counter drop"#));
        let c = set_cmd("add", "10.1.2.3".parse().unwrap());
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0].1.join(" "),
            "add element inet wsa_inspect clients4 { 10.1.2.3 }"
        );
        let c = set_cmd("delete", "2001:db8::5".parse().unwrap());
        assert_eq!(
            c[0].1.join(" "),
            "delete element bridge wsa_inspect clients6 { 2001:db8::5 }"
        );
    }
}
