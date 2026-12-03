//! Apps: recognising programs and services on the network, so a group can allow or block them.
//!
//! Three ways, strongest first:
//! - site names (DNS and the TLS / QUIC site name): the app's own list of names in apps.json;
//! - protocol greetings: the first bytes a program sends, written from each protocol's public specification
//!   (BitTorrent BEP 3/5/15/29, RFC 4253 for SSH, ITU-T T.123 / X.224 for Remote Desktop, the WireGuard
//!   paper, OpenVPN's protocol documentation, the Minecraft protocol wiki); see `greeting`;
//! - ports: a rough match the admin turns on per app ("app:<id>:ports" in a group's block list), because
//!   other programs can use the same ports.
//!
//! Protected apps (Teams, Zoom, Microsoft 365, updates...) come first: a connection to an address that a
//! protected app's name resolved to (or one of the ranges it publishes) is never stopped by another app's rule.

use ipnet::IpNet;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::lists::DomainLists;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
pub struct PortRange {
    pub proto: Proto,
    pub from: u16,
    pub to: u16,
}

fn port_range(s: &str) -> Option<PortRange> {
    let (p, ports) = s.split_once(':')?;
    let proto = match p {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return None,
    };
    let (a, b) = ports.split_once('-').unwrap_or((ports, ports));
    let (from, to) = (a.parse().ok()?, b.parse().ok()?);
    (from <= to && from > 0).then_some(PortRange { proto, from, to })
}

#[derive(Debug, Deserialize)]
struct FileDef {
    id: String,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    detect: Vec<String>,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    ranges: Vec<IpNet>,
    #[serde(default)]
    protected: bool,
}

#[derive(Debug, Deserialize)]
struct File {
    apps: Vec<FileDef>,
}

/// The admin's changes (web UI): which apps are protected besides / instead of the built-in ones.
#[derive(Debug, Default, Deserialize)]
struct Local {
    #[serde(default)]
    protect: Vec<String>,
    #[serde(default)]
    unprotect: Vec<String>,
}

#[derive(Default)]
pub struct Apps {
    names: DomainLists,
    protected: HashSet<String>,
    ranges: Vec<(IpNet, String)>,
    /// greeting id -> app id
    greetings: HashMap<String, String>,
    ports: Vec<(PortRange, String)>,
    pub count: usize,
}

impl Apps {
    pub fn load(file: &Path, local: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let f: File =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        let local: Local = std::fs::read_to_string(local)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Ok(Self::build(f, local))
    }

    fn build(f: File, local: Local) -> Self {
        let mut a = Apps::default();
        for d in f.apps {
            for n in &d.names {
                a.names.add_domain(&d.id, n);
            }
            for g in &d.detect {
                a.greetings.insert(g.clone(), d.id.clone());
            }
            for p in d.ports.iter().filter_map(|p| port_range(p)) {
                a.ports.push((p, d.id.clone()));
            }
            let protected =
                (d.protected || local.protect.contains(&d.id)) && !local.unprotect.contains(&d.id);
            if protected {
                for r in &d.ranges {
                    a.ranges.push((*r, d.id.clone()));
                }
                a.protected.insert(d.id.clone());
            }
            a.count += 1;
        }
        a
    }

    #[cfg(test)]
    pub fn from_json(text: &str) -> Self {
        Self::build(serde_json::from_str(text).unwrap(), Local::default())
    }

    /// The app a site name belongs to.
    pub fn by_name(&self, name: &str) -> Option<&str> {
        self.names.lookup(name)
    }

    pub fn by_name_entry(&self, name: &str) -> Option<(String, &str)> {
        self.names.lookup_entry(name)
    }

    pub fn is_protected(&self, app: &str) -> bool {
        self.protected.contains(app)
    }

    /// The app a program's first bytes belong to.
    pub fn by_greeting(&self, proto: Proto, payload: &[u8]) -> Option<&str> {
        let g = greeting(proto, payload)?;
        self.greetings.get(g).map(String::as_str)
    }

    /// Apps listed for this port (a rough guess: only used where the admin turned it on).
    pub fn by_port(&self, proto: Proto, port: u16) -> impl Iterator<Item = &str> {
        self.ports
            .iter()
            .filter(move |(r, _)| r.proto == proto && (r.from..=r.to).contains(&port))
            .map(|(_, id)| id.as_str())
    }

    /// The protected app an address belongs to: one of its published ranges, or recently looked up.
    pub fn protected_ip(&self, ip: IpAddr, seen: &ProtectedIps) -> Option<String> {
        if let Some((_, id)) = self.ranges.iter().find(|(n, _)| n.contains(&ip)) {
            return Some(id.clone());
        }
        seen.get(ip)
    }
}

/// Addresses that names of protected apps resolved to (from the DNS answers we see), for an hour.
#[derive(Clone, Default)]
pub struct ProtectedIps(Arc<Mutex<HashMap<IpAddr, (Instant, String)>>>);

const PROTECT_FOR: Duration = Duration::from_secs(3600);

impl ProtectedIps {
    pub fn add(&self, ip: IpAddr, app: &str) {
        if let Ok(mut m) = self.0.lock() {
            let now = Instant::now();
            if m.len() > 50_000 {
                m.retain(|_, (t, _)| now.duration_since(*t) < PROTECT_FOR);
            }
            m.insert(ip, (now, app.to_string()));
        }
    }

    pub fn get(&self, ip: IpAddr) -> Option<String> {
        let m = self.0.lock().ok()?;
        let (t, app) = m.get(&ip)?;
        (t.elapsed() < PROTECT_FOR).then(|| app.clone())
    }
}

/// A group's exceptions to its app rules ("app_except" in filter.toml, entries "<app>=<site or address>"):
/// your own IT company's ScreenConnect while ScreenConnect is blocked for everyone else.
#[derive(Default)]
pub struct AppExcept {
    names: HashMap<String, DomainLists>,
    nets: Vec<(IpNet, String)>,
}

impl AppExcept {
    pub fn parse(entries: &[String], warn: &mut dyn FnMut(String)) -> Self {
        let mut x = AppExcept::default();
        for e in entries {
            let Some((app, what)) = e.split_once('=') else {
                warn(format!(
                    "app_except {e:?}: expected app=site or app=address"
                ));
                continue;
            };
            let (app, what) = (app.trim().to_string(), what.trim());
            if let Ok(n) = what.parse::<IpNet>() {
                x.nets.push((n, app));
            } else if let Ok(ip) = what.parse::<IpAddr>() {
                x.nets.push((IpNet::from(ip), app));
            } else {
                x.names.entry(app).or_default().add_domain("except", what);
            }
        }
        x
    }

    /// Is this site name excepted from `app`'s rules?
    pub fn name(&self, app: &str, name: &str) -> bool {
        self.names
            .get(app)
            .is_some_and(|l| l.lookup(name).is_some())
    }

    /// Apps whose exceptions cover this site name (its addresses are then excepted too).
    pub fn apps_for_name<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.names
            .iter()
            .filter(move |(_, l)| l.lookup(name).is_some())
            .map(|(a, _)| a.as_str())
    }

    /// Is a connection to this address excepted from `app`'s rules (a listed address, or one an
    /// excepted name resolved to for this group)?
    pub fn ip(&self, app: &str, ip: IpAddr, group: &str, seen: &ExceptIps) -> bool {
        self.nets.iter().any(|(n, a)| a == app && n.contains(&ip)) || seen.has(ip, group, app)
    }
}

/// Addresses that excepted names resolved to, per group and app, for an hour.
#[derive(Clone, Default)]
pub struct ExceptIps(Arc<Mutex<HashMap<ExceptKey, Instant>>>);

/// (address, group, app)
type ExceptKey = (IpAddr, String, String);

impl ExceptIps {
    pub fn add(&self, ip: IpAddr, group: &str, app: &str) {
        if let Ok(mut m) = self.0.lock() {
            let now = Instant::now();
            if m.len() > 50_000 {
                m.retain(|_, t| now.duration_since(*t) < PROTECT_FOR);
            }
            m.insert((ip, group.to_string(), app.to_string()), now);
        }
    }

    pub fn has(&self, ip: IpAddr, group: &str, app: &str) -> bool {
        self.0.lock().ok().is_some_and(|m| {
            m.get(&(ip, group.to_string(), app.to_string()))
                .is_some_and(|t| t.elapsed() < PROTECT_FOR)
        })
    }
}

/// Recognise a protocol from the first bytes the client sends. Each check is narrow on purpose: a wrong
/// guess here blocks someone's legitimate program.
pub fn greeting(proto: Proto, b: &[u8]) -> Option<&'static str> {
    match proto {
        Proto::Tcp => {
            // BitTorrent peer handshake (BEP 3): length 19, then the protocol name
            if b.starts_with(b"\x13BitTorrent protocol") {
                return Some("bittorrent");
            }
            // SSH (RFC 4253 section 4.2): the client's identification string
            if b.starts_with(b"SSH-2.0-") || b.starts_with(b"SSH-1.99-") {
                return Some("ssh");
            }
            // Remote Desktop: a TPKT header (version 3) whose length is this packet, then an X.224
            // Connection Request (code 0xE0)
            if b.len() >= 11
                && b[0] == 3
                && b[1] == 0
                && usize::from(u16::from_be_bytes([b[2], b[3]])) == b.len()
                && b[5] == 0xe0
            {
                return Some("rdp");
            }
            // OpenVPN over TCP: a 2-byte length of the rest, then a "hard reset" from the client
            // (opcode 7 or 10, key id 0) with no acknowledgements and packet id 0
            if b.len() >= 16 && usize::from(u16::from_be_bytes([b[0], b[1]])) == b.len() - 2 {
                let op = b[2] >> 3;
                if (op == 7 || op == 10) && b[2] & 7 == 0 && b[11] == 0 && b[12..16] == [0, 0, 0, 0]
                {
                    return Some("openvpn");
                }
            }
            // TeamViewer's own protocol: its packets start with one of two fixed markers
            if b.len() >= 4 && ((b[0] == 0x17 && b[1] == 0x24) || (b[0] == 0x11 && b[1] == 0x30)) {
                return Some("teamviewer");
            }
            if minecraft_handshake(b) {
                return Some("minecraft");
            }
            // VNC (RFB, RFC 6143 section 7.1.1): the server sends its version line first and the viewer
            // answers with the version it will use, exactly 12 bytes ("RFB 003.008\n"), before any
            // password or screen data
            if b.len() == 12
                && b.starts_with(b"RFB ")
                && b[11] == b'\n'
                && b[7] == b'.'
                && b[4..7].iter().chain(&b[8..11]).all(u8::is_ascii_digit)
            {
                return Some("vnc");
            }
            // crypto-mining programs: the Stratum protocol is JSON-RPC lines; the first one subscribes or
            // logs in to the pool (Bitcoin-style "mining.subscribe"/"mining.authorize", or a "login" that
            // names the miner program in "agent")
            if b.first() == Some(&b'{') && b.len() < 4096 {
                let has = |m: &[u8]| b.windows(m.len()).any(|x| x == m);
                if has(b"\"mining.subscribe\"")
                    || has(b"\"mining.authorize\"")
                    || (has(b"\"method\":\"login\"") && has(b"\"agent\""))
                {
                    return Some("stratum");
                }
            }
            // NetSupport Manager's gateway traffic: plain HTTP (even on port 443) that names the program in
            // its User-Agent
            if (b.starts_with(b"POST ") || b.starts_with(b"GET ")) && b.len() < 8192 {
                let m = b"User-Agent: NetSupport Manager";
                if b.windows(m.len()).any(|x| x.eq_ignore_ascii_case(m)) {
                    return Some("netsupport");
                }
            }
            None
        }
        Proto::Udp => {
            // WireGuard handshake initiation: type 1, three reserved zero bytes, always 148 bytes
            if b.len() == 148 && b[..4] == [1, 0, 0, 0] {
                return Some("wireguard");
            }
            // BitTorrent DHT (BEP 5): a bencoded query, response or error
            if b.starts_with(b"d1:") && b.len() < 1500 {
                let w = &b[..b.len().min(400)];
                if [b"1:y1:q".as_slice(), b"1:y1:r", b"1:y1:e"]
                    .iter()
                    .any(|m| w.windows(m.len()).any(|x| x == *m))
                    && w.windows(7).any(|x| x == b"2:id20:")
                {
                    return Some("bittorrent");
                }
            }
            // BitTorrent UDP tracker (BEP 15): connect request with the fixed protocol id
            if b.len() >= 16
                && b[..8] == [0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80]
                && b[8..12] == [0, 0, 0, 0]
            {
                return Some("bittorrent");
            }
            // uTP (BEP 29) connection start: type ST_SYN (4) version 1, no timestamp difference yet
            if (20..=80).contains(&b.len()) && b[0] == 0x41 && b[1] <= 2 && b[8..12] == [0, 0, 0, 0]
            {
                return Some("bittorrent");
            }
            // OpenVPN over UDP: a client "hard reset" (opcode 7 or 10, key id 0), no acknowledgements,
            // packet id 0 (servers with tls-auth / tls-crypt look different: use the port match for those)
            if (14..=400).contains(&b.len()) {
                let op = b[0] >> 3;
                if (op == 7 || op == 10) && b[0] & 7 == 0 && b[9] == 0 && b[10..14] == [0, 0, 0, 0]
                {
                    return Some("openvpn");
                }
            }
            None
        }
    }
}

/// A varint as Minecraft writes it: (value, bytes used).
fn varint(b: &[u8]) -> Option<(u32, usize)> {
    let mut v = 0u32;
    for (i, &x) in b.iter().enumerate().take(5) {
        v |= u32::from(x & 0x7f) << (7 * i);
        if x & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// Minecraft (Java edition) handshake: length, packet 0, protocol version, server name, port, next state.
fn minecraft_handshake(b: &[u8]) -> bool {
    let check = || -> Option<bool> {
        let (len, n) = varint(b)?;
        let body = b.get(n..n + len as usize)?;
        if body.first()? != &0 {
            return Some(false);
        }
        let (_, v) = varint(&body[1..])?;
        let mut i = 1 + v;
        let (hlen, h) = varint(&body[i..])?;
        i += h;
        let host = body.get(i..i + hlen as usize)?;
        if host.is_empty() || hlen > 255 || !host.iter().all(|c| c.is_ascii_graphic()) {
            return Some(false);
        }
        i += hlen as usize + 2; // the server's port
        Some(body.len() == i + 1 && (1..=3).contains(body.get(i)?))
    };
    check().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greetings() {
        let mut bt = b"\x13BitTorrent protocol".to_vec();
        bt.extend([0u8; 48]);
        assert_eq!(greeting(Proto::Tcp, &bt), Some("bittorrent"));
        assert_eq!(greeting(Proto::Tcp, b"RFB 003.008\n"), Some("vnc"));
        assert_eq!(greeting(Proto::Tcp, b"RFB 003.008 hello"), None);
        assert_eq!(
            greeting(
                Proto::Tcp,
                br#"{"id":1,"method":"mining.subscribe","params":["cgminer/4.10"]}"#
            ),
            Some("stratum")
        );
        assert_eq!(
            greeting(
                Proto::Tcp,
                br#"{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"x","pass":"x","agent":"XMRig/6.21"}}"#
            ),
            Some("stratum")
        );
        assert_eq!(
            greeting(Proto::Tcp, br#"{"method":"login","params":{"user":"a"}}"#),
            None
        );
        assert_eq!(
            greeting(
                Proto::Tcp,
                b"POST http://198.51.100.9/fakeurl.htm HTTP/1.1\r\nUser-Agent: NetSupport Manager/1.3\r\n\r\nCMD=POLL"
            ),
            Some("netsupport")
        );
        assert_eq!(
            greeting(
                Proto::Tcp,
                b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n\r\n"
            ),
            None
        );
        assert_eq!(
            greeting(Proto::Tcp, b"SSH-2.0-OpenSSH_9.6\r\n"),
            Some("ssh")
        );
        // RDP: TPKT(3, 0, len 19) + X.224 CR
        let rdp = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];
        assert_eq!(greeting(Proto::Tcp, &rdp), Some("rdp"));
        let mut wg = vec![1u8, 0, 0, 0];
        wg.resize(148, 7);
        assert_eq!(greeting(Proto::Udp, &wg), Some("wireguard"));
        wg.push(0);
        assert_eq!(greeting(Proto::Udp, &wg), None, "not the WireGuard size");
        let dht = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
        assert_eq!(greeting(Proto::Udp, dht), Some("bittorrent"));
        // OpenVPN UDP hard reset v2: opcode 7 << 3, session id, 0 acks, packet id 0
        let mut ovpn = vec![0x38u8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0];
        assert_eq!(greeting(Proto::Udp, &ovpn), Some("openvpn"));
        let mut tcp = vec![0u8, ovpn.len() as u8];
        tcp.append(&mut ovpn);
        assert_eq!(greeting(Proto::Tcp, &tcp), Some("openvpn"));
        // Minecraft: len, id 0, version 765 (varint fd 05), "mc.example" , port 25565, state 2
        let mut mc = vec![0u8, 0, 0xfd, 0x05, 10];
        mc.extend(b"mc.example");
        mc.extend([0x63, 0xdd, 2]);
        mc[0] = (mc.len() - 1) as u8;
        assert_eq!(greeting(Proto::Tcp, &mc), Some("minecraft"));
    }

    #[test]
    fn exceptions() {
        let x = AppExcept::parse(
            &[
                "screenconnect=ourmsp.screenconnect.com".into(),
                "vnc=203.0.113.0/28".into(),
                "vnc=198.51.100.9".into(),
                "nonsense".into(),
            ],
            &mut |_| {},
        );
        assert!(x.name("screenconnect", "relay.ourmsp.screenconnect.com"));
        assert!(!x.name("screenconnect", "scam.screenconnect.com"));
        assert!(!x.name("anydesk", "ourmsp.screenconnect.com"));
        let seen = ExceptIps::default();
        assert!(x.ip("vnc", "203.0.113.5".parse().unwrap(), "Everyone", &seen));
        assert!(x.ip("vnc", "198.51.100.9".parse().unwrap(), "Everyone", &seen));
        assert!(!x.ip("vnc", "203.0.113.20".parse().unwrap(), "Everyone", &seen));
        assert!(!x.ip("ssh", "203.0.113.5".parse().unwrap(), "Everyone", &seen));
        let ip = "192.0.2.77".parse().unwrap();
        assert_eq!(
            x.apps_for_name("ourmsp.screenconnect.com")
                .collect::<Vec<_>>(),
            ["screenconnect"]
        );
        seen.add(ip, "Everyone", "screenconnect");
        assert!(x.ip("screenconnect", ip, "Everyone", &seen));
        assert!(!x.ip("screenconnect", ip, "Kiosks", &seen));
    }

    #[test]
    fn ordinary_traffic_is_not_an_app() {
        // plain HTTP, SMTP, a TLS ClientHello, DNS, NTP, STUN (used by Teams and Zoom calls)
        for b in [
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"EHLO mail.example.com\r\n",
            &[22, 3, 1, 0, 200, 1, 0, 0, 196, 3, 3],
        ] {
            assert_eq!(greeting(Proto::Tcp, b), None);
        }
        let ntp = [0x23u8; 48];
        let stun = [
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        let dns = [
            0x12u8, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        for b in [ntp.as_slice(), &stun, &dns] {
            assert_eq!(greeting(Proto::Udp, b), None);
        }
    }

    #[test]
    fn names_ports_and_protection() {
        let apps = Apps::from_json(
            r#"{"apps": [
            {"id": "steam", "names": ["steampowered.com"], "ports": ["udp:27015-27050"]},
            {"id": "teams", "names": ["teams.microsoft.com"], "ranges": ["52.112.0.0/14"], "protected": true}]}"#,
        );
        assert_eq!(apps.by_name("store.steampowered.com"), Some("steam"));
        assert_eq!(
            apps.by_port(Proto::Udp, 27020).collect::<Vec<_>>(),
            ["steam"]
        );
        assert_eq!(apps.by_port(Proto::Tcp, 27020).count(), 0);
        assert!(apps.is_protected("teams") && !apps.is_protected("steam"));
        let seen = ProtectedIps::default();
        assert_eq!(
            apps.protected_ip("52.113.1.1".parse().unwrap(), &seen)
                .as_deref(),
            Some("teams")
        );
        assert_eq!(
            apps.protected_ip("198.51.100.7".parse().unwrap(), &seen),
            None
        );
        seen.add("198.51.100.7".parse().unwrap(), "teams");
        assert_eq!(
            apps.protected_ip("198.51.100.7".parse().unwrap(), &seen)
                .as_deref(),
            Some("teams")
        );
    }

    #[test]
    fn shipped_list_loads() {
        let text = include_str!("../apps.json");
        let f: File = serde_json::from_str(text).expect("apps.json");
        let mut ids = HashSet::new();
        for d in &f.apps {
            assert!(ids.insert(d.id.clone()), "duplicate app {}", d.id);
            for p in &d.ports {
                assert!(port_range(p).is_some(), "{}: bad port {p}", d.id);
            }
            for g in &d.detect {
                assert!(
                    [
                        "bittorrent",
                        "ssh",
                        "rdp",
                        "openvpn",
                        "wireguard",
                        "teamviewer",
                        "minecraft",
                        "vnc",
                        "stratum",
                        "netsupport"
                    ]
                    .contains(&g.as_str()),
                    "{}: unknown greeting {g}",
                    d.id
                );
            }
        }
    }
}
