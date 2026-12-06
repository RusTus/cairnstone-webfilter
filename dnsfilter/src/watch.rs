//! Watch only (Settings, Network, "How this box is connected"): a switch mirror (SPAN) port copies the network's
//! traffic to one of this box's ports. Nothing goes through the box, so nothing can be blocked: the copies are read
//! here and checked like traffic crossing the bridge, and what would be blocked is logged as "audit" (Would block).
//!
//! CONF (JSON, written by the web interface, read every few seconds): enabled, port.
//! The port is brought up with no address of its own (IPv6 off on it), so the box never sends anything there.

use serde::Deserialize;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const CONF: &str = "/etc/wsa/watch.json";

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct WatchConf {
    pub enabled: bool,
    pub port: String,
}

impl WatchConf {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<WatchConf>(&t).ok())
            .filter(|c| valid_port(&c.port) || !c.enabled)
            .unwrap_or_default()
    }
}

fn valid_port(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 15
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// What a copied packet is, for the checks.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    /// A DNS answer (from port 53) on its way to a device.
    DnsAnswer,
    /// A packet from a device inside to a server outside: a connection to check.
    Outbound,
    /// Anything else: not looked at.
    Other,
}

/// The IP packet inside an Ethernet frame (VLAN tags skipped), or None for anything that is not IPv4/IPv6.
pub fn ip_of_frame(frame: &[u8]) -> Option<&[u8]> {
    let mut i = 12;
    loop {
        let t = u16::from_be_bytes([*frame.get(i)?, *frame.get(i + 1)?]);
        match t {
            0x8100 | 0x88a8 => i += 4, // VLAN tag(s): mirror ports often keep them
            0x0800 | 0x86dd => return frame.get(i + 2..),
            _ => return None,
        }
    }
}

/// A private / local address: a device on the network (not a server on the internet).
pub fn inside(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_link_local()
                || a.is_loopback()
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            (a.segments()[0] & 0xfe00) == 0xfc00
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || a.is_loopback()
        }
    }
}

pub fn classify(ip: &[u8]) -> Kind {
    if let Some(u) = crate::packet::parse(ip) {
        if u.src_port == 53 && inside(u.dst) {
            return Kind::DnsAnswer;
        }
        if inside(u.src) && !inside(u.dst) && ![53, 123].contains(&u.dst_port) {
            return Kind::Outbound;
        }
        return Kind::Other;
    }
    if let Some(t) = crate::packet::parse_tcp(ip)
        && inside(t.src)
        && !inside(t.dst)
        && t.dst_port != 80
    {
        return Kind::Outbound;
    }
    Kind::Other
}

/// Watch CONF; while it is on, read the port's copies and hand each IP packet to `on_packet`.
pub fn spawn<F: FnMut(&[u8], Kind) + Send + 'static>(conf_path: PathBuf, mut on_packet: F) {
    std::thread::spawn(move || {
        let mut open: Option<(String, OwnedFd)> = None;
        let mut checked = Instant::now() - Duration::from_secs(60);
        let mut buf = vec![0u8; 65536];
        loop {
            if checked.elapsed() >= Duration::from_secs(5) {
                checked = Instant::now();
                let c = WatchConf::load(&conf_path);
                let want = c.enabled.then_some(c.port);
                if open.as_ref().map(|o| &o.0) != want.as_ref() {
                    open = None;
                    if let Some(port) = want {
                        match listen(&port) {
                            Ok(fd) => {
                                eprintln!("wsa-dns: watch only: reading copies on {port}");
                                open = Some((port, fd));
                            }
                            Err(e) => eprintln!("wsa-dns: watch only: cannot read {port}: {e}"),
                        }
                    }
                }
            }
            let Some((_, fd)) = &open else {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            };
            // SAFETY: recv into our own buffer on a socket we own; the length is checked below.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                continue; // timeout (1 s), so the settings are looked at again
            }
            if let Some(ip) = ip_of_frame(&buf[..n as usize]) {
                let k = classify(ip);
                if k != Kind::Other {
                    on_packet(ip, k);
                }
            }
        }
    });
}

/// A raw socket on the port, in promiscuous mode (a mirror port's copies are addressed to other machines).
fn listen(port: &str) -> std::io::Result<OwnedFd> {
    // up, with no address: never send anything on a mirror port
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{port}/disable_ipv6"), "1");
    let _ = std::process::Command::new("ip")
        .args(["link", "set", "dev", port, "up"])
        .status();
    let name = std::ffi::CString::new(port).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    // SAFETY: if_nametoindex reads a valid C string.
    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such port",
        ));
    }
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: plain socket(2); checked before use and owned from then on.
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            proto as i32,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: raw is a fresh descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: zeroed sockaddr_ll / packet_mreq / timeval are valid; sizes passed match the structs.
    unsafe {
        let mut sa: libc::sockaddr_ll = std::mem::zeroed();
        sa.sll_family = libc::AF_PACKET as u16;
        sa.sll_protocol = proto;
        sa.sll_ifindex = ifindex as i32;
        if libc::bind(
            fd.as_raw_fd(),
            (&sa as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut mr: libc::packet_mreq = std::mem::zeroed();
        mr.mr_ifindex = ifindex as i32;
        mr.mr_type = libc::PACKET_MR_PROMISC as u16;
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_ADD_MEMBERSHIP,
            (&mr as *const libc::packet_mreq).cast(),
            std::mem::size_of::<libc::packet_mreq>() as u32,
        );
        let tv = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as u32,
        );
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 16, 0, 0]);
        p.extend_from_slice(&[0; 8]);
        p
    }

    fn frame(vlan: bool, ip: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        if vlan {
            f.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a]);
        }
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(ip);
        f
    }

    #[test]
    fn frames_with_and_without_vlan_tags() {
        let ip = ipv4_udp([192, 168, 1, 20], [203, 0, 113, 5], 50000, 443);
        assert_eq!(ip_of_frame(&frame(false, &ip)), Some(&ip[..]));
        assert_eq!(ip_of_frame(&frame(true, &ip)), Some(&ip[..]));
        let mut arp = vec![0u8; 12];
        arp.extend_from_slice(&[0x08, 0x06, 0, 1]);
        assert_eq!(ip_of_frame(&arp), None);
    }

    #[test]
    fn what_is_checked() {
        let out = ipv4_udp([192, 168, 1, 20], [203, 0, 113, 5], 50000, 443);
        assert_eq!(classify(&out), Kind::Outbound);
        let answer = ipv4_udp([192, 168, 1, 1], [192, 168, 1, 20], 53, 50000);
        assert_eq!(classify(&answer), Kind::DnsAnswer);
        let back = ipv4_udp([203, 0, 113, 5], [192, 168, 1, 20], 443, 50000);
        assert_eq!(
            classify(&back),
            Kind::Other,
            "answers from the internet are not connections to check"
        );
        let lan = ipv4_udp([192, 168, 1, 20], [192, 168, 1, 30], 50000, 443);
        assert_eq!(
            classify(&lan),
            Kind::Other,
            "traffic inside the network is not checked"
        );
        let ntp = ipv4_udp([192, 168, 1, 20], [203, 0, 113, 5], 50000, 123);
        assert_eq!(classify(&ntp), Kind::Other);
    }

    #[test]
    fn settings() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("w.json");
        std::fs::write(&p, r#"{"enabled": true, "port": "enp2s0"}"#).unwrap();
        assert_eq!(
            WatchConf::load(&p),
            WatchConf {
                enabled: true,
                port: "enp2s0".into()
            }
        );
        std::fs::write(&p, r#"{"enabled": true, "port": "en p2s0; rm"}"#).unwrap();
        assert!(!WatchConf::load(&p).enabled, "a bad port name is refused");
    }
}
