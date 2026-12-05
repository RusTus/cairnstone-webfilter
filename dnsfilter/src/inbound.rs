//! What is open to the internet: connections started from the internet side of the bridge (the WAN port) to
//! a device inside - a server, a camera, a phone system reachable through a port forward (a VIP on the
//! firewall). The firewall already hands this program the first packets of new connections from both sides
//! (wsa-dns.nft, "ct direction original"); those from the WAN port are let through unchanged, as before, and
//! only counted here: per inside address, protocol and port, when first and last seen, how many connections and
//! a few of the addresses they came from. Written every minute to a small file the web UI reads (Status, "Open
//! to the internet"). With the firewall's NAT on, the addresses they came from are the firewall's own.

use crate::packet;
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

/// At most this many inside address + port pairs are kept (the oldest seen go first).
const MAX: usize = 2000;
/// A few of the addresses connections came from, per pair.
const SOURCES: usize = 5;

#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub first: u64,
    pub last: u64,
    pub count: u64,
    pub sources: Vec<IpAddr>,
    /// UDP: the last (source, source port), so one exchange is one connection, not one per packet
    last_from: Option<(IpAddr, u16)>,
}

#[derive(Default)]
pub struct Inbound {
    pub seen: HashMap<(IpAddr, u8, u16), Seen>,
    dirty: bool,
}

impl Inbound {
    /// One queued packet that arrived from the WAN port, in the direction of the connection's start.
    pub fn packet(&mut self, pkt: &[u8], now: u64) {
        let (src, dst, sport, dport, proto, new) = if let Some(s) = packet::parse_tcp(pkt) {
            // the SYN starts it; the next few packets of the same connection are queued too, not counted
            (s.src, s.dst, s.src_port, s.dst_port, 6u8, s.syn)
        } else if let Some(u) = packet::parse(pkt) {
            // replies to a device's own UDP (DNS, NTP, QUIC answers) are the reply direction and never queued
            (u.src, u.dst, u.src_port, u.dst_port, 17u8, true)
        } else {
            return;
        };
        let e = self
            .seen
            .entry((dst, proto, dport))
            .or_insert_with(|| Seen {
                first: now,
                last: now,
                count: 0,
                sources: Vec::new(),
                last_from: None,
            });
        let fresh = if proto == 17 {
            e.last_from.replace((src, sport)) != Some((src, sport))
        } else {
            new
        };
        if !fresh {
            return;
        }
        e.count += 1;
        e.last = now;
        if !e.sources.contains(&src) {
            if e.sources.len() >= SOURCES {
                e.sources.remove(0);
            }
            e.sources.push(src);
        }
        self.dirty = true;
        if self.seen.len() > MAX
            && let Some(k) = self
                .seen
                .iter()
                .min_by_key(|(_, v)| v.last)
                .map(|(k, _)| *k)
        {
            self.seen.remove(&k);
        }
    }

    pub fn to_json(&self) -> String {
        let mut rows: Vec<_> = self.seen.iter().collect();
        rows.sort_by_key(|(k, _)| (k.0, k.1, k.2));
        let items: Vec<String> = rows
            .iter()
            .map(|((ip, proto, port), v)| {
                let src: Vec<String> = v.sources.iter().map(|s| format!("\"{s}\"")).collect();
                format!(
                    "{{\"ip\":\"{ip}\",\"proto\":\"{}\",\"port\":{port},\"first\":{},\"last\":{},\"count\":{},\"sources\":[{}]}}",
                    if *proto == 6 { "tcp" } else { "udp" },
                    v.first,
                    v.last,
                    v.count,
                    src.join(",")
                )
            })
            .collect();
        format!("{{\"open\":[{}]}}\n", items.join(","))
    }

    /// Write the file if anything changed (atomically: a temporary file, then renamed).
    pub fn save(&mut self, path: &Path) {
        if !self.dirty {
            return;
        }
        let tmp = path.with_extension("tmp");
        let ok = std::fs::File::create(&tmp)
            .and_then(|mut f| f.write_all(self.to_json().as_bytes()))
            .and_then(|_| std::fs::rename(&tmp, path));
        match ok {
            Ok(()) => self.dirty = false,
            Err(e) => eprintln!("wsa-dns: cannot write {}: {e}", path.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::{v4_tcp, v4_udp};

    #[test]
    fn counts_connections_per_inside_port() {
        let mut ib = Inbound::default();
        let syn = |src: [u8; 4], sport: u16| {
            let mut b = v4_tcp(src, [192, 0, 2, 20], sport, 443, 1, &[]);
            b[20 + 13] = 0x02; // SYN
            b
        };
        ib.packet(&syn([203, 0, 113, 5], 40000), 100);
        // the same connection's next packets (ACK, the TLS hello) are not new connections
        ib.packet(
            &v4_tcp([203, 0, 113, 5], [192, 0, 2, 20], 40000, 443, 2, b"hello"),
            101,
        );
        ib.packet(&syn([198, 51, 100, 7], 40001), 160);
        ib.packet(&syn([203, 0, 113, 5], 40002), 170);
        let s = &ib.seen[&("192.0.2.20".parse().unwrap(), 6, 443)];
        assert_eq!((s.first, s.last, s.count), (100, 170, 3));
        assert_eq!(s.sources.len(), 2);
        // UDP: one exchange is one connection
        for _ in 0..3 {
            ib.packet(
                &v4_udp([203, 0, 113, 9], [192, 0, 2, 30], 5060, 5060, b"INVITE"),
                200,
            );
        }
        ib.packet(
            &v4_udp([203, 0, 113, 10], [192, 0, 2, 30], 5060, 5060, b"OPTIONS"),
            210,
        );
        let u = &ib.seen[&("192.0.2.30".parse().unwrap(), 17, 5060)];
        assert_eq!(u.count, 2);
        let j = ib.to_json();
        assert!(j.contains(r#"{"ip":"192.0.2.20","proto":"tcp","port":443,"first":100,"last":170,"count":3,"sources":["203.0.113.5","198.51.100.7"]}"#), "{j}");
        assert!(j.contains(r#""proto":"udp","port":5060"#));
    }

    #[test]
    fn keeps_at_most_max() {
        let mut ib = Inbound::default();
        for i in 0..(MAX as u32 + 5) {
            let port = (i % 60000) as u16 + 1;
            let ip = [10, (i >> 16) as u8, 0, 1];
            ib.packet(&v4_udp([203, 0, 113, 1], ip, 5000, port, b"x"), i as u64);
        }
        assert_eq!(ib.seen.len(), MAX);
    }
}
