//! Usage per connection: when the kernel's connection tracker forgets a connection, it reports how many
//! bytes went each way (needs net.netfilter.nf_conntrack_acct=1). We listen for those reports (netlink,
//! conntrack "destroy" events) and, for the connections the filter saw (HTTPS with a site name), log one line:
//! site, bytes up / down and duration. Reports come when the connection is gone from the table: a few
//! seconds after a reset, up to two minutes after a normal close (TCP TIME_WAIT).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Original-direction tuple: (client, client port, server, server port).
pub type Key = (IpAddr, u16, IpAddr, u16);

/// A connection the filter allowed and wants usage for.
#[derive(Debug, Clone)]
pub struct OpenFlow {
    pub sni: String,
    pub group: String,
    pub started: Instant,
    /// 6 TCP (TLS), 17 UDP (QUIC)
    pub proto: u8,
}

pub type OpenFlows = Arc<Mutex<HashMap<Key, OpenFlow>>>;

/// What the kernel reported for one ended connection.
#[derive(Debug, PartialEq, Eq)]
pub struct Ended {
    pub proto: u8,
    pub key: Key,
    pub bytes_orig: u64,
    pub bytes_reply: u64,
}

const NLMSG_HDR: usize = 16;
const NFGEN_HDR: usize = 4;
/// NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_DELETE
const CT_DELETE: u16 = (1 << 8) | 2;
const NFNLGRP_CONNTRACK_DESTROY: u32 = 3;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_COUNTERS_BYTES: u16 = 2;

/// Netlink attributes in `b`: (type without flags, payload).
fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if b.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let typ = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            return None;
        }
        let payload = &b[4..len];
        b = &b[((len + 3) & !3).min(b.len())..];
        Some((typ, payload))
    })
}

fn find(b: &[u8], typ: u16) -> Option<&[u8]> {
    attrs(b).find(|(t, _)| *t == typ).map(|(_, p)| p)
}

fn be_u64(p: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(p.get(..8)?.try_into().ok()?))
}

fn be_u16(p: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(p.get(..2)?.try_into().ok()?))
}

fn ip(p: &[u8]) -> Option<IpAddr> {
    match p.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], p[3]))),
        16 => {
            let a: [u8; 16] = p.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

fn one(body: &[u8]) -> Option<Ended> {
    let tuple = find(body, CTA_TUPLE_ORIG)?;
    let ips = find(tuple, CTA_TUPLE_IP)?;
    let src = find(ips, CTA_IP_V4_SRC).or_else(|| find(ips, CTA_IP_V6_SRC))?;
    let dst = find(ips, CTA_IP_V4_DST).or_else(|| find(ips, CTA_IP_V6_DST))?;
    let proto = find(tuple, CTA_TUPLE_PROTO)?;
    let num = *find(proto, CTA_PROTO_NUM)?.first()?;
    let sport = be_u16(find(proto, CTA_PROTO_SRC_PORT)?)?;
    let dport = be_u16(find(proto, CTA_PROTO_DST_PORT)?)?;
    let bytes = |t| {
        find(body, t)
            .and_then(|c| find(c, CTA_COUNTERS_BYTES))
            .and_then(be_u64)
            .unwrap_or(0)
    };
    Some(Ended {
        proto: num,
        key: (ip(src)?, sport, ip(dst)?, dport),
        bytes_orig: bytes(CTA_COUNTERS_ORIG),
        bytes_reply: bytes(CTA_COUNTERS_REPLY),
    })
}

/// All "connection destroyed" reports in one netlink datagram.
pub fn parse(mut buf: &[u8]) -> Vec<Ended> {
    let mut out = Vec::new();
    while buf.len() >= NLMSG_HDR {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let typ = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < NLMSG_HDR || len > buf.len() {
            break;
        }
        if typ == CT_DELETE
            && len >= NLMSG_HDR + NFGEN_HDR
            && let Some(e) = one(&buf[NLMSG_HDR + NFGEN_HDR..len])
        {
            out.push(e);
        }
        buf = &buf[((len + 3) & !3).min(buf.len())..];
    }
    out
}

/// Listen for ended connections; `on_end` gets each one. Returns false if the kernel refused (no
/// conntrack netlink support): usage is then simply not logged.
pub fn listen(mut on_end: impl FnMut(Ended) + Send + 'static) -> bool {
    // SAFETY: plain socket(2)/bind(2)/setsockopt(2) calls on a descriptor we own; checked results.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        );
        if fd < 0 {
            return false;
        }
        let size: libc::c_int = 4 * 1024 * 1024;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&size as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as u32,
        );
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = 1 << (NFNLGRP_CONNTRACK_DESTROY - 1);
        if libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        ) < 0
        {
            libc::close(fd);
            return false;
        }
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0);
                if n < 0 {
                    // ENOBUFS: we fell behind on a busy box and missed some reports; carry on
                    continue;
                }
                for e in parse(&buf[..n as usize]) {
                    on_end(e);
                }
            }
        });
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(typ: u16, payload: &[u8]) -> Vec<u8> {
        let mut a = ((4 + payload.len()) as u16).to_ne_bytes().to_vec();
        a.extend(typ.to_ne_bytes());
        a.extend(payload);
        while !a.len().is_multiple_of(4) {
            a.push(0);
        }
        a
    }
    fn nested(typ: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        attr(typ | 0x8000, &parts.concat())
    }

    #[test]
    fn parses_destroy_event() {
        let tuple = nested(
            CTA_TUPLE_ORIG,
            &[
                nested(
                    CTA_TUPLE_IP,
                    &[
                        attr(CTA_IP_V4_SRC, &[10, 0, 0, 5]),
                        attr(CTA_IP_V4_DST, &[192, 0, 2, 1]),
                    ],
                ),
                nested(
                    CTA_TUPLE_PROTO,
                    &[
                        attr(CTA_PROTO_NUM, &[6]),
                        attr(CTA_PROTO_SRC_PORT, &40000u16.to_be_bytes()),
                        attr(CTA_PROTO_DST_PORT, &443u16.to_be_bytes()),
                    ],
                ),
            ],
        );
        let counters = |t, bytes: u64| {
            nested(
                t,
                &[
                    attr(1, &5u64.to_be_bytes()),
                    attr(CTA_COUNTERS_BYTES, &bytes.to_be_bytes()),
                ],
            )
        };
        let mut body = vec![2, 0, 0, 0]; // nfgenmsg
        body.extend(tuple);
        body.extend(counters(CTA_COUNTERS_ORIG, 1234));
        body.extend(counters(CTA_COUNTERS_REPLY, 56789));
        let mut msg = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        msg.extend(CT_DELETE.to_ne_bytes());
        msg.extend([0u8; 10]);
        msg.extend(body);
        let mut two = msg.clone();
        two.extend(&msg);
        let ended = parse(&two);
        assert_eq!(ended.len(), 2);
        assert_eq!(
            ended[0],
            Ended {
                proto: 6,
                key: (
                    "10.0.0.5".parse().unwrap(),
                    40000,
                    "192.0.2.1".parse().unwrap(),
                    443
                ),
                bytes_orig: 1234,
                bytes_reply: 56789,
            }
        );
        // truncated input: no panic, nothing parsed
        assert!(parse(&msg[..30]).is_empty());
    }
}
