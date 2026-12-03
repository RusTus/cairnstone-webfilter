//! IPv4 / IPv6 + UDP: find the DNS payload in a queued packet and rebuild the packet around a new payload
//! (lengths and checksums fixed).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct UdpPacket<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    /// Bytes before the UDP header (the IP header, including IPv6 extension headers we don't parse: none).
    ip_header: &'a [u8],
    pub payload: &'a [u8],
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// IP header: (source, destination, header length, protocol). IPv4 fragments and IPv6 extension headers
/// are not handled (None).
fn ip_header(pkt: &[u8]) -> Option<(IpAddr, IpAddr, usize, u8)> {
    match pkt.first()? >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let frag = be16(pkt, 6);
            // not a fragment (MF set or offset non-zero)
            if ihl < 20 || pkt.len() < ihl || frag & 0x3fff != 0 {
                return None;
            }
            let s = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let d = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            Some((IpAddr::V4(s), IpAddr::V4(d), ihl, pkt[9]))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let s: [u8; 16] = pkt[8..24].try_into().ok()?;
            let d: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some((
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                40,
                pkt[6],
            ))
        }
        _ => None,
    }
}

pub fn parse(pkt: &[u8]) -> Option<UdpPacket<'_>> {
    let (src, dst, ihl, proto) = ip_header(pkt)?;
    if proto != 17 {
        return None;
    }
    let udp = pkt.get(ihl..ihl + 8)?;
    let ulen = be16(udp, 4) as usize;
    if ulen < 8 || ihl + ulen > pkt.len() {
        return None;
    }
    Some(UdpPacket {
        src,
        dst,
        src_port: be16(udp, 0),
        dst_port: be16(udp, 2),
        ip_header: &pkt[..ihl],
        payload: &pkt[ihl + 8..ihl + ulen],
    })
}

/// A TCP segment (only what the filter needs).
pub struct TcpSegment<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub syn: bool,
    pub payload: &'a [u8],
}

pub fn parse_tcp(pkt: &[u8]) -> Option<TcpSegment<'_>> {
    let (src, dst, ihl, proto) = ip_header(pkt)?;
    if proto != 6 {
        return None;
    }
    // IPv4: the total length field bounds the packet (ignore link padding)
    let total = match src {
        IpAddr::V4(_) => (be16(pkt, 2) as usize).min(pkt.len()),
        IpAddr::V6(_) => (40 + be16(pkt, 4) as usize).min(pkt.len()),
    };
    let tcp = pkt.get(ihl..total)?;
    if tcp.len() < 20 {
        return None;
    }
    let off = ((tcp[12] >> 4) as usize) * 4;
    if off < 20 || off > tcp.len() {
        return None;
    }
    Some(TcpSegment {
        src,
        dst,
        src_port: be16(tcp, 0),
        dst_port: be16(tcp, 2),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        syn: tcp[13] & 0x02 != 0,
        payload: &tcp[off..],
    })
}

fn sum16(mut acc: u32, data: &[u8]) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        acc += u16::from_be_bytes(*c) as u32;
    }
    if let [last] = rest {
        acc += (*last as u32) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn udp_checksum(src: IpAddr, dst: IpAddr, udp: &[u8]) -> u16 {
    l4_checksum(src, dst, 17, udp)
}

/// TCP/UDP checksum over the pseudo-header and the segment (its checksum field must be zero).
pub fn l4_checksum(src: IpAddr, dst: IpAddr, proto: u8, seg: &[u8]) -> u16 {
    let mut acc = 0u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = sum16(acc, &s.octets());
            acc = sum16(acc, &d.octets());
            acc += proto as u32 + seg.len() as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = sum16(acc, &s.octets());
            acc = sum16(acc, &d.octets());
            acc += seg.len() as u32 + proto as u32;
        }
        _ => {}
    }
    let c = fold(sum16(acc, seg));
    if c == 0 { 0xffff } else { c }
}

/// A TCP reset from `seg`'s destination back to its source (as if the server refused the connection).
pub fn tcp_reset_reply(seg: &TcpSegment) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend(seg.dst_port.to_be_bytes());
    tcp.extend(seg.src_port.to_be_bytes());
    tcp.extend(seg.ack.to_be_bytes()); // exactly what the client expects next from the server
    tcp.extend(seg.seq.wrapping_add(seg.payload.len() as u32).to_be_bytes());
    tcp.extend([0x50, 0x14, 0, 0, 0, 0, 0, 0]); // RST+ACK, window 0
    let c = l4_checksum(seg.dst, seg.src, 6, &tcp);
    tcp[16..18].copy_from_slice(&c.to_be_bytes());
    let mut out = Vec::with_capacity(60);
    match (seg.dst, seg.src) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.extend([0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0]);
            out.extend(s.octets());
            out.extend(d.octets());
            let c = fold(sum16(0, &out));
            out[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.extend([0x60, 0, 0, 0, 0, 20, 6, 64]);
            out.extend(s.octets());
            out.extend(d.octets());
        }
        _ => return Vec::new(),
    }
    out.extend(tcp);
    out
}

impl UdpPacket<'_> {
    /// The same packet with a new UDP payload.
    pub fn with_payload(&self, payload: &[u8]) -> Vec<u8> {
        let ihl = self.ip_header.len();
        let ulen = 8 + payload.len();
        let mut out = Vec::with_capacity(ihl + ulen);
        out.extend_from_slice(self.ip_header);
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&(ulen as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(payload);
        match self.src {
            IpAddr::V4(_) => {
                let total = (ihl + ulen) as u16;
                out[2..4].copy_from_slice(&total.to_be_bytes());
                out[10..12].copy_from_slice(&[0, 0]);
                let c = fold(sum16(0, &out[..ihl]));
                out[10..12].copy_from_slice(&c.to_be_bytes());
            }
            IpAddr::V6(_) => out[4..6].copy_from_slice(&(ulen as u16).to_be_bytes()),
        }
        let c = udp_checksum(self.src, self.dst, &out[ihl..]);
        out[ihl + 6..ihl + 8].copy_from_slice(&c.to_be_bytes());
        out
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Build a valid IPv4/UDP packet (used by other tests too).
    pub fn v4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut hdr = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, 17, 0, 0];
        hdr.extend_from_slice(&src);
        hdr.extend_from_slice(&dst);
        let tmpl = UdpPacket {
            src: IpAddr::V4(src.into()),
            dst: IpAddr::V4(dst.into()),
            src_port: sport,
            dst_port: dport,
            ip_header: &hdr,
            payload: &[],
        };
        tmpl.with_payload(payload)
    }

    fn verify_v4(pkt: &[u8]) {
        assert_eq!(fold(sum16(0, &pkt[..20])), 0, "IPv4 header checksum");
        assert_eq!(be16(pkt, 2) as usize, pkt.len(), "IPv4 total length");
        let p = parse(pkt).unwrap();
        let mut acc = sum16(
            0,
            &match p.src {
                IpAddr::V4(a) => a.octets(),
                _ => unreachable!(),
            },
        );
        acc = sum16(
            acc,
            &match p.dst {
                IpAddr::V4(a) => a.octets(),
                _ => unreachable!(),
            },
        );
        acc += 17 + (pkt.len() - 20) as u32;
        assert_eq!(fold(sum16(acc, &pkt[20..])), 0, "UDP checksum");
    }

    #[test]
    fn roundtrip_and_resize_v4() {
        let pkt = v4_udp([192, 0, 2, 1], [10, 0, 0, 5], 53, 40000, b"hello dns");
        verify_v4(&pkt);
        let p = parse(&pkt).unwrap();
        assert_eq!(p.dst, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert_eq!((p.src_port, p.dst_port), (53, 40000));
        assert_eq!(p.payload, b"hello dns");
        let bigger = p.with_payload(b"a much longer replacement payload!");
        verify_v4(&bigger);
        assert_eq!(
            parse(&bigger).unwrap().payload,
            b"a much longer replacement payload!"
        );
        let smaller = p.with_payload(b"x");
        verify_v4(&smaller);
    }

    #[test]
    fn v6_roundtrip() {
        let src: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let mut hdr = vec![0x60, 0, 0, 0, 0, 0, 17, 64];
        hdr.extend_from_slice(&src.octets());
        hdr.extend_from_slice(&dst.octets());
        let t = UdpPacket {
            src: src.into(),
            dst: dst.into(),
            src_port: 53,
            dst_port: 5555,
            ip_header: &hdr,
            payload: &[],
        };
        let pkt = t.with_payload(b"odd-length");
        let p = parse(&pkt).unwrap();
        assert_eq!(p.payload, b"odd-length");
        assert_eq!(be16(&pkt, 4) as usize, pkt.len() - 40);
        let mut acc = sum16(sum16(0, &src.octets()), &dst.octets());
        acc += (pkt.len() - 40) as u32 + 17;
        assert_eq!(fold(sum16(acc, &pkt[40..])), 0, "UDP checksum v6");
    }

    /// A valid IPv4/TCP segment carrying `payload`.
    pub fn v4_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = (40 + payload.len()) as u16;
        let mut p = vec![0x45, 0];
        p.extend(total.to_be_bytes());
        p.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
        p.extend(src);
        p.extend(dst);
        p.extend(sport.to_be_bytes());
        p.extend(dport.to_be_bytes());
        p.extend(seq.to_be_bytes());
        p.extend([0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend(payload);
        p
    }

    #[test]
    fn tcp_segment() {
        let pkt = v4_tcp([10, 0, 0, 5], [192, 0, 2, 1], 40000, 443, 1000, b"hello");
        let t = parse_tcp(&pkt).unwrap();
        assert_eq!(
            (t.src_port, t.dst_port, t.seq, t.syn),
            (40000, 443, 1000, false)
        );
        assert_eq!(t.payload, b"hello");
        assert!(parse(&pkt).is_none());
        // link-layer padding after the IP packet is not payload
        let mut padded = v4_tcp([10, 0, 0, 5], [192, 0, 2, 1], 1, 443, 0, b"");
        padded.extend([0; 6]);
        assert_eq!(parse_tcp(&padded).unwrap().payload, b"");
    }

    #[test]
    fn reset_reply_is_valid() {
        let pkt = v4_tcp([10, 0, 0, 5], [192, 0, 2, 1], 40000, 443, 1000, b"hello");
        let seg = parse_tcp(&pkt).unwrap();
        let rst = tcp_reset_reply(&seg);
        assert_eq!(fold(sum16(0, &rst[..20])), 0, "IPv4 header checksum");
        let r = parse_tcp(&rst).unwrap();
        assert_eq!(r.src, seg.dst);
        assert_eq!((r.src_port, r.dst_port), (443, 40000));
        assert_eq!(r.ack, 1005);
        assert_eq!(rst[20 + 13], 0x14);
        assert_eq!(
            l4_checksum(r.src, r.dst, 6, &rst[20..]),
            0xffff,
            "TCP checksum verifies"
        );
    }

    #[test]
    fn rejects_non_udp_fragments_and_truncated() {
        let mut pkt = v4_udp([1, 1, 1, 1], [2, 2, 2, 2], 53, 1, b"x");
        assert!(parse(&pkt[..10]).is_none());
        pkt[9] = 6; // TCP
        assert!(parse(&pkt).is_none());
        let mut frag = v4_udp([1, 1, 1, 1], [2, 2, 2, 2], 53, 1, b"x");
        frag[6] = 0x20; // more fragments
        assert!(parse(&frag).is_none());
        assert!(parse(&[]).is_none());
    }
}
