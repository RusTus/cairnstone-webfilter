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

pub fn parse(pkt: &[u8]) -> Option<UdpPacket<'_>> {
    let version = pkt.first()? >> 4;
    let (src, dst, ihl) = match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let frag = be16(pkt, 6);
            // protocol UDP, not a fragment (MF set or offset non-zero)
            if ihl < 20 || pkt[9] != 17 || frag & 0x3fff != 0 {
                return None;
            }
            let s = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let d = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            (IpAddr::V4(s), IpAddr::V4(d), ihl)
        }
        6 => {
            // next header must be UDP directly (no extension headers)
            if pkt.len() < 40 || pkt[6] != 17 {
                return None;
            }
            let s: [u8; 16] = pkt[8..24].try_into().ok()?;
            let d: [u8; 16] = pkt[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                40,
            )
        }
        _ => return None,
    };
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

fn sum16(mut acc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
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
    let mut acc = 0u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = sum16(acc, &s.octets());
            acc = sum16(acc, &d.octets());
            acc += 17 + udp.len() as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = sum16(acc, &s.octets());
            acc = sum16(acc, &d.octets());
            acc += udp.len() as u32 + 17;
        }
        _ => {}
    }
    let c = fold(sum16(acc, udp));
    if c == 0 { 0xffff } else { c }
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
