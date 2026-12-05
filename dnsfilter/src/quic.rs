//! QUIC Initial packets: read the site name (SNI) from the TLS ClientHello inside a client's first packets.
//!
//! QUIC encrypts even its first packets, but with keys anyone can derive from the packet itself (the
//! client's chosen connection ID and a published salt, RFC 9001 section 5.2; RFC 9369 for QUIC version 2).
//! That protects against tampering, not against reading, so a filter can see the site name just as it can
//! in a TLS ClientHello over TCP. Nothing is changed or re-encrypted here; packets are only read.
//!
//! A ClientHello can span several Initial packets (post-quantum key shares make it bigger than one
//! datagram) and browsers send its pieces out of order, so the CRYPTO frames are put back together by
//! offset.

use crate::tls::{self, ClientHello};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
/// Largest ClientHello put together (bigger ones are not looked at).
/// A ClientHello is a few KB (post-quantum key shares included); a piece claiming to sit further out is not one,
/// and must not make the filter set aside memory for it.
const MAX_HELLO: usize = 16 * 1024;

pub(crate) struct Keys {
    pub(crate) key: [u8; 16],
    pub(crate) iv: [u8; 12],
    pub(crate) hp: [u8; 16],
}

fn expand_label(secret: &[u8], label: &str, len: usize) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0); // no context
    let hk = Hkdf::<Sha256>::from_prk(secret).ok()?;
    let mut out = vec![0; len];
    hk.expand(&info, &mut out).ok()?;
    Some(out)
}

/// The client's Initial keys for a connection ID.
pub(crate) fn client_keys(version: u32, dcid: &[u8]) -> Option<Keys> {
    let (salt, pfx) = match version {
        V1 => (&SALT_V1, "quic "),
        V2 => (&SALT_V2, "quicv2 "),
        _ => return None,
    };
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let client = expand_label(&prk, "client in", 32)?;
    let mut k = Keys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    k.key
        .copy_from_slice(&expand_label(&client, &format!("{pfx}key"), 16)?);
    k.iv.copy_from_slice(&expand_label(&client, &format!("{pfx}iv"), 12)?);
    k.hp.copy_from_slice(&expand_label(&client, &format!("{pfx}hp"), 16)?);
    Some(k)
}

fn varint(c: &mut tls::Cur) -> Option<u64> {
    let first = c.u8()?;
    let len = 1usize << (first >> 6);
    let mut v = u64::from(first & 0x3f);
    for _ in 1..len {
        v = (v << 8) | u64::from(c.u8()?);
    }
    Some(v)
}

/// CRYPTO frame pieces (offset, data) from the Initial packets in one UDP datagram. None: not a QUIC
/// Initial we can read.
pub fn initial_crypto(datagram: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while rest.len() > 7 && rest[0] & 0x80 != 0 {
        let version = u32::from_be_bytes(rest[1..5].try_into().ok()?);
        let initial_type = if version == V2 { 1 } else { 0 };
        let mut c = tls::Cur(&rest[5..]);
        let dcid = c.take(c.0.first().copied()? as usize + 1)?.get(1..)?;
        let scid_len = c.u8()? as usize;
        c.take(scid_len)?;
        let is_initial = (rest[0] >> 4) & 0x03 == initial_type;
        if is_initial {
            let token_len = varint(&mut c)? as usize;
            c.take(token_len)?;
        }
        let length = varint(&mut c)? as usize;
        let pn_offset = rest.len() - c.0.len();
        let end = pn_offset.checked_add(length)?;
        if end > rest.len() {
            return None;
        }
        if is_initial {
            let keys = client_keys(version, dcid)?;
            out.extend(frames(&decrypt(&rest[..end], pn_offset, &keys)?)?);
        }
        rest = &rest[end..];
    }
    (!out.is_empty()).then_some(out)
}

/// Remove header protection and decrypt one long-header packet; returns the plaintext payload.
pub(crate) fn decrypt(packet: &[u8], pn_offset: usize, k: &Keys) -> Option<Vec<u8>> {
    let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
    let mut mask = GenericArray::clone_from_slice(sample);
    Aes128::new(GenericArray::from_slice(&k.hp)).encrypt_block(&mut mask);
    let mut header = packet[..pn_offset + 4].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = (header[0] & 0x03) as usize + 1;
    header.truncate(pn_offset + pn_len);
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_offset + i]);
    }
    let mut nonce = k.iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let ct = &packet[pn_offset + pn_len..];
    Aes128Gcm::new(GenericArray::from_slice(&k.key))
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ct,
                aad: &header,
            },
        )
        .ok()
}

/// The CRYPTO frames in a decrypted Initial payload. Initial packets may only hold PADDING, PING, ACK,
/// CRYPTO and CONNECTION_CLOSE frames.
fn frames(payload: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut c = tls::Cur(payload);
    let mut out = Vec::new();
    while !c.0.is_empty() {
        match varint(&mut c)? {
            0x00 | 0x01 => {}
            t @ (0x02 | 0x03) => {
                varint(&mut c)?; // largest acknowledged
                varint(&mut c)?; // delay
                let ranges = varint(&mut c)?;
                varint(&mut c)?; // first range
                for _ in 0..ranges {
                    varint(&mut c)?;
                    varint(&mut c)?;
                }
                if t == 0x03 {
                    for _ in 0..3 {
                        varint(&mut c)?;
                    }
                }
            }
            0x06 => {
                let off = varint(&mut c)?;
                let len = varint(&mut c)? as usize;
                out.push((off, c.take(len)?.to_vec()));
            }
            0x1c => return Some(out), // connection close: nothing more of interest
            _ => return None,
        }
    }
    Some(out)
}

/// ClientHello pieces of one connection, put back together by offset.
#[derive(Default, Debug)]
pub struct Assembly {
    buf: Vec<u8>,
    have: Vec<(u64, u64)>, // received ranges [start, end)
}

pub enum Progress {
    More,
    Done(ClientHello),
    Unreadable,
}

impl Assembly {
    pub fn add(&mut self, pieces: Vec<(u64, Vec<u8>)>) -> Progress {
        for (off, data) in pieces {
            let end = off.saturating_add(data.len() as u64);
            if end > MAX_HELLO as u64 {
                return Progress::Unreadable;
            }
            if self.buf.len() < end as usize {
                self.buf.resize(end as usize, 0);
            }
            self.buf[off as usize..end as usize].copy_from_slice(&data);
            self.have.push((off, end));
        }
        // how much is there from the start without a gap
        self.have.sort_unstable();
        let mut upto = 0;
        for &(s, e) in &self.have {
            if s > upto {
                break;
            }
            upto = upto.max(e);
        }
        let upto = upto as usize;
        if upto < 4 {
            return Progress::More;
        }
        if self.buf[0] != 1 {
            return Progress::Unreadable;
        }
        let need =
            4 + ((self.buf[1] as usize) << 16 | (self.buf[2] as usize) << 8 | self.buf[3] as usize);
        if need > MAX_HELLO {
            return Progress::Unreadable;
        }
        if upto < need {
            return Progress::More;
        }
        match tls::client_hello(&self.buf[4..need]) {
            Some(h) => Progress::Done(h),
            None => Progress::Unreadable,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9001_keys() {
        // RFC 9001 appendix A.1
        let k = client_keys(V1, &hex("8394c8f03e515708")).unwrap();
        assert_eq!(k.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(k.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(k.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    fn put_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            out.extend_from_slice(&(0x4000 | v as u16).to_be_bytes());
        } else {
            out.extend_from_slice(&(0x8000_0000 | v as u32).to_be_bytes());
        }
    }

    /// Build a protected client Initial packet (the inverse of `decrypt`), padded to 1200 bytes.
    pub(crate) fn initial(version: u32, dcid: &[u8], pn: u32, crypto: &[(u64, &[u8])]) -> Vec<u8> {
        let k = client_keys(version, dcid).unwrap();
        let mut payload = Vec::new();
        for (off, data) in crypto {
            payload.push(0x06);
            put_varint(&mut payload, *off);
            put_varint(&mut payload, data.len() as u64);
            payload.extend_from_slice(data);
        }
        payload.push(0x01); // PING
        let typ = if version == V2 { 1 } else { 0 };
        let mut h = vec![0xc0 | (typ << 4) | 0x03];
        h.extend_from_slice(&version.to_be_bytes());
        h.push(dcid.len() as u8);
        h.extend_from_slice(dcid);
        h.push(0); // no source id
        h.push(0); // no token
        let pad = 1200usize.saturating_sub(h.len() + 2 + 4 + payload.len() + 16);
        payload.resize(payload.len() + pad, 0);
        put_varint(&mut h, (4 + payload.len() + 16) as u64);
        let pn_offset = h.len();
        h.extend_from_slice(&pn.to_be_bytes());
        let mut nonce = k.iv;
        for (i, b) in u64::from(pn).to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let ct = Aes128Gcm::new(GenericArray::from_slice(&k.key))
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &payload,
                    aad: &h,
                },
            )
            .unwrap();
        let mut pkt = h;
        pkt.extend_from_slice(&ct);
        let mut mask = GenericArray::clone_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
        Aes128::new(GenericArray::from_slice(&k.hp)).encrypt_block(&mut mask);
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    /// A TLS ClientHello handshake message (no record header) naming `sni`.
    pub(crate) fn hello(sni: &str, extra: usize) -> Vec<u8> {
        let rec = crate::tls::tests::hello_record(sni, extra);
        rec[5..].to_vec()
    }

    #[test]
    fn reads_sni_from_one_packet_v1_and_v2() {
        let h = hello("www.casino.example", 0);
        for v in [V1, V2] {
            let p = initial(v, &[1, 2, 3, 4, 5, 6, 7, 8], 0, &[(0, &h)]);
            let mut a = Assembly::default();
            match a.add(initial_crypto(&p).unwrap()) {
                Progress::Done(ch) => assert_eq!(ch.sni.as_deref(), Some("www.casino.example")),
                _ => panic!("not read"),
            }
        }
    }

    #[test]
    fn far_offset_sets_no_memory_aside() {
        // security audit: one piece at offset 65000 used to make a 64 KB buffer per connection
        let mut a = Assembly::default();
        assert!(matches!(
            a.add(vec![(65_000, vec![1; 10])]),
            Progress::Unreadable
        ));
        assert!(a.buf.capacity() < 1024);
        let mut a = Assembly::default();
        assert!(matches!(
            a.add(vec![(u64::MAX - 2, vec![1; 10])]),
            Progress::Unreadable
        ));
    }

    #[test]
    fn reassembles_split_and_shuffled_hello() {
        let h = hello("big.example", 1600);
        let (a1, rest) = h.split_at(500);
        let (a2, a3) = rest.split_at(700);
        let dcid = [9u8; 8];
        // second datagram carries the start, first carries the middle and the end, out of order
        let p1 = initial(V1, &dcid, 1, &[(1200, a3), (500, a2)]);
        let p2 = initial(V1, &dcid, 2, &[(0, a1)]);
        let mut a = Assembly::default();
        assert!(matches!(
            a.add(initial_crypto(&p1).unwrap()),
            Progress::More
        ));
        match a.add(initial_crypto(&p2).unwrap()) {
            Progress::Done(ch) => assert_eq!(ch.sni.as_deref(), Some("big.example")),
            _ => panic!("not reassembled"),
        }
    }

    #[test]
    fn garbage_and_tampering() {
        assert!(initial_crypto(&[0xc0, 0, 0, 0, 1, 8]).is_none());
        assert!(initial_crypto(&[0x40; 50]).is_none()); // short header
        let mut p = initial(V1, &[1; 8], 0, &[(0, &hello("a.example", 0))]);
        let n = p.len();
        p[n - 3] ^= 1; // the authentication tag no longer matches
        assert!(initial_crypto(&p).is_none());
    }
}
