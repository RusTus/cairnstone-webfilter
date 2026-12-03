//! TLS ClientHello: the first message of an HTTPS (or DNS-over-TLS) connection. It names the site the
//! client wants (SNI) in the clear - unless Encrypted ClientHello is used, in which case the visible name is
//! the provider's public name. Parsed from the start of the client's TCP stream (which may take more than
//! one segment: post-quantum key shares make ClientHellos larger than one packet).

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// Not a TLS handshake: stop looking at this connection.
    NotTls,
    /// Looks like TLS but more bytes are needed.
    Incomplete,
    Complete(ClientHello),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    /// Encrypted ClientHello offered (the SNI above is then only the outer, public name).
    pub ech: bool,
}

const MAX_HELLO: usize = 64 * 1024;

/// Parse the start of a client's TCP stream.
pub fn parse(stream: &[u8]) -> Hello {
    // Collect the handshake bytes from consecutive TLS records (type 22).
    let mut hs = Vec::new();
    let mut rest = stream;
    let mut first = true;
    loop {
        if rest.len() < 5 {
            if first && !rest.is_empty() && rest[0] != 22 {
                return Hello::NotTls;
            }
            break;
        }
        let (ctype, major) = (rest[0], rest[1]);
        if ctype != 22 || major != 3 {
            if first {
                return Hello::NotTls;
            }
            break;
        }
        first = false;
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if len == 0 || len > 16384 + 2048 {
            return Hello::NotTls;
        }
        let end = (5 + len).min(rest.len());
        hs.extend_from_slice(&rest[5..end]);
        if end < 5 + len {
            break; // record continues in later segments
        }
        rest = &rest[end..];
        if hs.len() >= 4 {
            let need = 4 + u24(&hs[1..4]);
            if hs.len() >= need {
                break;
            }
        }
    }
    if hs.len() < 4 {
        return Hello::Incomplete;
    }
    if hs[0] != 1 {
        return Hello::NotTls; // not a ClientHello
    }
    let need = 4 + u24(&hs[1..4]);
    if need > MAX_HELLO {
        return Hello::NotTls;
    }
    if hs.len() < need {
        return Hello::Incomplete;
    }
    match client_hello(&hs[4..need]) {
        Some(h) => Hello::Complete(h),
        None => Hello::NotTls,
    }
}

fn u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

/// A little cursor over a byte slice; every read is bounds-checked.
pub(crate) struct Cur<'a>(pub(crate) &'a [u8]);

impl<'a> Cur<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// The ClientHello body (after the 4-byte handshake header). Also used for QUIC.
pub fn client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut c = Cur(body);
    c.take(2)?; // legacy version
    c.take(32)?; // random
    c.vec8()?; // session id
    c.vec16()?; // cipher suites
    c.vec8()?; // compression methods
    let mut out = ClientHello::default();
    if c.0.is_empty() {
        return Some(out); // no extensions (very old clients)
    }
    let mut ext = Cur(c.vec16()?);
    while !ext.0.is_empty() {
        let typ = ext.u16()?;
        let data = ext.vec16()?;
        match typ {
            0 => out.sni = sni(data),
            16 => out.alpn = alpn(data).unwrap_or_default(),
            0xfe0d => out.ech = true,
            _ => {}
        }
    }
    Some(out)
}

fn sni(data: &[u8]) -> Option<String> {
    let mut list = Cur(Cur(data).vec16()?);
    while !list.0.is_empty() {
        let kind = list.u8()?;
        let name = list.vec16()?;
        if kind == 0 {
            let s = std::str::from_utf8(name).ok()?;
            let ok = !s.is_empty()
                && s.len() <= 253
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
            return ok.then(|| s.trim_end_matches('.').to_ascii_lowercase());
        }
    }
    None
}

fn alpn(data: &[u8]) -> Option<Vec<String>> {
    let mut list = Cur(Cur(data).vec16()?);
    let mut out = Vec::new();
    while !list.0.is_empty() {
        out.push(String::from_utf8_lossy(list.vec8()?).into_owned());
    }
    Some(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A ClientHello body with the given SNI and extra padding (to make it span segments).
    pub fn hello_body(sni: &str, pad: usize) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([7u8; 32]);
        b.push(0); // session id
        b.extend([0, 2, 0x13, 0x01]); // one cipher suite
        b.extend([1, 0]); // null compression
        let mut ext = Vec::new();
        // SNI
        let name = sni.as_bytes();
        let mut list = vec![0];
        list.extend((name.len() as u16).to_be_bytes());
        list.extend(name);
        let mut sni_ext = (list.len() as u16).to_be_bytes().to_vec();
        sni_ext.extend(list);
        ext.extend(0u16.to_be_bytes());
        ext.extend((sni_ext.len() as u16).to_be_bytes());
        ext.extend(sni_ext);
        // ALPN h2
        ext.extend(16u16.to_be_bytes());
        ext.extend(5u16.to_be_bytes());
        ext.extend([0, 3, 2, b'h', b'2']);
        // padding (extension 21)
        ext.extend(21u16.to_be_bytes());
        ext.extend((pad as u16).to_be_bytes());
        ext.extend(vec![0u8; pad]);
        b.extend((ext.len() as u16).to_be_bytes());
        b.extend(ext);
        b
    }

    /// A full TLS record carrying a ClientHello.
    pub fn hello_record(sni: &str, pad: usize) -> Vec<u8> {
        let body = hello_body(sni, pad);
        let mut hs = vec![1];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn parses_sni_and_alpn() {
        let r = hello_record("WWW.Casino.Example", 10);
        match parse(&r) {
            Hello::Complete(h) => {
                assert_eq!(h.sni.as_deref(), Some("www.casino.example"));
                assert_eq!(h.alpn, vec!["h2"]);
                assert!(!h.ech);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn split_hello_needs_more_then_completes() {
        let r = hello_record("big.example", 2000);
        assert_eq!(parse(&r[..1400]), Hello::Incomplete);
        assert_eq!(parse(&r[..3]), Hello::Incomplete);
        assert!(matches!(parse(&r), Hello::Complete(h) if h.sni.as_deref() == Some("big.example")));
    }

    #[test]
    fn not_tls() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Hello::NotTls);
        assert_eq!(parse(b"SSH-2.0-OpenSSH"), Hello::NotTls);
        // a TLS record that is not a handshake (application data)
        assert_eq!(parse(&[23, 3, 3, 0, 5, 1, 2, 3, 4, 5]), Hello::NotTls);
        // garbage inside a complete hello
        let mut r = hello_record("x.example", 0);
        let n = r.len();
        r.truncate(n - 3);
        let len = (r.len() - 5) as u16;
        r[3..5].copy_from_slice(&len.to_be_bytes());
        r[6..9].copy_from_slice(&[0, 0, (len - 4) as u8]);
        assert_eq!(parse(&r), Hello::NotTls);
    }
}
