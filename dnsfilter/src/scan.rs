//! Virus scanning with ClamAV: files coming in (plain HTTP through the proxy, and inspected HTTPS) are handed to
//! clamd over its unix socket (INSTREAM) before the user gets them.
//!
//! Off unless the admin turns it on (/etc/wsa/scan.json, written by the web UI, which also starts clamd). Always
//! fail-open: when clamd is down, slow or answers oddly, or too much is being held for scanning at once, the file
//! goes through unscanned. Only files are scanned (not parts of web pages), only up to a size (clamd's own stream
//! limit is 25 MB by default) and never from trusted download sites (downloads.json): bigger files and the
//! vendors' own downloads (an 8 GB Windows image) pass as they come, without being held.

use serde::Deserialize;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Most memory held for scanning at once (all connections together); beyond it files pass unscanned.
const BUDGET: u64 = 256 * 1024 * 1024;
static HELD: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct Scan {
    pub on: bool,
    pub socket: PathBuf,
    /// Largest file scanned, in bytes.
    pub max_bytes: u64,
    pub timeout: Duration,
}

impl Default for Scan {
    fn default() -> Self {
        Scan {
            on: false,
            socket: PathBuf::from("/var/run/clamav/clamd.ctl"),
            max_bytes: 25 * 1024 * 1024,
            timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Deserialize, Default)]
struct File {
    #[serde(default)]
    on: bool,
    socket: Option<PathBuf>,
    max_mb: Option<u64>,
}

impl Scan {
    /// Missing file: off. A broken file is reported and counts as off.
    pub fn load(path: &Path, warn: &mut dyn FnMut(String)) -> Self {
        let f: File = match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t).unwrap_or_else(|e| {
                warn(format!(
                    "scan: {}: {e}; virus scanning is off",
                    path.display()
                ));
                File::default()
            }),
            Err(_) => File::default(),
        };
        let d = Scan::default();
        Scan {
            on: f.on,
            socket: f.socket.unwrap_or(d.socket),
            max_bytes: f
                .max_mb
                .map_or(d.max_bytes, |m| m.clamp(1, 100) * 1024 * 1024),
            timeout: d.timeout,
        }
    }
}

/// Memory set aside for one file being scanned; given back when dropped.
pub struct Held(&'static AtomicU64, u64);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::SeqCst);
    }
}

/// Set aside `n` bytes, or None when that would go over the budget.
pub fn hold(n: u64) -> Option<Held> {
    hold_in(&HELD, BUDGET, n)
}

fn hold_in(held: &'static AtomicU64, budget: u64, n: u64) -> Option<Held> {
    let mut cur = held.load(Ordering::SeqCst);
    loop {
        if cur + n > budget {
            return None;
        }
        match held.compare_exchange(cur, cur + n, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Some(Held(held, n)),
            Err(c) => cur = c,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Found {
    Clean,
    Virus(String),
    /// clamd could not be asked or gave no usable answer (the file goes through).
    Failed(String),
}

/// Ask clamd about `data` (INSTREAM: "zINSTREAM\0", chunks of <u32 big-endian length><bytes>, a zero length).
pub fn clamd(socket: &Path, data: &[u8], timeout: Duration) -> Found {
    let mut s = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) => return Found::Failed(format!("clamd: {}: {e}", socket.display())),
    };
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let send = |s: &mut UnixStream| -> std::io::Result<()> {
        s.write_all(b"zINSTREAM\0")?;
        for c in data.chunks(64 * 1024) {
            s.write_all(&(c.len() as u32).to_be_bytes())?;
            s.write_all(c)?;
        }
        s.write_all(&0u32.to_be_bytes())?;
        s.flush()
    };
    // clamd may answer early (a size limit) and close; its answer still counts
    let sent = send(&mut s);
    let mut answer = Vec::new();
    let _ = s.take(4096).read_to_end(&mut answer);
    let text = String::from_utf8_lossy(&answer);
    let text = text.trim_end_matches(['\0', '\n']).trim();
    match parse(text) {
        Found::Failed(m) if sent.is_err() && text.is_empty() => Found::Failed(format!(
            "clamd: {}",
            sent.err().map_or(m, |e| e.to_string())
        )),
        f => f,
    }
}

/// "stream: OK", "stream: Eicar-Test-Signature FOUND", or an error.
fn parse(text: &str) -> Found {
    let body = text.strip_prefix("stream:").map(str::trim);
    match body {
        Some("OK") => Found::Clean,
        Some(b) if b.ends_with(" FOUND") => {
            let name = b.trim_end_matches(" FOUND").trim();
            // only the plain characters of a signature name (it goes into logs and a header)
            let name: String = name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "._-:/".contains(*c))
                .take(120)
                .collect();
            Found::Virus(if name.is_empty() {
                "Unknown".into()
            } else {
                name
            })
        }
        _ if text.is_empty() => Found::Failed("clamd: no answer".into()),
        _ => Found::Failed(format!("clamd: {}", &text[..text.len().min(200)])),
    }
}

/// The name to show for a file: its Content-Disposition name, else the last part of its address.
pub fn file_name(path: &str, headers: &[(String, String)]) -> String {
    if let Some(n) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-disposition"))
        .and_then(|(_, v)| crate::downloads::disposition_name(v))
        .filter(|n| !n.is_empty())
    {
        return n;
    }
    let p = path.split(['?', '#']).next().unwrap_or("");
    let last = p.rsplit('/').next().unwrap_or("");
    if last.is_empty() {
        "file".into()
    } else {
        last.to_string()
    }
}

/// Whether an answer with these headers is a file to scan, and its length: a declared length (a body sent in
/// chunks is not held), within the limit, and not a part of a web page.
pub fn wanted(scan: &Scan, headers: &[(String, String)]) -> Option<u64> {
    let h = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    if h("transfer-encoding").is_some() {
        return None;
    }
    let n: u64 = h("content-length")?.parse().ok()?;
    if n == 0 || n > scan.max_bytes {
        return None;
    }
    let ct = h("content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if crate::downloads::web_part(&ct) {
        return None;
    }
    Some(n)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// The EICAR test file (a harmless string every scanner reports).
    pub(crate) const EICAR: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// A stand-in clamd: reads INSTREAM, reports EICAR when the data holds it. Returns its socket path.
    pub fn fake_clamd(dir: &Path) -> PathBuf {
        let path = dir.join("clamd.sock");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                std::thread::spawn(move || {
                    let mut cmd = [0u8; 10];
                    if c.read_exact(&mut cmd).is_err() || &cmd != b"zINSTREAM\0" {
                        let _ = c.write_all(b"UNKNOWN COMMAND\0");
                        return;
                    }
                    let mut data = Vec::new();
                    loop {
                        let mut len = [0u8; 4];
                        if c.read_exact(&mut len).is_err() {
                            return;
                        }
                        let n = u32::from_be_bytes(len) as usize;
                        if n == 0 {
                            break;
                        }
                        let mut b = vec![0u8; n];
                        if c.read_exact(&mut b).is_err() {
                            return;
                        }
                        data.extend_from_slice(&b);
                    }
                    let found = data.windows(EICAR.len()).any(|w| w == EICAR);
                    let _ = c.write_all(if found {
                        b"stream: Eicar-Test-Signature FOUND\0"
                    } else {
                        b"stream: OK\0"
                    });
                });
            }
        });
        path
    }

    #[test]
    fn answers() {
        assert_eq!(parse("stream: OK"), Found::Clean);
        assert_eq!(
            parse("stream: Win.Test.EICAR_HDB-1 FOUND"),
            Found::Virus("Win.Test.EICAR_HDB-1".into())
        );
        assert_eq!(
            parse("stream: Evil\r\nName<x> FOUND"),
            Found::Virus("EvilNamex".into())
        );
        assert!(matches!(
            parse("INSTREAM size limit exceeded. ERROR"),
            Found::Failed(_)
        ));
        assert!(matches!(parse(""), Found::Failed(_)));
    }

    #[test]
    fn talks_to_clamd() {
        let dir = std::env::temp_dir().join(format!("wsa-scan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = fake_clamd(&dir);
        let t = Duration::from_secs(5);
        assert_eq!(clamd(&sock, b"just a file", t), Found::Clean);
        let mut big = vec![b'a'; 200_000];
        big.extend_from_slice(EICAR);
        assert_eq!(
            clamd(&sock, &big, t),
            Found::Virus("Eicar-Test-Signature".into())
        );
        assert!(matches!(
            clamd(&dir.join("none.sock"), b"x", t),
            Found::Failed(_)
        ));
    }

    #[test]
    fn what_is_scanned() {
        let s = Scan {
            on: true,
            ..Scan::default()
        };
        let hd = |p: &[(&str, &str)]| -> Vec<(String, String)> {
            p.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let file = hd(&[
            ("Content-Type", "application/octet-stream"),
            ("Content-Length", "5000"),
        ]);
        assert_eq!(wanted(&s, &file), Some(5000));
        assert_eq!(wanted(&s, &hd(&[("Content-Length", "5000")])), Some(5000));
        assert_eq!(
            wanted(
                &s,
                &hd(&[("Content-Type", "text/html"), ("Content-Length", "5000")])
            ),
            None
        );
        assert_eq!(
            wanted(
                &s,
                &hd(&[("Content-Type", "image/png"), ("Content-Length", "5000")])
            ),
            None
        );
        let big = (26 * 1024 * 1024).to_string();
        assert_eq!(wanted(&s, &hd(&[("Content-Length", &big)])), None);
        assert_eq!(wanted(&s, &hd(&[("Transfer-Encoding", "chunked")])), None);
        assert_eq!(file_name("/a/b/setup.exe?x=1", &[]), "setup.exe");
        assert_eq!(
            file_name(
                "/dl",
                &hd(&[("Content-Disposition", "attachment; filename=\"r.zip\"")])
            ),
            "r.zip"
        );
        assert_eq!(file_name("/", &[]), "file");
    }

    #[test]
    fn budget() {
        static H: AtomicU64 = AtomicU64::new(0);
        let a = hold_in(&H, 100, 90).unwrap();
        assert!(hold_in(&H, 100, 20).is_none());
        drop(a);
        assert!(hold_in(&H, 100, 20).is_some());
    }

    #[test]
    fn settings() {
        let dir = std::env::temp_dir().join(format!("wsa-scanset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("scan.json");
        assert!(!Scan::load(&p, &mut |_| {}).on);
        std::fs::write(&p, r#"{"on": true, "max_mb": 10}"#).unwrap();
        let s = Scan::load(&p, &mut |_| {});
        assert!(s.on && s.max_bytes == 10 * 1024 * 1024);
        std::fs::write(&p, "{broken").unwrap();
        let mut warned = false;
        assert!(!Scan::load(&p, &mut |_| warned = true).on && warned);
    }
}
