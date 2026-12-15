//! Download type rules: a group can block (or warn about, or in audit mode only log) downloads of programs,
//! scripts, disk images and password-protected archives, with "dl:<kind>" in its block_categories.
//!
//! A download is recognised from its answer, so only where the filter sees it: plain HTTP through the proxy, and
//! HTTPS in inspected groups. From the file name (Content-Disposition, else the address), the type the site
//! declares, and the first bytes (a Windows program starts with "MZ"; a zip file says when it is encrypted).
//! Web page parts (pages, scripts, styles, pictures) are never counted, whatever their address ends in.
//!
//! Trusted download sites (the vendors' own download servers, /usr/local/lib/wsa/downloads.json, plus the
//! admin's changes in /etc/wsa/downloads.json) are never checked: no type rule, no scan.

use crate::lists::DomainLists;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Programs,
    Scripts,
    DiskImages,
    Encrypted,
}

impl Kind {
    pub fn category(self) -> &'static str {
        match self {
            Kind::Programs => "dl:programs",
            Kind::Scripts => "dl:scripts",
            Kind::DiskImages => "dl:disk_images",
            Kind::Encrypted => "dl:encrypted",
        }
    }
}

pub const CATEGORIES: &[&str] = &[
    "dl:programs",
    "dl:scripts",
    "dl:disk_images",
    "dl:encrypted",
];

const PROGRAMS: &[&str] = &[
    "exe",
    "msi",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "msp",
    "scr",
    "com",
    "pif",
    "cpl",
    "dll",
    "sys",
    "jar",
    "apk",
    "xapk",
    "dmg",
    "pkg",
    "deb",
    "rpm",
    "appimage",
    "run",
];
const SCRIPTS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk",
    "url", "reg", "scf", "inf", "msc", "sh",
];
const DISK_IMAGES: &[&str] = &["iso", "img", "vhd", "vhdx", "vmdk", "udf"];

fn by_ext(name: &str) -> Option<Kind> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let e = ext.as_str();
    if PROGRAMS.contains(&e) {
        Some(Kind::Programs)
    } else if SCRIPTS.contains(&e) {
        Some(Kind::Scripts)
    } else if DISK_IMAGES.contains(&e) {
        Some(Kind::DiskImages)
    } else {
        None
    }
}

fn by_type(ct: &str) -> Option<Kind> {
    match ct {
        "application/x-msdownload"
        | "application/x-msdos-program"
        | "application/x-dosexec"
        | "application/x-executable"
        | "application/vnd.microsoft.portable-executable"
        | "application/x-ms-installer"
        | "application/x-msi"
        | "application/x-ms-dos-executable"
        | "application/vnd.android.package-archive"
        | "application/x-apple-diskimage" => Some(Kind::Programs),
        "application/hta"
        | "application/x-bat"
        | "application/x-msdos-batch"
        | "application/x-ms-shortcut" => Some(Kind::Scripts),
        "application/x-iso9660-image"
        | "application/x-cd-image"
        | "application/x-raw-disk-image" => Some(Kind::DiskImages),
        _ => None,
    }
}

/// Parts of web pages, never counted as downloads by their address alone.
pub(crate) fn web_part(ct: &str) -> bool {
    ct.starts_with("text/")
        || ct.starts_with("image/")
        || ct.starts_with("font/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.contains("javascript")
        || ct.contains("json")
        || ct.contains("xml")
        || ct == "application/wasm"
}

/// The file name in a Content-Disposition header (filename*=UTF-8''... wins over filename=...).
pub fn disposition_name(v: &str) -> Option<String> {
    let mut plain = None;
    for part in v.split(';').map(str::trim) {
        let Some((k, val)) = part.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let val = val.trim().trim_matches('"');
        if k == "filename*" {
            let raw = val.rsplit("''").next().unwrap_or(val);
            return Some(pct_decode(raw));
        }
        if k == "filename" {
            plain = Some(val.to_string());
        }
    }
    plain
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(n) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("x"), 16)
        {
            out.push(n);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A part of a page the browser fetched by itself (the request's Sec-Fetch-Dest: a script, a style sheet, a
/// picture...), not something the person opened or saved.
pub fn page_part(dest: Option<&str>) -> bool {
    dest.is_some_and(|d| {
        matches!(
            d.trim().to_ascii_lowercase().as_str(),
            "script"
                | "style"
                | "image"
                | "font"
                | "audio"
                | "video"
                | "track"
                | "worker"
                | "sharedworker"
                | "serviceworker"
                | "manifest"
                | "object"
                | "embed"
                | "audioworklet"
                | "paintworklet"
                | "xslt"
                | "report"
                | "json"
                | "webidentity"
        )
    })
}

/// What a download is, if it is one of the kinds: the kind and the file name to show.
#[cfg(test)]
pub fn sniff(path: &str, headers: &[(String, String)], first: &[u8]) -> Option<(Kind, String)> {
    sniff_for(path, headers, first, None)
}

/// sniff, knowing what the browser fetched it as (Sec-Fetch-Dest): a part of a page (a <script>, a picture...) is
/// never a download unless the site sends it as an attachment. Opening a page or a file (document, iframe), fetch()
/// and requests without the header (PowerShell, curl) are checked as before.
pub fn sniff_for(
    path: &str,
    headers: &[(String, String)],
    first: &[u8],
    dest: Option<&str>,
) -> Option<(Kind, String)> {
    let h = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    if page_part(dest)
        && !h("content-disposition").is_some_and(|v| {
            v.trim_start()
                .to_ascii_lowercase()
                .starts_with("attachment")
        })
    {
        return None;
    }
    let ct = h("content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let from_disposition = h("content-disposition").and_then(disposition_name);
    let path_name = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .map(pct_decode)
        .unwrap_or_default();
    let name = from_disposition
        .clone()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path_name.clone());
    let name: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
    // compressed in transit: the first bytes say nothing
    let encoded = h("content-encoding").is_some_and(|e| !e.eq_ignore_ascii_case("identity"));
    if let Some(k) = from_disposition.as_deref().and_then(by_ext) {
        return Some((k, name));
    }
    if let Some(k) = by_type(&ct) {
        return Some((k, name));
    }
    if web_part(&ct) {
        return None;
    }
    if let Some(k) = by_ext(&path_name) {
        return Some((k, name));
    }
    if !encoded {
        if first.starts_with(b"MZ") && first.len() >= 64 {
            return Some((Kind::Programs, name));
        }
        // zip: local file header, general purpose flag bit 0 = encrypted
        if first.len() >= 8 && first.starts_with(b"PK\x03\x04") && first[6] & 1 == 1 {
            return Some((Kind::Encrypted, name));
        }
    }
    None
}

#[derive(Debug, Default, Deserialize)]
struct Vendor {
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct File {
    #[serde(default)]
    trusted: Vec<Vendor>,
}

/// The admin's changes (web UI): sites added to / taken off the built-in list.
#[derive(Debug, Default, Deserialize)]
struct Local {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

#[derive(Default)]
pub struct Trusted {
    names: DomainLists,
    pub count: usize,
}

impl Trusted {
    /// Missing or broken built-in file: no built-in trusted sites (the admin's own still count).
    pub fn load(file: &Path, local: &Path, warn: &mut dyn FnMut(String)) -> Self {
        let f: File = match std::fs::read_to_string(file) {
            Ok(t) => serde_json::from_str(&t).unwrap_or_else(|e| {
                warn(format!("downloads: {}: {e}", file.display()));
                File::default()
            }),
            Err(e) => {
                warn(format!("downloads: {}: {e}", file.display()));
                File::default()
            }
        };
        let l: Local = std::fs::read_to_string(local)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self::build(f, l)
    }

    fn build(f: File, l: Local) -> Self {
        let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
        let removed: Vec<String> = l.remove.iter().map(|s| norm(s)).collect();
        let mut t = Trusted::default();
        for n in f
            .trusted
            .iter()
            .flat_map(|v| v.names.iter())
            .chain(l.add.iter())
        {
            let n = norm(n);
            if !removed.contains(&n) {
                t.names.add_domain("trusted", &n);
                t.count += 1;
            }
        }
        t
    }

    pub fn has(&self, site: &str) -> bool {
        self.names.lookup(site).is_some()
    }

    #[cfg(test)]
    pub fn from_json(file: &str, local: &str) -> Self {
        Self::build(
            serde_json::from_str(file).unwrap(),
            serde_json::from_str(local).unwrap(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hd(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn recognised() {
        let none: &[u8] = b"";
        // by the address
        assert_eq!(
            sniff(
                "/files/Setup.EXE?x=1",
                &hd(&[("Content-Type", "application/octet-stream")]),
                none
            ),
            Some((Kind::Programs, "Setup.EXE".into()))
        );
        assert_eq!(
            sniff("/win11.iso", &[], none),
            Some((Kind::DiskImages, "win11.iso".into()))
        );
        // by the name the site gives
        assert_eq!(
            sniff(
                "/download?id=7",
                &hd(&[(
                    "Content-Disposition",
                    "attachment; filename=\"invoice.pdf.js\""
                )]),
                none
            ),
            Some((Kind::Scripts, "invoice.pdf.js".into()))
        );
        assert_eq!(
            sniff(
                "/d",
                &hd(&[(
                    "content-disposition",
                    "attachment; filename=a.txt; filename*=UTF-8''r%C3%A9sum%C3%A9.hta"
                )]),
                none
            ),
            Some((Kind::Scripts, "résumé.hta".into()))
        );
        // by the declared type
        assert_eq!(
            sniff(
                "/get",
                &hd(&[("Content-Type", "application/x-msdownload")]),
                none
            )
            .map(|x| x.0),
            Some(Kind::Programs)
        );
        // by the first bytes
        let mut mz = b"MZ".to_vec();
        mz.resize(128, 0);
        assert_eq!(
            sniff(
                "/blob",
                &hd(&[("Content-Type", "application/octet-stream")]),
                &mz
            )
            .map(|x| x.0),
            Some(Kind::Programs)
        );
        let zip = b"PK\x03\x04\x14\x00\x01\x00\x08\x00";
        assert_eq!(
            sniff("/x.zip", &[], zip).map(|x| x.0),
            Some(Kind::Encrypted)
        );
        let plain_zip = b"PK\x03\x04\x14\x00\x00\x00\x08\x00";
        assert_eq!(sniff("/x.zip", &[], plain_zip), None);
    }

    #[test]
    fn page_parts_by_fetch_dest() {
        let none: &[u8] = b"";
        let bin = hd(&[("Content-Type", "application/octet-stream")]);
        // a page's <script> sent as octet-stream: not a script download
        assert_eq!(
            sniff_for("/static/app.js", &bin, none, Some("script")),
            None
        );
        assert_eq!(sniff_for("/static/app.js", &[], none, Some("script")), None);
        let mut mz = b"MZ".to_vec();
        mz.resize(128, 0);
        assert_eq!(sniff_for("/img/x.png", &bin, &mz, Some("image")), None);
        // opening the file, or no header (curl, PowerShell): counted as before
        assert_eq!(
            sniff_for("/static/app.js", &bin, none, Some("document")).map(|x| x.0),
            Some(Kind::Scripts)
        );
        assert_eq!(
            sniff_for("/static/app.js", &bin, none, Some("empty")).map(|x| x.0),
            Some(Kind::Scripts)
        );
        assert_eq!(
            sniff_for("/static/app.js", &bin, none, None).map(|x| x.0),
            Some(Kind::Scripts)
        );
        // a part sent as an attachment is still a download
        assert_eq!(
            sniff_for(
                "/get",
                &hd(&[("Content-Disposition", "Attachment; filename=run.js")]),
                none,
                Some("script")
            ),
            Some((Kind::Scripts, "run.js".into()))
        );
    }

    #[test]
    fn web_parts_are_not_downloads() {
        let none: &[u8] = b"";
        // a page's script, a page whose address ends in .com, a picture
        assert_eq!(
            sniff(
                "/app.js",
                &hd(&[("Content-Type", "application/javascript")]),
                none
            ),
            None
        );
        assert_eq!(
            sniff(
                "/go/example.com",
                &hd(&[("Content-Type", "text/html; charset=utf-8")]),
                none
            ),
            None
        );
        assert_eq!(
            sniff("/logo.img", &hd(&[("Content-Type", "image/png")]), none),
            None
        );
        // "MZ" at the start of a text answer
        let mut mz = b"MZ".to_vec();
        mz.resize(128, b'a');
        assert_eq!(
            sniff("/notes", &hd(&[("Content-Type", "text/plain")]), &mz),
            None
        );
        // compressed in transit: the first bytes are not the file's
        assert_eq!(
            sniff("/blob", &hd(&[("Content-Encoding", "gzip")]), &mz),
            None
        );
        assert_eq!(
            sniff(
                "/report.pdf",
                &hd(&[("Content-Type", "application/pdf")]),
                none
            ),
            None
        );
    }

    #[test]
    fn names() {
        assert_eq!(
            disposition_name("attachment; filename=\"a b.exe\""),
            Some("a b.exe".into())
        );
        assert_eq!(disposition_name("inline"), None);
        assert_eq!(pct_decode("a%20b%zz%4"), "a b%zz%4");
    }

    #[test]
    fn trusted_sites() {
        let t = Trusted::from_json(
            r#"{"trusted": [{"vendor": "M", "names": ["download.microsoft.com", "cdimage.debian.org"]}]}"#,
            r#"{"add": ["files.example.com"], "remove": ["cdimage.debian.org"]}"#,
        );
        assert!(t.has("download.microsoft.com"));
        assert!(t.has("x.download.microsoft.com"));
        assert!(!t.has("microsoft.com"));
        assert!(!t.has("download.microsoft.com.evil.example"));
        assert!(t.has("files.example.com"));
        assert!(!t.has("cdimage.debian.org"));
        assert_eq!(t.count, 2);
    }

    #[test]
    fn shipped_list_loads() {
        let f = concat!(env!("CARGO_MANIFEST_DIR"), "/downloads.json");
        let t = Trusted::load(Path::new(f), Path::new("/nonexistent"), &mut |m| {
            panic!("{m}")
        });
        assert!(t.count > 40 && t.has("software-download.microsoft.com") && !t.has("github.com"));
    }
}
