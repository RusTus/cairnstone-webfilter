//! Open files (sockets included) of this process: counted, shown on the Status page, and a way out when they run
//! short. A filter that cannot open a file or socket stops working without stopping: its alive mark goes stale and
//! the guard lets traffic pass unfiltered. Better to say so loudly and exit, so systemd starts a fresh one in two
//! seconds (well inside the guard's ten).

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Where the counts go (read by the web UI's Status page).
pub const STATUS: &str = "/run/wsa/dns-fds.json";

/// Connections diverted from the bridge (HTTPS inspection on the bridge) open now.
pub static BRIDGE_CONNS: AtomicUsize = AtomicUsize::new(0);
/// Connections through proxy mode open now.
pub static PROXY_CONNS: AtomicUsize = AtomicUsize::new(0);
/// Times "too many open files" was seen since the last check.
static OUT_OF_FILES: AtomicU64 = AtomicU64::new(0);

/// Exit when this share (per cent) of the limit is open.
const EXIT_AT: usize = 95;

/// Note an error: "too many open files" (for the process or the whole system) is counted.
pub fn note(e: &io::Error) {
    if is_out_of_files(e) {
        OUT_OF_FILES.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn is_out_of_files(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE))
}

/// The soft limit raised to the hard one (the unit file sets both; this covers running by hand). Returns the
/// limit now in force.
pub fn raise_limit() -> usize {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit with a pointer to a live rlimit.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 {
            return 1024;
        }
        if r.rlim_cur < r.rlim_max {
            let want = libc::rlimit {
                rlim_cur: r.rlim_max,
                rlim_max: r.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &want) == 0 {
                r = want;
            }
        }
    }
    usize::try_from(r.rlim_cur).unwrap_or(usize::MAX)
}

fn limit() -> usize {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit with a pointer to a live rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) } != 0 {
        return 1024;
    }
    usize::try_from(r.rlim_cur).unwrap_or(usize::MAX)
}

/// (open, of them sockets) in a /proc/<pid>/fd folder. None if it cannot be read (itself an open file).
pub fn count(dir: &Path) -> Option<(usize, usize)> {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            note(&e);
            return None;
        }
    };
    let (mut open, mut sockets) = (0usize, 0usize);
    for e in rd.flatten() {
        open += 1;
        if fs::read_link(e.path()).is_ok_and(|t| t.to_string_lossy().starts_with("socket:")) {
            sockets += 1;
        }
    }
    // (the folder itself was open while it was read)
    Some((open.saturating_sub(1), sockets))
}

/// Why to exit now, if so.
pub fn verdict(open: Option<usize>, limit: usize, out_of_files: u64) -> Option<String> {
    if out_of_files > 0 {
        return Some(format!(
            "too many open files ({} of {limit} open; {out_of_files} refused)",
            open.map_or("?".into(), |n| n.to_string())
        ));
    }
    let open = open?;
    (limit > 0 && open * 100 >= limit * EXIT_AT)
        .then(|| format!("too many open files ({open} of {limit} open)"))
}

pub fn status_json(t: u64, open: usize, sockets: usize, limit: usize) -> String {
    format!(
        "{{\"t\":{t},\"open\":{open},\"sockets\":{sockets},\"limit\":{limit},\"bridge_conns\":{},\"proxy_conns\":{}}}\n",
        BRIDGE_CONNS.load(Ordering::Relaxed),
        PROXY_CONNS.load(Ordering::Relaxed)
    )
}

/// Every five seconds: count, write the status file, and exit if the files are running out.
pub fn spawn() {
    std::thread::spawn(|| {
        loop {
            let c = count(Path::new("/proc/self/fd"));
            let lim = limit();
            let seen = OUT_OF_FILES.swap(0, Ordering::Relaxed);
            if let Some(why) = verdict(c.map(|c| c.0), lim, seen) {
                eprintln!("wsa-dns: STOPPING: {why}; exiting so systemd starts it again");
                if let Some((_, sockets)) = c {
                    eprintln!(
                        "wsa-dns: {sockets} sockets; connections: {} on the bridge, {} through the proxy",
                        BRIDGE_CONNS.load(Ordering::Relaxed),
                        PROXY_CONNS.load(Ordering::Relaxed)
                    );
                }
                std::process::exit(75);
            }
            if let Some((open, sockets)) = c {
                let tmp = format!("{STATUS}.tmp");
                let body = status_json(crate::now_secs(), open, sockets, lim);
                match fs::write(&tmp, body).and_then(|_| fs::rename(&tmp, STATUS)) {
                    Ok(()) => {}
                    Err(e) => note(&e),
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

/// Counts a connection while it lives.
pub struct Held(&'static AtomicUsize);

impl Held {
    pub fn new(c: &'static AtomicUsize) -> Self {
        c.fetch_add(1, Ordering::Relaxed);
        Held(c)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exits_when_short() {
        assert_eq!(verdict(Some(339), 1024, 0), None);
        assert_eq!(verdict(Some(972), 1024, 0), None);
        assert!(verdict(Some(973), 1024, 0).unwrap().contains("973 of 1024"));
        assert!(verdict(Some(10), 65536, 1).unwrap().contains("1 refused"));
        assert!(verdict(None, 65536, 3).unwrap().contains("? of 65536"));
        assert_eq!(verdict(None, 65536, 0), None);
    }

    #[test]
    fn notes_only_out_of_files() {
        let before = OUT_OF_FILES.load(Ordering::Relaxed);
        note(&io::Error::from_raw_os_error(libc::ECONNRESET));
        assert_eq!(OUT_OF_FILES.load(Ordering::Relaxed), before);
        assert!(is_out_of_files(&io::Error::from_raw_os_error(libc::EMFILE)));
        assert!(is_out_of_files(&io::Error::from_raw_os_error(libc::ENFILE)));
    }

    #[test]
    fn counts_own_files() {
        let (open, _) = count(Path::new("/proc/self/fd")).unwrap();
        let f = fs::File::open("/proc/self/status").unwrap();
        let (open2, _) = count(Path::new("/proc/self/fd")).unwrap();
        assert!(open > 0 && open2 > 0); // (other tests open files alongside)
        drop(f);
        let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (_, sockets) = count(Path::new("/proc/self/fd")).unwrap();
        assert!(sockets >= 1);
        drop(s);
    }

    #[test]
    fn held_counts() {
        static C: AtomicUsize = AtomicUsize::new(0);
        {
            let _a = Held::new(&C);
            let _b = Held::new(&C);
            assert_eq!(C.load(Ordering::Relaxed), 2);
        }
        assert_eq!(C.load(Ordering::Relaxed), 0);
        let j = status_json(5, 10, 4, 1024);
        assert!(j.starts_with("{\"t\":5,\"open\":10,\"sockets\":4,\"limit\":1024,"));
    }
}
