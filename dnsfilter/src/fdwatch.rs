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

/// Open files in a /proc/<pid>/fd folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    pub open: usize,
    /// open files that are sockets
    pub socket_fds: usize,
    /// different sockets among them (two files can be the same socket: the watch copies below)
    pub sockets: usize,
}

/// Count a /proc/<pid>/fd folder. None if it cannot be read (itself an open file).
pub fn count(dir: &Path) -> Option<Counted> {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            note(&e);
            return None;
        }
    };
    let (mut open, mut socket_fds) = (0usize, 0usize);
    let mut inodes = std::collections::HashSet::new();
    for e in rd.flatten() {
        open += 1;
        if let Ok(t) = fs::read_link(e.path()) {
            let t = t.to_string_lossy();
            if t.starts_with("socket:") {
                socket_fds += 1;
                inodes.insert(t.into_owned());
            }
        }
    }
    // (the folder itself was open while it was read)
    Some(Counted {
        open: open.saturating_sub(1),
        socket_fds,
        sockets: inodes.len(),
    })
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

/// The status file. `sockets`: different sockets (as `ss` shows them); `socket_fds`: open files that are sockets,
/// more than `sockets` by the two copies each watched bridge connection keeps (`watch_copies`).
pub fn status_json(t: u64, c: Counted, limit: usize) -> String {
    let Counted {
        open,
        socket_fds,
        sockets,
    } = c;
    format!(
        "{{\"t\":{t},\"open\":{open},\"sockets\":{sockets},\"socket_fds\":{socket_fds},\"watch_copies\":{},\"limit\":{limit},\"bridge_conns\":{},\"proxy_conns\":{},\"closed_stale\":{}}}\n",
        2 * watched(),
        BRIDGE_CONNS.load(Ordering::Relaxed),
        PROXY_CONNS.load(Ordering::Relaxed),
        REAPED.load(Ordering::Relaxed)
    )
}

/// Every five seconds: count, write the status file, and exit if the files are running out.
pub fn spawn() {
    std::thread::spawn(|| {
        loop {
            let c = count(Path::new("/proc/self/fd"));
            let lim = limit();
            let seen = OUT_OF_FILES.swap(0, Ordering::Relaxed);
            if let Some(why) = verdict(c.map(|c| c.open), lim, seen) {
                eprintln!("wsa-dns: STOPPING: {why}; exiting so systemd starts it again");
                if let Some(c) = c {
                    eprintln!(
                        "wsa-dns: {} sockets ({} files); connections: {} on the bridge, {} through the proxy",
                        c.sockets,
                        c.socket_fds,
                        BRIDGE_CONNS.load(Ordering::Relaxed),
                        PROXY_CONNS.load(Ordering::Relaxed)
                    );
                }
                std::process::exit(75);
            }
            if let Some(c) = c {
                let tmp = format!("{STATUS}.tmp");
                let body = status_json(crate::now_secs(), c, lim);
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

// ---- the two legs of each connection carried on the bridge ----
//
// Each connection is a socket to the device and one to the site, served by its own thread. Whatever that thread is
// doing, this keeps an eye on both sockets from outside (the kernel's own view of them) and ends the pair when one
// side has gone, when neither has carried data for IDLE, or when one device has too many open.

/// No data either way, on either leg, for this long: the connection is closed.
pub const IDLE: Duration = Duration::from_secs(300);
/// One leg closed (or reset) this long while the other stays open: both are closed.
const ENDED_GRACE: Duration = Duration::from_secs(20);
/// Open connections one device may have through the box; above this its quietest one is closed.
#[cfg(not(test))]
pub const PER_DEVICE: usize = 300;
#[cfg(test)]
pub const PER_DEVICE: usize = 3;
const CHECK_EVERY: Duration = Duration::from_secs(10);

struct Entry {
    ip: std::net::IpAddr,
    client: std::net::TcpStream,
    up: std::net::TcpStream,
    ended_since: Option<std::time::Instant>,
    shut: bool,
}

/// Connections being watched now.
fn watched() -> usize {
    REG.lock()
        .ok()
        .and_then(|r| r.as_ref().map(|m| m.len()))
        .unwrap_or(0)
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static REG: std::sync::Mutex<Option<std::collections::HashMap<u64, Entry>>> =
    std::sync::Mutex::new(None);
/// Connections closed from outside since the start (for the status file).
pub static REAPED: AtomicU64 = AtomicU64::new(0);
static REAPER: std::sync::Once = std::sync::Once::new();

/// A connection watched while this lives.
pub struct Watched(u64);

impl Drop for Watched {
    fn drop(&mut self) {
        if let Ok(mut r) = REG.lock()
            && let Some(m) = r.as_mut()
        {
            m.remove(&self.0);
        }
    }
}

/// What the kernel says about a TCP socket: (state, ms since data last went out, ms since data last came in).
fn tcp_state(s: &std::net::TcpStream) -> Option<(u8, u32, u32)> {
    use std::os::fd::AsRawFd;
    // SAFETY: tcp_info is plain data; getsockopt fills at most `len` bytes of it.
    let mut i: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            &mut i as *mut libc::tcp_info as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some((i.tcpi_state, i.tcpi_last_data_sent, i.tcpi_last_data_recv))
}

const TCP_ESTABLISHED: u8 = 1;

fn setopt(s: &std::net::TcpStream, level: libc::c_int, name: libc::c_int, v: libc::c_int) {
    use std::os::fd::AsRawFd;
    // SAFETY: setsockopt on our own socket with a pointer to a live int.
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            name,
            &v as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// TCP keepalive (a probe after 60 s of silence, given up after 4 unanswered) and a limit on unacknowledged data:
/// a side that has gone away without a word is noticed within about two minutes.
pub fn keepalive(s: &std::net::TcpStream) {
    setopt(s, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    setopt(s, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
    setopt(s, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15);
    setopt(s, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4);
    setopt(s, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 120_000);
}

/// Why a connection should be closed now, if so. `legs`: the kernel's view of each leg (None: gone).
pub fn should_close(
    legs: [Option<(u8, u32, u32)>; 2],
    ended_for: Option<Duration>,
    idle: Duration,
) -> Option<&'static str> {
    let ended = legs
        .iter()
        .any(|l| l.is_none_or(|l| l.0 != TCP_ESTABLISHED));
    if ended && ended_for.is_some_and(|d| d >= ENDED_GRACE) {
        return Some("one side ended");
    }
    let quiet = legs
        .iter()
        .flatten()
        .flat_map(|l| [l.1, l.2])
        .min()
        .unwrap_or(u32::MAX);
    (u128::from(quiet) >= idle.as_millis()).then_some("idle")
}

fn quiet_ms(e: &Entry) -> u32 {
    [tcp_state(&e.client), tcp_state(&e.up)]
        .iter()
        .flatten()
        .flat_map(|l| [l.1, l.2])
        .min()
        .unwrap_or(u32::MAX)
}

fn shut(e: &mut Entry) {
    let _ = e.client.shutdown(std::net::Shutdown::Both);
    let _ = e.up.shutdown(std::net::Shutdown::Both);
    e.shut = true;
    REAPED.fetch_add(1, Ordering::Relaxed);
}

/// Watch a carried connection (device side `client`, site side `up`) until the result is dropped. Holds copies of
/// both sockets, so they stay valid for the check while it lives.
pub fn watch(
    ip: std::net::IpAddr,
    client: &std::net::TcpStream,
    up: &std::net::TcpStream,
) -> Option<Watched> {
    keepalive(client);
    keepalive(up);
    let (client, up) = (client.try_clone().ok()?, up.try_clone().ok()?);
    REAPER.call_once(|| {
        std::thread::spawn(reap_loop);
    });
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut r = REG.lock().ok()?;
    let m = r.get_or_insert_with(Default::default);
    // too many from this device: its quietest connection makes room
    let mine: Vec<u64> = m
        .iter()
        .filter(|(_, e)| e.ip == ip && !e.shut)
        .map(|(k, _)| *k)
        .collect();
    if mine.len() >= PER_DEVICE
        && let Some(k) = mine
            .iter()
            .max_by_key(|k| (quiet_ms(&m[k]), std::cmp::Reverse(**k)))
        && let Some(e) = m.get_mut(k)
    {
        shut(e);
        CAPPED.fetch_add(1, Ordering::Relaxed);
    }
    m.insert(
        id,
        Entry {
            ip,
            client,
            up,
            ended_since: None,
            shut: false,
        },
    );
    Some(Watched(id))
}

static CAPPED: AtomicU64 = AtomicU64::new(0);

fn reap_loop() {
    let mut said = std::time::Instant::now();
    let (mut idle_n, mut ended_n) = (0u64, 0u64);
    loop {
        std::thread::sleep(CHECK_EVERY);
        let now = std::time::Instant::now();
        if let Ok(mut r) = REG.lock()
            && let Some(m) = r.as_mut()
        {
            for e in m.values_mut().filter(|e| !e.shut) {
                let legs = [tcp_state(&e.client), tcp_state(&e.up)];
                let ended = legs
                    .iter()
                    .any(|l| l.is_none_or(|l| l.0 != TCP_ESTABLISHED));
                if ended {
                    e.ended_since.get_or_insert(now);
                }
                match should_close(legs, e.ended_since.map(|t| now - t), IDLE) {
                    Some("idle") => {
                        shut(e);
                        idle_n += 1;
                    }
                    Some(_) => {
                        shut(e);
                        ended_n += 1;
                    }
                    None => {}
                }
            }
        }
        // a line a minute at most, only when something was closed
        let capped = CAPPED.swap(0, Ordering::Relaxed);
        if said.elapsed() >= Duration::from_secs(60) && idle_n + ended_n + capped > 0 {
            eprintln!(
                "wsa-dns: closed connections left open on the bridge: {idle_n} idle {}+ min, {ended_n} already \
                 closed by the site or the device, {capped} over {PER_DEVICE} for one device",
                IDLE.as_secs() / 60
            );
            (idle_n, ended_n) = (0, 0);
            said = now;
        } else if capped > 0 {
            CAPPED.fetch_add(capped, Ordering::Relaxed);
        }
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
        let c = count(Path::new("/proc/self/fd")).unwrap();
        let f = fs::File::open("/proc/self/status").unwrap();
        let c2 = count(Path::new("/proc/self/fd")).unwrap();
        assert!(c.open > 0 && c2.open > 0); // (other tests open files alongside)
        drop(f);
        let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let copy = s.try_clone().unwrap();
        let c3 = count(Path::new("/proc/self/fd")).unwrap();
        assert!(c3.sockets >= 1 && c3.socket_fds >= c3.sockets);
        // the copy is one more file but the same socket (other tests may open sockets meanwhile, so look at ours)
        use std::os::fd::AsRawFd;
        let ino = |fd: i32| fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        assert_eq!(ino(s.as_raw_fd()), ino(copy.as_raw_fd()));
        drop((s, copy));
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
        let c = Counted {
            open: 10,
            socket_fds: 6,
            sockets: 4,
        };
        let j = status_json(5, c, 1024);
        assert!(
            j.starts_with("{\"t\":5,\"open\":10,\"sockets\":4,\"socket_fds\":6,\"watch_copies\":")
        );
        assert!(j.contains(",\"limit\":1024,"));
    }

    #[test]
    fn closes_what_is_left_open() {
        let est = Some((TCP_ESTABLISHED, 1_000, 2_000));
        let quiet = Some((TCP_ESTABLISHED, 400_000, 400_000));
        let close_wait = Some((8u8, 1_000, 1_000));
        // busy on both legs: kept
        assert_eq!(should_close([est, est], None, IDLE), None);
        // one leg quiet but the other carrying data: kept (a download, a push channel)
        assert_eq!(should_close([quiet, est], None, IDLE), None);
        // both quiet for 5 minutes: closed
        assert_eq!(should_close([quiet, quiet], None, IDLE), Some("idle"));
        // the device closed: given a moment to finish, then both closed
        assert_eq!(
            should_close([close_wait, est], Some(Duration::from_secs(5)), IDLE),
            None
        );
        assert_eq!(
            should_close([close_wait, est], Some(Duration::from_secs(25)), IDLE),
            Some("one side ended")
        );
        // a leg the kernel no longer knows
        assert_eq!(
            should_close([None, est], Some(Duration::from_secs(30)), IDLE),
            Some("one side ended")
        );
    }

    #[test]
    fn caps_one_device() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let ip: std::net::IpAddr = "192.0.2.77".parse().unwrap();
        let mut kept = Vec::new();
        for _ in 0..=PER_DEVICE {
            let far_c = TcpStream::connect(a).unwrap();
            let (c, _) = l.accept().unwrap();
            let far_u = TcpStream::connect(a).unwrap();
            let (u, _) = l.accept().unwrap();
            let w = watch(ip, &c, &u).unwrap();
            kept.push((far_c, far_u, c, u, w));
        }
        // the first (quietest) was closed to make room: its far end sees the end
        let mut first = &kept[0].0;
        first
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut b = [0u8; 1];
        assert_eq!(first.read(&mut b).unwrap(), 0);
        // the newest is open
        let mut last = &kept[PER_DEVICE].0;
        last.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        assert!(last.read(&mut b).is_err());
        // keepalive is on
        assert!(tcp_state(&kept[PER_DEVICE].2).is_some_and(|s| s.0 == TCP_ESTABLISHED));
        drop(kept);
        assert!(
            REG.lock()
                .unwrap()
                .as_ref()
                .is_none_or(|m| m.values().all(|e| e.ip != ip))
        );
    }
}
