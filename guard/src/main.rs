//! wsa-guard: the fail-open guard.
//!
//! Every interval it runs the health checks, decides inline or bypass, switches the relays, and pets the
//! hardware watchdog.
//!
//! What happens when things go wrong:
//! - The filter is unhealthy: the guard switches the relays to bypass and keeps running (alerted, logged).
//! - Switching the relays fails: the guard stops petting the watchdog, the hardware resets the box, and
//!   the relays drop to bypass during the reset.
//! - The guard itself or the kernel hangs: nobody pets the watchdog, same reset, same bypass.
//! - Power is lost: non-latching relays drop to bypass with no software involved.
//! - On boards whose relays are held by their own watchdog (fed by toggling a pin), a feeder thread keeps
//!   toggling while inline, but only while the main loop keeps completing (`stall_ms`): a hung guard, a
//!   failed relay write or a dead process stops the toggling and the board drops to bypass by itself.
//! - The guard is stopped on purpose: it switches to bypass and disarms the watchdog.

mod config;
mod controller;
mod hardware;
mod health;
mod silicom;

use config::{Config, Relay, SilicomFamily, WatchdogCfg};
use controller::{Controller, Mode, Thresholds};
use hardware::{Bypass, LinuxWatchdog, NoRelay, NoWatchdog, ParallelRelay, Watchdog};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const DEFAULT_CONFIG: &str = "/etc/wsa/guard.toml";

fn usage() -> ExitCode {
    eprintln!(
        "usage: wsa-guard [--config FILE]            run the guard\n\
         \x20      wsa-guard [--config FILE] check      validate the config and run the health checks once\n\
         \x20      wsa-guard [--config FILE] set inline|bypass   switch the relays once (hardware test)\n\
         \x20      wsa-guard silicom list | silicom detect PCI i82576|i350   Silicom bypass cards (reads only)"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let [a, b, bdf, fam] = args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
        && *a == "silicom"
        && *b == "detect"
    {
        return silicom_detect(bdf, fam);
    }
    if args == ["silicom", "list"] {
        println!("{}", silicom::list(Path::new("/sys/bus/pci/devices")));
        return ExitCode::SUCCESS;
    }
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    if args.first().map(String::as_str) == Some("--config") {
        if args.len() < 2 {
            return usage();
        }
        path = PathBuf::from(args.remove(1));
        args.remove(0);
    }
    let cfg = match std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|t| Config::parse(&t))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("wsa-guard: {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => run(&cfg),
        ["check"] => check(&cfg),
        ["set", "inline"] => set_once(&cfg, Mode::Inline),
        ["set", "bypass"] => set_once(&cfg, Mode::Bypass),
        _ => usage(),
    }
}

fn open_relay(cfg: &Config) -> std::io::Result<Box<dyn Bypass>> {
    Ok(match &cfg.relay {
        Relay::None => Box::new(NoRelay),
        Relay::Parallel {
            device,
            inline_byte,
            bypass_byte,
            feed_mask,
            ..
        } => Box::new(ParallelRelay::open(
            device,
            *inline_byte,
            *bypass_byte,
            *feed_mask,
        )?),
        Relay::Silicom {
            pci,
            family,
            watchdog_ms,
            more_pairs,
            ..
        } => {
            let mut pairs = vec![];
            for p in std::iter::once(pci).chain(more_pairs) {
                pairs.push(silicom::SilicomRelay::open(
                    p,
                    card_family(*family),
                    *watchdog_ms,
                )?);
            }
            Box::new(silicom::Pairs::new(pairs))
        }
    })
}

fn card_family(f: SilicomFamily) -> silicom::Family {
    match f {
        SilicomFamily::I82576 => silicom::Family::I82576,
        SilicomFamily::I350 => silicom::Family::I350,
    }
}

/// `silicom detect BDF FAMILY`: what a Silicom card says (JSON on one line). Reads only, changes nothing.
fn silicom_detect(bdf: &str, family: &str) -> ExitCode {
    let f = match family {
        "i82576" => silicom::Family::I82576,
        "i350" => silicom::Family::I350,
        _ => return usage(),
    };
    match silicom::detect(bdf, f) {
        Ok(j) => {
            println!("{j}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("wsa-guard: {e}");
            ExitCode::FAILURE
        }
    }
}

fn open_watchdog(cfg: &Config) -> std::io::Result<Box<dyn Watchdog>> {
    Ok(match &cfg.watchdog {
        WatchdogCfg::None => Box::new(NoWatchdog),
        WatchdogCfg::Linux {
            device,
            timeout_secs,
        } => Box::new(LinuxWatchdog::open(device, *timeout_secs)?),
    })
}

fn check(cfg: &Config) -> ExitCode {
    println!("config OK");
    match health::run_all(&cfg.health_checks(), Path::new("/sys/class/net")) {
        Ok(()) => {
            println!("health: OK");
            ExitCode::SUCCESS
        }
        Err(f) => {
            println!("health: FAILED - {}", f.0);
            ExitCode::FAILURE
        }
    }
}

/// (feed every, stop feeding after the main loop stalled this long), for boards that need feeding.
fn feed_timing(cfg: &Config) -> (Duration, Duration) {
    match cfg.relay {
        Relay::Parallel {
            feed_ms, stall_ms, ..
        } => (
            Duration::from_millis(feed_ms),
            Duration::from_millis(stall_ms),
        ),
        Relay::Silicom {
            feed_ms, stall_ms, ..
        } => (
            Duration::from_millis(feed_ms),
            Duration::from_millis(stall_ms),
        ),
        Relay::None => (Duration::from_millis(250), Duration::from_secs(10)),
    }
}

fn set_once(cfg: &Config, mode: Mode) -> ExitCode {
    let mut relay = match open_relay(cfg).and_then(|mut r| r.set(mode).map(|()| r)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("wsa-guard: could not switch relays: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("relays set to {mode:?}");
    if mode == Mode::Inline && relay.needs_feed() {
        // the board only holds inline while fed: feed until stopped, then it drops to bypass by itself
        let stop = Arc::new(AtomicBool::new(false));
        for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
            let _ = signal_hook::flag::register(sig, Arc::clone(&stop));
        }
        println!(
            "feeding the relay board's watchdog; Ctrl-C to stop (it drops to bypass a few seconds later)"
        );
        let (every, _) = feed_timing(cfg);
        while !stop.load(Ordering::Relaxed) {
            if let Err(e) = relay.feed() {
                eprintln!("wsa-guard: feeding failed: {e}");
                return ExitCode::FAILURE;
            }
            std::thread::sleep(every);
        }
        let _ = relay.set(Mode::Bypass);
    }
    ExitCode::SUCCESS
}

fn lock(m: &Mutex<Box<dyn Bypass>>) -> MutexGuard<'_, Box<dyn Bypass>> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn write_state(path: &Path, mode: Mode, reason: &str) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("tmp");
    let text = format!(
        "mode={}\nreason={reason}\n",
        match mode {
            Mode::Inline => "inline",
            Mode::Bypass => "bypass",
        }
    );
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// A JSON string (the reasons are plain text, but may hold a path or a quote).
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One line per relay switch: when, to what, why, and how long bypass is held (seconds, 0: no hold).
fn log_switch(path: &Path, mode: Mode, reason: &str, hold_secs: u64) {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mode = match mode {
        Mode::Inline => "inline",
        Mode::Bypass => "bypass",
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(
            f,
            "{{\"t\": {t}, \"mode\": \"{mode}\", \"reason\": {}, \"hold\": {hold_secs}}}",
            json_str(reason)
        );
    }
}

fn run(cfg: &Config) -> ExitCode {
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        if let Err(e) = signal_hook::flag::register(sig, Arc::clone(&stop)) {
            eprintln!("wsa-guard: cannot handle signals: {e}");
            return ExitCode::FAILURE;
        }
    }
    let relay = match open_relay(cfg) {
        Ok(r) => Arc::new(Mutex::new(r)),
        Err(e) => {
            eprintln!("wsa-guard: cannot open relay: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Start in bypass before anything else.
    if let Err(e) = lock(&relay).set(Mode::Bypass) {
        eprintln!("wsa-guard: cannot switch relays to bypass: {e}");
        return ExitCode::FAILURE;
    }
    let mut wdt = match open_watchdog(cfg) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("wsa-guard: cannot open watchdog: {e}");
            return ExitCode::FAILURE;
        }
    };
    let checks = cfg.health_checks();
    let sys_net = Path::new("/sys/class/net");
    let interval = Duration::from_millis(cfg.interval_ms);
    let ticks = |secs: u64| (secs * 1000 / cfg.interval_ms.max(1)).min(u32::MAX as u64) as u32;
    let mut ctl = Controller::new(Thresholds {
        healthy_to_inline: cfg.healthy_to_inline,
        unhealthy_to_bypass: cfg.unhealthy_to_bypass,
        stable_ticks: ticks(cfg.flap_stable_secs),
        holds: cfg.flap_hold_secs.map(ticks),
    });
    let mut relay_ok = true;
    // the feeder: toggles the board's watchdog pins while the main loop is alive (`alive` = ms since `t0`)
    let t0 = Instant::now();
    let alive = Arc::new(AtomicU64::new(0));
    let feeder = lock(&relay).needs_feed().then(|| {
        let (every, stall) = feed_timing(cfg);
        let (relay, alive, stop) = (Arc::clone(&relay), Arc::clone(&alive), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut stalled = false;
            while !stop.load(Ordering::Relaxed) {
                let since = (t0.elapsed().as_millis() as u64).saturating_sub(alive.load(Ordering::Relaxed));
                if since <= stall.as_millis() as u64 {
                    if let Err(e) = lock(&relay).feed() {
                        eprintln!("wsa-guard: feeding the relay board failed: {e}");
                    }
                    stalled = false;
                } else if !stalled {
                    eprintln!("wsa-guard: main loop stalled - no longer feeding the relay board (it drops to bypass)");
                    stalled = true;
                }
                std::thread::sleep(every);
            }
        })
    });
    eprintln!(
        "wsa-guard: started in bypass ({} health checks)",
        checks.len()
    );
    write_state(&cfg.state_file, Mode::Bypass, "starting");

    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let result = if checks.is_empty() {
            Err(health::Failure("no health checks configured".into()))
        } else {
            health::run_all(&checks, sys_net)
        };
        let forced = cfg.force_bypass_file.exists();
        let reason = match (&result, forced) {
            (_, true) => "forced bypass (maintenance)".to_string(),
            (Ok(()), _) => "healthy".to_string(),
            (Err(f), _) => f.0.clone(),
        };
        if let Some(mode) = ctl.tick(result.is_ok(), forced) {
            let hold = if mode == Mode::Bypass && ctl.needed() > cfg.healthy_to_inline {
                ctl.needed() as u64 * cfg.interval_ms / 1000
            } else {
                0
            };
            log_switch(&cfg.switch_log, mode, &reason, hold);
            if hold > 0 {
                let secs = hold;
                eprintln!(
                    "wsa-guard: switching to {mode:?}: {reason} (again soon after going inline: staying in bypass at least {secs}s)"
                );
            } else {
                eprintln!("wsa-guard: switching to {mode:?}: {reason}");
            }
            match lock(&relay).set(mode) {
                Ok(()) => relay_ok = true,
                Err(e) => {
                    eprintln!(
                        "wsa-guard: RELAY SWITCH FAILED ({e}) - no longer petting the watchdog"
                    );
                    relay_ok = false;
                }
            }
        }
        write_state(&cfg.state_file, ctl.mode(), &reason);
        if relay_ok {
            alive.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
            if let Err(e) = wdt.pet() {
                eprintln!("wsa-guard: watchdog pet failed: {e}");
            }
        }
        if let Some(rest) = interval.checked_sub(started.elapsed()) {
            std::thread::sleep(rest);
        }
    }

    eprintln!("wsa-guard: stopping - switching to bypass");
    if let Some(f) = feeder {
        let _ = f.join();
    }
    let _ = lock(&relay).set(Mode::Bypass);
    write_state(&cfg.state_file, Mode::Bypass, "guard stopped");
    if let Err(e) = wdt.disarm() {
        eprintln!("wsa-guard: watchdog disarm failed: {e}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #[test]
    fn switch_log_lines_are_json() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x/switches.jsonl");
        super::log_switch(
            &p,
            super::Mode::Bypass,
            "heartbeat \"a\\b\" is 11s old\n",
            300,
        );
        super::log_switch(&p, super::Mode::Inline, "healthy", 0);
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].ends_with(
                r#""mode": "bypass", "reason": "heartbeat \"a\\b\" is 11s old\u000a", "hold": 300}"#
            ),
            "{text}"
        );
        assert!(
            lines[1].ends_with(r#""mode": "inline", "reason": "healthy", "hold": 0}"#),
            "{text}"
        );
    }
}
