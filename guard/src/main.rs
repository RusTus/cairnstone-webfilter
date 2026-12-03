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
//! - The guard is stopped on purpose: it switches to bypass and disarms the watchdog.

mod config;
mod controller;
mod hardware;
mod health;

use config::{Config, Relay, WatchdogCfg};
use controller::{Controller, Mode, Thresholds};
use hardware::{Bypass, LinuxWatchdog, NoRelay, NoWatchdog, ParallelRelay, Watchdog};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const DEFAULT_CONFIG: &str = "/etc/wsa/guard.toml";

fn usage() -> ExitCode {
    eprintln!(
        "usage: wsa-guard [--config FILE]            run the guard\n\
         \x20      wsa-guard [--config FILE] check      validate the config and run the health checks once\n\
         \x20      wsa-guard [--config FILE] set inline|bypass   switch the relays once (hardware test)"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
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
        } => Box::new(ParallelRelay::open(device, *inline_byte, *bypass_byte)?),
    })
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

fn set_once(cfg: &Config, mode: Mode) -> ExitCode {
    match open_relay(cfg).and_then(|mut r| r.set(mode)) {
        Ok(()) => {
            println!("relays set to {mode:?}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("wsa-guard: could not switch relays: {e}");
            ExitCode::FAILURE
        }
    }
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

fn run(cfg: &Config) -> ExitCode {
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        if let Err(e) = signal_hook::flag::register(sig, Arc::clone(&stop)) {
            eprintln!("wsa-guard: cannot handle signals: {e}");
            return ExitCode::FAILURE;
        }
    }
    let mut relay = match open_relay(cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("wsa-guard: cannot open relay: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Start in bypass before anything else.
    if let Err(e) = relay.set(Mode::Bypass) {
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
    let mut ctl = Controller::new(Thresholds {
        healthy_to_inline: cfg.healthy_to_inline,
        unhealthy_to_bypass: cfg.unhealthy_to_bypass,
    });
    let mut relay_ok = true;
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
            eprintln!("wsa-guard: switching to {mode:?}: {reason}");
            match relay.set(mode) {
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
        if relay_ok && let Err(e) = wdt.pet() {
            eprintln!("wsa-guard: watchdog pet failed: {e}");
        }
        if let Some(rest) = interval.checked_sub(started.elapsed()) {
            std::thread::sleep(rest);
        }
    }

    eprintln!("wsa-guard: stopping - switching to bypass");
    let _ = relay.set(Mode::Bypass);
    write_state(&cfg.state_file, Mode::Bypass, "guard stopped");
    if let Err(e) = wdt.disarm() {
        eprintln!("wsa-guard: watchdog disarm failed: {e}");
    }
    ExitCode::SUCCESS
}
