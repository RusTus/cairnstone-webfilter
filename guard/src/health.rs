//! Health checks. The filter counts as healthy only if every configured check passes.
//!
//! Note on link state: in bypass the relays disconnect the network cards from the ports, so their links go
//! down. Link state can therefore never be a condition for going inline - it would never come back.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone)]
pub enum Check {
    /// A network interface (the bridge) exists and is administratively up.
    InterfaceUp { name: String },
    /// A file the filter rewrites regularly (its heartbeat) is younger than `max_age`.
    Heartbeat { path: PathBuf, max_age: Duration },
    /// A command exits with status 0 within `timeout`.
    Command {
        argv: Vec<String>,
        timeout: Duration,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Failure(pub String);

pub fn run_all(checks: &[Check], sys_class_net: &Path) -> Result<(), Failure> {
    for c in checks {
        run(c, sys_class_net)?;
    }
    Ok(())
}

fn run(c: &Check, sys_class_net: &Path) -> Result<(), Failure> {
    match c {
        Check::InterfaceUp { name } => {
            let flags = fs::read_to_string(sys_class_net.join(name).join("flags"))
                .map_err(|_| Failure(format!("interface {name} not found")))?;
            let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                .map_err(|_| Failure(format!("interface {name}: unreadable flags")))?;
            if flags & 0x1 == 0 {
                return Err(Failure(format!("interface {name} is down")));
            }
            Ok(())
        }
        Check::Heartbeat { path, max_age } => {
            let modified = fs::metadata(path)
                .and_then(|m| m.modified())
                .map_err(|_| Failure(format!("no heartbeat at {}", path.display())))?;
            let age = SystemTime::now()
                .duration_since(modified)
                .unwrap_or_default();
            if age > *max_age {
                return Err(Failure(format!(
                    "heartbeat {} is {}s old",
                    path.display(),
                    age.as_secs()
                )));
            }
            Ok(())
        }
        Check::Command { argv, timeout } => {
            let (prog, args) = argv
                .split_first()
                .ok_or_else(|| Failure("empty command".into()))?;
            let mut child = Command::new(prog)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| Failure(format!("{prog}: {e}")))?;
            let deadline = std::time::Instant::now() + *timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(s)) if s.success() => return Ok(()),
                    Ok(Some(s)) => return Err(Failure(format!("{prog} exited with {s}"))),
                    Ok(None) if std::time::Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(Failure(format!("{prog} timed out")));
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                    Err(e) => return Err(Failure(format!("{prog}: {e}"))),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(dir: &Path, name: &str, flags: &str) {
        fs::create_dir_all(dir.join(name)).unwrap();
        fs::write(dir.join(name).join("flags"), flags).unwrap();
    }

    #[test]
    fn interface_up_and_down() {
        let d = tempfile::tempdir().unwrap();
        iface(d.path(), "br0", "0x1003\n");
        iface(d.path(), "br1", "0x1002\n");
        assert!(run(&Check::InterfaceUp { name: "br0".into() }, d.path()).is_ok());
        assert!(run(&Check::InterfaceUp { name: "br1".into() }, d.path()).is_err());
        assert!(
            run(
                &Check::InterfaceUp {
                    name: "nope".into()
                },
                d.path()
            )
            .is_err()
        );
    }

    #[test]
    fn heartbeat_fresh_stale_and_missing() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("hb");
        fs::write(&p, "").unwrap();
        let fresh = Check::Heartbeat {
            path: p.clone(),
            max_age: Duration::from_secs(5),
        };
        assert!(run(&fresh, d.path()).is_ok());
        let old = SystemTime::now() - Duration::from_secs(60);
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(run(&fresh, d.path()).is_err());
        let missing = Check::Heartbeat {
            path: d.path().join("x"),
            max_age: Duration::from_secs(5),
        };
        assert!(run(&missing, d.path()).is_err());
    }

    #[test]
    fn command_success_failure_and_timeout() {
        let d = tempfile::tempdir().unwrap();
        let t = Duration::from_secs(2);
        assert!(
            run(
                &Check::Command {
                    argv: vec!["true".into()],
                    timeout: t
                },
                d.path()
            )
            .is_ok()
        );
        assert!(
            run(
                &Check::Command {
                    argv: vec!["false".into()],
                    timeout: t
                },
                d.path()
            )
            .is_err()
        );
        let slow = Check::Command {
            argv: vec!["sleep".into(), "5".into()],
            timeout: Duration::from_millis(200),
        };
        assert_eq!(run(&slow, d.path()), Err(Failure("sleep timed out".into())));
    }

    #[test]
    fn all_must_pass() {
        let d = tempfile::tempdir().unwrap();
        iface(d.path(), "br0", "0x1003");
        let t = Duration::from_secs(2);
        let ok = vec![
            Check::InterfaceUp { name: "br0".into() },
            Check::Command {
                argv: vec!["true".into()],
                timeout: t,
            },
        ];
        assert!(run_all(&ok, d.path()).is_ok());
        let bad = vec![
            ok[0].clone(),
            Check::Command {
                argv: vec!["false".into()],
                timeout: t,
            },
        ];
        assert!(run_all(&bad, d.path()).is_err());
    }
}
