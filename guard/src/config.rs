//! Config file (TOML), by default /etc/wsa/guard.toml. See guard.example.toml.

use crate::health::Check;
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "d_interval")]
    pub interval_ms: u64,
    #[serde(default = "d_healthy")]
    pub healthy_to_inline: u32,
    #[serde(default = "d_unhealthy")]
    pub unhealthy_to_bypass: u32,
    /// Seconds inline after which a drop to bypass is a fresh start, not flapping.
    #[serde(default = "d_stable")]
    pub flap_stable_secs: u64,
    /// After the 1st, 2nd, 3rd, 4th+ quick repeat drop: stay in bypass at least this many seconds (healthy).
    #[serde(default = "d_holds")]
    pub flap_hold_secs: [u64; 4],
    /// If this file exists, stay in bypass (maintenance).
    #[serde(default = "d_force")]
    pub force_bypass_file: PathBuf,
    /// Current mode and last reason, for the web UI.
    #[serde(default = "d_state")]
    pub state_file: PathBuf,
    /// Each relay switch, one JSON line (for the Status page and the flapping alert).
    #[serde(default = "d_switch_log")]
    pub switch_log: PathBuf,
    #[serde(default)]
    pub relay: Relay,
    #[serde(default)]
    pub watchdog: WatchdogCfg,
    #[serde(default, rename = "check")]
    pub checks: Vec<CheckCfg>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Relay {
    #[default]
    None,
    Parallel {
        #[serde(default = "d_parport")]
        device: PathBuf,
        inline_byte: u8,
        bypass_byte: u8,
        /// Data pins the relay board's own watchdog needs toggled to hold the relays inline (0x10, pin 6, on
        /// the MSI H110 board). 0: the board holds a steady byte.
        #[serde(default)]
        feed_mask: u8,
        /// How often those pins are toggled.
        #[serde(default = "d_feed_ms")]
        feed_ms: u64,
        /// Stop toggling (so the board drops to bypass) when the guard's own loop has not completed for this
        /// long: a hung guard must not hold the box inline.
        #[serde(default = "d_stall_ms")]
        stall_ms: u64,
    },
    /// A Silicom bypass network card (see silicom.rs): `pci` is the first port of the pair (function 0 or 2),
    /// `family` "i82576" or "i350" (from its PCI subsystem id, filled in by the web UI's Detect).
    Silicom {
        pci: String,
        family: SilicomFamily,
        /// Further bypass pairs on the same card (or a second card of the same family), each named by its
        /// first port: all pairs go inline and back to bypass together.
        #[serde(default)]
        more_pairs: Vec<String>,
        /// The card's own watchdog: no pulse for this long and it goes to bypass by itself (rounded up to
        /// 100 ms x a power of two).
        #[serde(default = "d_card_wdt_ms")]
        watchdog_ms: u32,
        #[serde(default = "d_card_feed_ms")]
        feed_ms: u64,
        #[serde(default = "d_stall_ms")]
        stall_ms: u64,
    },
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SilicomFamily {
    I82576,
    I350,
}

fn d_card_wdt_ms() -> u32 {
    3200
}
fn d_card_feed_ms() -> u64 {
    500
}

#[derive(Debug, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WatchdogCfg {
    #[default]
    None,
    Linux {
        #[serde(default = "d_wdt")]
        device: PathBuf,
        #[serde(default = "d_wdt_timeout")]
        timeout_secs: i32,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckCfg {
    InterfaceUp {
        name: String,
    },
    Heartbeat {
        path: PathBuf,
        max_age_secs: u64,
    },
    Command {
        argv: Vec<String>,
        #[serde(default = "d_cmd_timeout")]
        timeout_secs: u64,
    },
}

fn d_interval() -> u64 {
    1000
}
fn d_healthy() -> u32 {
    3
}
fn d_unhealthy() -> u32 {
    2
}
fn d_stable() -> u64 {
    600
}
fn d_holds() -> [u64; 4] {
    [60, 300, 900, 3600]
}
fn d_force() -> PathBuf {
    "/run/wsa/force-bypass".into()
}
fn d_state() -> PathBuf {
    "/run/wsa/guard.state".into()
}
fn d_switch_log() -> PathBuf {
    "/var/log/wsa/guard-switches.jsonl".into()
}
fn d_parport() -> PathBuf {
    "/dev/parport0".into()
}
fn d_feed_ms() -> u64 {
    250
}
fn d_stall_ms() -> u64 {
    10_000
}
fn d_wdt() -> PathBuf {
    "/dev/watchdog".into()
}
fn d_wdt_timeout() -> i32 {
    30
}
fn d_cmd_timeout() -> u64 {
    5
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.healthy_to_inline == 0 || c.unhealthy_to_bypass == 0 {
            return Err("healthy_to_inline and unhealthy_to_bypass must be at least 1".into());
        }
        if c.interval_ms < 100 {
            return Err("interval_ms must be at least 100".into());
        }
        if let WatchdogCfg::Linux { timeout_secs, .. } = c.watchdog {
            // the loop must pet several times per timeout, even with slow health checks
            if (timeout_secs as u64) * 1000 < c.interval_ms * 5 {
                return Err("watchdog timeout_secs must be at least 5 x interval_ms".into());
            }
        }
        if let Relay::Parallel {
            inline_byte,
            bypass_byte,
            feed_mask,
            feed_ms,
            stall_ms,
            ..
        } = c.relay
        {
            if inline_byte == bypass_byte && feed_mask == 0 {
                return Err(
                    "relay inline_byte and bypass_byte must differ (or set feed_mask)".into(),
                );
            }
            if bypass_byte & feed_mask != 0 {
                return Err("relay bypass_byte must not include feed_mask pins".into());
            }
            if feed_mask != 0 && !(50..=1000).contains(&feed_ms) {
                return Err("relay feed_ms must be between 50 and 1000".into());
            }
            if feed_mask != 0 && stall_ms < 2 * c.interval_ms {
                return Err("relay stall_ms must be at least 2 x interval_ms".into());
            }
        }
        if let Relay::Silicom {
            ref pci,
            ref more_pairs,
            watchdog_ms,
            feed_ms,
            stall_ms,
            ..
        } = c.relay
        {
            if !crate::silicom::valid_bdf(pci) {
                return Err(
                    "relay pci must be the bypass card's first port of a pair, like 0000:03:00.0"
                        .into(),
                );
            }
            for (i, p) in more_pairs.iter().enumerate() {
                if !crate::silicom::valid_bdf(p) {
                    return Err(format!(
                        "relay more_pairs: {p} is not the first port of a pair, like 0000:03:00.2"
                    ));
                }
                if p == pci || more_pairs[..i].contains(p) {
                    return Err(format!("relay more_pairs: {p} is named twice"));
                }
            }
            if !(1600..=60_000).contains(&watchdog_ms) {
                return Err("relay watchdog_ms must be between 1600 and 60000".into());
            }
            if !(100..=1000).contains(&feed_ms) || feed_ms * 3 > watchdog_ms as u64 {
                return Err("relay feed_ms must be between 100 and 1000, and a third of watchdog_ms at most".into());
            }
            if stall_ms < 2 * c.interval_ms {
                return Err("relay stall_ms must be at least 2 x interval_ms".into());
            }
        }
        if c.checks.is_empty() && !matches!(c.relay, Relay::None) {
            return Err(
                "at least one [[check]] is needed before relays may put the box inline".into(),
            );
        }
        Ok(c)
    }

    pub fn health_checks(&self) -> Vec<Check> {
        self.checks
            .iter()
            .map(|c| match c {
                CheckCfg::InterfaceUp { name } => Check::InterfaceUp { name: name.clone() },
                CheckCfg::Heartbeat { path, max_age_secs } => Check::Heartbeat {
                    path: path.clone(),
                    max_age: Duration::from_secs(*max_age_secs),
                },
                CheckCfg::Command { argv, timeout_secs } => Check::Command {
                    argv: argv.clone(),
                    timeout: Duration::from_secs(*timeout_secs),
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_safe_defaults() {
        let c = Config::parse("").unwrap();
        assert!(matches!(c.relay, Relay::None));
        assert!(matches!(c.watchdog, WatchdogCfg::None));
        assert_eq!(c.healthy_to_inline, 3);
    }

    #[test]
    fn example_config_parses() {
        let c = Config::parse(include_str!("../guard.example.toml")).unwrap();
        assert_eq!(c.health_checks().len(), 2);
    }

    #[test]
    fn full_config() {
        let c = Config::parse(
            r#"
            interval_ms = 500
            [relay]
            kind = "parallel"
            inline_byte = 0xFF
            bypass_byte = 0x00
            [watchdog]
            kind = "linux"
            timeout_secs = 20
            [[check]]
            kind = "interface_up"
            name = "br0"
            [[check]]
            kind = "command"
            argv = ["nft", "list", "table", "bridge", "filter"]
            "#,
        )
        .unwrap();
        assert!(matches!(
            c.relay,
            Relay::Parallel {
                inline_byte: 0xFF,
                bypass_byte: 0,
                ..
            }
        ));
        assert_eq!(c.health_checks().len(), 2);
    }

    #[test]
    fn rejects_unsafe_settings() {
        assert!(Config::parse("healthy_to_inline = 0").is_err());
        assert!(Config::parse("interval_ms = 10").is_err());
        assert!(Config::parse("[watchdog]\nkind = \"linux\"\ntimeout_secs = 2").is_err());
        assert!(
            Config::parse("[relay]\nkind = \"parallel\"\ninline_byte = 1\nbypass_byte = 1")
                .is_err()
        );
        // relays but no health check: would go inline on nothing
        assert!(
            Config::parse("[relay]\nkind = \"parallel\"\ninline_byte = 1\nbypass_byte = 0")
                .is_err()
        );
        assert!(Config::parse("typo_option = 1").is_err());
        let fed = "[[check]]\nkind = \"interface_up\"\nname = \"br0\"\n[relay]\nkind = \"parallel\"\ninline_byte = 0\nbypass_byte = 0\n";
        assert!(Config::parse(&format!("{fed}feed_mask = 0x10\nfeed_ms = 10")).is_err());
        assert!(Config::parse(&format!("{fed}feed_mask = 0x10\nstall_ms = 500")).is_err());
        assert!(
            Config::parse(
                &(fed.replace("bypass_byte = 0", "bypass_byte = 0x10") + "feed_mask = 0x10")
            )
            .is_err()
        );
    }

    #[test]
    fn watchdog_fed_relay_board() {
        let c = Config::parse(
            "[[check]]\nkind = \"interface_up\"\nname = \"br0\"\n\
             [relay]\nkind = \"parallel\"\ninline_byte = 0\nbypass_byte = 0\nfeed_mask = 0x10\n",
        )
        .unwrap();
        assert!(matches!(
            c.relay,
            Relay::Parallel {
                feed_mask: 0x10,
                feed_ms: 250,
                stall_ms: 10_000,
                ..
            }
        ));
    }

    #[test]
    fn silicom_card() {
        let ok = "[[check]]\nkind = \"interface_up\"\nname = \"br0\"\n[relay]\nkind = \"silicom\"\npci = \"0000:03:00.0\"\nfamily = \"i82576\"\n";
        let c = Config::parse(ok).unwrap();
        assert!(matches!(
            c.relay,
            Relay::Silicom {
                watchdog_ms: 3200,
                feed_ms: 500,
                family: SilicomFamily::I82576,
                ..
            }
        ));
        assert!(
            Config::parse(&ok.replace("03:00.0", "03:00.1")).is_err(),
            "second port of a pair"
        );
        assert!(Config::parse(&format!("{ok}watchdog_ms = 1000\n")).is_err());
        assert!(Config::parse(&ok.replace("i82576", "fiber")).is_err());
        // a 4-port card: the second pair is its functions 2 and 3
        let two = format!("{ok}more_pairs = [\"0000:03:00.2\"]\n");
        assert!(matches!(
            Config::parse(&two).unwrap().relay,
            Relay::Silicom { ref more_pairs, .. } if more_pairs == &["0000:03:00.2"]
        ));
        assert!(
            Config::parse(&two.replace("00.2", "00.3")).is_err(),
            "second port"
        );
        assert!(
            Config::parse(&two.replace("03:00.2", "03:00.0")).is_err(),
            "twice"
        );
    }
}
