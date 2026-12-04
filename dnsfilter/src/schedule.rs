//! Schedules: a group's rules by time of day (box local time).
//!
//! A schedule has days (the day it starts), a start and an end time and categories it blocks or allows
//! while it is on. A window that ends before it starts goes past midnight ("22:00" to "06:00" on Friday is
//! on Friday 22:00 to Saturday 06:00); the same start and end is 24 hours ("00:00" to "00:00": the whole
//! day). While several are on, a block wins over an allow; an allow never opens a security category
//! (policy::HARD).

use serde::Deserialize;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const WEEK: u32 = 7 * 1440;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleCfg {
    pub name: String,
    /// "mon" .. "sun"; empty: every day.
    #[serde(default)]
    pub days: Vec<String>,
    /// "HH:MM" (24 hours). `to` may be "24:00" (end of the day).
    pub from: String,
    pub to: String,
    /// Also blocked while on.
    #[serde(default)]
    pub block_categories: Vec<String>,
    /// Not blocked while on (security categories stay blocked).
    #[serde(default)]
    pub allow_categories: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Schedule {
    pub name: String,
    /// Bit 0 = Monday.
    days: u8,
    from: u32,
    to: u32,
    block: HashSet<String>,
    allow: HashSet<String>,
}

fn hhmm(s: &str, end: bool) -> Result<u32, String> {
    let bad = || format!("time \"{s}\" is not HH:MM");
    let (h, m) = s.trim().split_once(':').ok_or_else(bad)?;
    let (h, m): (u32, u32) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if m >= 60 || h > 24 || (h == 24 && (m != 0 || !end)) {
        return Err(bad());
    }
    Ok(h * 60 + m)
}

impl Schedule {
    pub fn parse(c: &ScheduleCfg) -> Result<Self, String> {
        let mut days = 0u8;
        for d in &c.days {
            let i = DAYS
                .iter()
                .position(|x| x.eq_ignore_ascii_case(d.trim()))
                .ok_or_else(|| format!("schedule {}: unknown day \"{d}\"", c.name))?;
            days |= 1 << i;
        }
        if days == 0 {
            days = 0x7f;
        }
        let from = hhmm(&c.from, false).map_err(|e| format!("schedule {}: {e}", c.name))?;
        let to = hhmm(&c.to, true).map_err(|e| format!("schedule {}: {e}", c.name))?;
        if c.block_categories.is_empty() && c.allow_categories.is_empty() {
            return Err(format!("schedule {}: blocks and allows nothing", c.name));
        }
        Ok(Schedule {
            name: c.name.clone(),
            days,
            from,
            to,
            block: c.block_categories.iter().cloned().collect(),
            allow: c
                .allow_categories
                .iter()
                .filter(|a| !crate::policy::HARD.contains(&a.as_str()))
                .cloned()
                .collect(),
        })
    }

    /// On at minute `t` of the week (0 = Monday 00:00)?
    pub fn on_at(&self, t: u32) -> bool {
        let (day, min) = ((t / 1440) % 7, t % 1440);
        let starts = |d: u32| self.days & (1 << d) != 0;
        if self.from < self.to {
            starts(day) && min >= self.from && min < self.to
        } else {
            (starts(day) && min >= self.from) || (starts((day + 6) % 7) && min < self.to)
        }
    }
}

/// A group's blocked categories: the base set plus its schedules.
#[derive(Debug, Clone, Default)]
pub struct Blocks {
    base: HashSet<String>,
    pub schedules: Vec<Schedule>,
}

impl Blocks {
    pub fn new(base: impl IntoIterator<Item = String>, schedules: Vec<Schedule>) -> Self {
        Blocks {
            base: base.into_iter().collect(),
            schedules,
        }
    }

    /// Blocked now?
    pub fn contains(&self, key: &str) -> bool {
        if self.schedules.is_empty() {
            return self.base.contains(key);
        }
        self.contains_at(key, week_minute())
    }

    pub fn contains_at(&self, key: &str, t: u32) -> bool {
        let mut allowed = false;
        for s in self.schedules.iter().filter(|s| s.on_at(t)) {
            if s.block.contains(key) {
                return true;
            }
            allowed |= s.allow.contains(key);
        }
        !allowed && self.base.contains(key)
    }

    /// Everything blocked at minute `t`, sorted.
    pub fn at(&self, t: u32) -> Vec<String> {
        let mut all: HashSet<&String> = self.base.iter().collect();
        for s in self.schedules.iter().filter(|s| s.on_at(t)) {
            all.extend(s.block.iter());
        }
        let mut v: Vec<String> = all
            .into_iter()
            .filter(|k| self.contains_at(k, t))
            .cloned()
            .collect();
        v.sort();
        v
    }

    /// Everything blocked now, sorted.
    pub fn now(&self) -> Vec<String> {
        self.at(week_minute())
    }

    /// Names of the schedules on now.
    pub fn active(&self) -> Vec<String> {
        let t = week_minute();
        self.schedules
            .iter()
            .filter(|s| s.on_at(t))
            .map(|s| s.name.clone())
            .collect()
    }

    /// Every category the group may block at some time (base and every schedule's blocks).
    pub fn any(&self, key: &str) -> bool {
        self.base.contains(key) || self.schedules.iter().any(|s| s.block.contains(key))
    }

    #[cfg(test)]
    pub fn insert(&mut self, key: String) -> bool {
        self.base.insert(key)
    }
}

impl Extend<String> for Blocks {
    fn extend<I: IntoIterator<Item = String>>(&mut self, iter: I) {
        self.base.extend(iter)
    }
}

/// (30-second slot << 16) | minute of the week, so localtime runs at most twice a minute.
static CACHE: AtomicU64 = AtomicU64::new(u64::MAX);

/// Minute of the week in the box's local time (0 = Monday 00:00).
pub fn week_minute() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let slot = secs / 30;
    let c = CACHE.load(Ordering::Relaxed);
    if c != u64::MAX && c >> 16 == slot {
        return (c & 0xffff) as u32;
    }
    let m = local_week_minute(secs as libc::time_t);
    CACHE.store((slot << 16) | m as u64, Ordering::Relaxed);
    m
}

unsafe extern "C" {
    fn tzset();
}

fn local_week_minute(t: libc::time_t) -> u32 {
    // localtime_r reads the time zone only once; tzset picks up a change (Settings, Time zone) without a restart. It
    // re-reads /etc/localtime only when the file changed, and runs at most twice a minute (see week_minute).
    // SAFETY: tzset only updates libc's own time zone state.
    unsafe { tzset() };
    // SAFETY: localtime_r writes only into `tm`, which we own.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&t, &mut tm).is_null() };
    if !ok {
        return 0;
    }
    let wday = ((tm.tm_wday + 6) % 7) as u32; // tm_wday 0 = Sunday
    (wday * 1440 + tm.tm_hour as u32 * 60 + tm.tm_min as u32) % WEEK
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(days: &[&str], from: &str, to: &str, block: &[&str], allow: &[&str]) -> ScheduleCfg {
        ScheduleCfg {
            name: format!("{from}-{to}"),
            days: days.iter().map(|s| s.to_string()).collect(),
            from: from.into(),
            to: to.into(),
            block_categories: block.iter().map(|s| s.to_string()).collect(),
            allow_categories: allow.iter().map(|s| s.to_string()).collect(),
        }
    }
    fn at(day: u32, h: u32, m: u32) -> u32 {
        day * 1440 + h * 60 + m
    }

    #[test]
    fn day_window() {
        let s = Schedule::parse(&cfg(&["mon", "tue"], "08:00", "15:30", &["games"], &[])).unwrap();
        assert!(s.on_at(at(0, 8, 0)));
        assert!(s.on_at(at(1, 15, 29)));
        assert!(!s.on_at(at(1, 15, 30)));
        assert!(!s.on_at(at(0, 7, 59)));
        assert!(!s.on_at(at(2, 9, 0)));
    }

    #[test]
    fn past_midnight_belongs_to_its_start_day() {
        let s = Schedule::parse(&cfg(&["fri"], "22:00", "06:00", &["games"], &[])).unwrap();
        assert!(s.on_at(at(4, 23, 0)));
        assert!(s.on_at(at(5, 5, 59)));
        assert!(!s.on_at(at(5, 6, 0)));
        assert!(!s.on_at(at(4, 5, 0))); // Friday early morning belongs to Thursday
        let sun = Schedule::parse(&cfg(&["sun"], "21:00", "07:00", &["games"], &[])).unwrap();
        assert!(sun.on_at(at(0, 6, 0))); // Sunday night into Monday morning
    }

    #[test]
    fn every_day_and_end_of_day() {
        let s = Schedule::parse(&cfg(&[], "18:00", "24:00", &["games"], &[])).unwrap();
        assert!(s.on_at(at(6, 23, 59)));
        assert!(!s.on_at(at(0, 0, 0)));
    }

    #[test]
    fn same_start_and_end_is_24_hours() {
        let s = Schedule::parse(&cfg(&["sat"], "00:00", "00:00", &["games"], &[])).unwrap();
        assert!(s.on_at(at(5, 0, 0)) && s.on_at(at(5, 23, 59)));
        assert!(!s.on_at(at(6, 0, 0)) && !s.on_at(at(4, 23, 59)));
    }

    #[test]
    fn bad_input() {
        assert!(Schedule::parse(&cfg(&["funday"], "08:00", "09:00", &["x"], &[])).is_err());
        assert!(Schedule::parse(&cfg(&[], "8", "09:00", &["x"], &[])).is_err());
        assert!(Schedule::parse(&cfg(&[], "24:00", "09:00", &["x"], &[])).is_err());
        assert!(Schedule::parse(&cfg(&[], "08:60", "09:00", &["x"], &[])).is_err());
        assert!(Schedule::parse(&cfg(&[], "08:00", "09:00", &[], &[])).is_err());
    }

    #[test]
    fn block_wins_and_allow_never_opens_security() {
        let lunch =
            Schedule::parse(&cfg(&[], "12:00", "13:00", &[], &["games", "malware"])).unwrap();
        let exam = Schedule::parse(&cfg(&["wed"], "12:30", "14:00", &["games"], &[])).unwrap();
        let b = Blocks::new(
            ["games".to_string(), "malware".to_string()],
            vec![lunch, exam],
        );
        assert!(b.contains_at("games", at(0, 9, 0)));
        assert!(!b.contains_at("games", at(0, 12, 15)));
        assert!(b.contains_at("malware", at(0, 12, 15)));
        assert!(b.contains_at("games", at(2, 12, 45)));
        assert_eq!(b.at(at(0, 12, 15)), vec!["malware"]);
        assert_eq!(b.at(at(0, 9, 0)), vec!["games", "malware"]);
        assert!(!b.contains_at("social", at(2, 13, 0)));
        assert!(b.any("games"));
    }

    #[test]
    fn extra_blocks_only_while_on() {
        let s = Schedule::parse(&cfg(&["sat"], "09:00", "17:00", &["social"], &[])).unwrap();
        let b = Blocks::new(std::iter::empty(), vec![s]);
        assert!(b.contains_at("social", at(5, 10, 0)));
        assert!(!b.contains_at("social", at(4, 10, 0)));
        assert!(b.any("social"));
    }

    #[test]
    fn local_time_is_a_week_minute() {
        assert!(week_minute() < WEEK);
        assert_eq!(week_minute(), week_minute());
        // A time zone change is seen without a restart. Monday 2026-11-30 12:00 UTC (no DST in either zone).
        let t: libc::time_t = 1_796_040_000;
        // SAFETY: the only test that changes the environment, and nothing else reads TZ here.
        unsafe { std::env::set_var("TZ", "UTC") };
        assert_eq!(local_week_minute(t), at(0, 12, 0));
        unsafe { std::env::set_var("TZ", "IST-5:30") };
        assert_eq!(local_week_minute(t), at(0, 17, 30));
        unsafe { std::env::set_var("TZ", "NZST-12") };
        assert_eq!(local_week_minute(t), at(1, 0, 0)); // already Tuesday there
        unsafe { std::env::set_var("TZ", "HST10") };
        assert_eq!(local_week_minute(t), at(0, 2, 0));
        unsafe { std::env::set_var("TZ", "EST5EDT,M3.2.0,M11.1.0") };
        // Sunday 2026-11-01: 05:59 UTC is 01:59 EDT, 06:00 UTC is 01:00 EST (the clocks go back)
        assert_eq!(local_week_minute(1_793_512_740), at(6, 1, 59));
        assert_eq!(local_week_minute(1_793_512_800), at(6, 1, 0));
        unsafe { std::env::remove_var("TZ") };
    }
}
