//! Time and data limits: a group's `[[group.limit]]` (minutes and/or megabytes a day, per device, for some
//! categories or for everything).
//!
//! The filter does not count: the web interface adds up each device's use from the logs and writes
//! `limits_file` (device address -> categories it has used up today; "*" = everything). Here that file is
//! read, and a lookup that would be allowed is blocked with category "limit:<category>" (or "limit:all")
//! while the device is over. A group's allow list still wins; security categories are blocked anyway.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitCfg {
    pub name: String,
    /// Empty: all traffic.
    #[serde(default)]
    pub categories: Vec<String>,
    /// Minutes a day of use (a minute counts when the device used one of the categories in it).
    #[serde(default)]
    pub minutes: Option<u32>,
    /// Megabytes a day (up and down).
    #[serde(default)]
    pub mb: Option<u64>,
}

impl LimitCfg {
    pub fn check(&self) -> Result<(), String> {
        if self.minutes.is_none() && self.mb.is_none() {
            return Err(format!("limit {}: give minutes or mb", self.name));
        }
        if self.minutes.is_some_and(|m| m == 0 || m > 1440) {
            return Err(format!("limit {}: minutes must be 1 to 1440", self.name));
        }
        if self.categories.iter().any(|c| c.is_empty() || c == "*") {
            return Err(format!("limit {}: a category name is empty", self.name));
        }
        if self.mb.is_some_and(|m| m == 0) {
            return Err(format!("limit {}: mb must be more than 0", self.name));
        }
        Ok(())
    }
}

/// Device -> categories used up today ("*": everything). Kept across reloads.
#[derive(Clone, Default)]
pub struct Limits(Arc<RwLock<HashMap<IpAddr, HashSet<String>>>>);

impl Limits {
    /// Read the file the web interface writes (missing or broken: nobody is over).
    pub fn load(&self, path: &std::path::Path) {
        let map: HashMap<IpAddr, HashSet<String>> = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<HashMap<String, Vec<String>>>(&t).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| Some((k.parse().ok()?, v.into_iter().collect())))
            .collect();
        if let Ok(mut w) = self.0.write() {
            *w = map;
        }
    }

    /// The block category when `client` has used up `category` (or everything) today.
    pub fn over(&self, client: IpAddr, category: Option<&str>) -> Option<String> {
        let m = self.0.read().ok()?;
        let used = m.get(&client)?;
        if used.contains("*") {
            return Some("limit:all".into());
        }
        let c = category?;
        used.contains(c).then(|| format!("limit:{c}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn over_by_category_or_everything() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("limits.json");
        std::fs::write(
            &f,
            r#"{"192.0.2.5": ["games"], "192.0.2.6": ["*"], "nonsense": ["x"]}"#,
        )
        .unwrap();
        let l = Limits::default();
        l.load(&f);
        let a: IpAddr = "192.0.2.5".parse().unwrap();
        let b: IpAddr = "192.0.2.6".parse().unwrap();
        let c: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(l.over(a, Some("games")).as_deref(), Some("limit:games"));
        assert_eq!(l.over(a, Some("news")), None);
        assert_eq!(l.over(a, None), None);
        assert_eq!(l.over(b, None).as_deref(), Some("limit:all"));
        assert_eq!(l.over(c, Some("games")), None);
        std::fs::write(&f, "broken").unwrap();
        l.load(&f);
        assert_eq!(l.over(a, Some("games")), None);
    }

    #[test]
    fn settings_are_checked() {
        let ok = LimitCfg {
            name: "Games".into(),
            categories: vec!["games".into()],
            minutes: Some(60),
            mb: None,
        };
        assert!(ok.check().is_ok());
        assert!(
            LimitCfg {
                minutes: None,
                ..ok.clone()
            }
            .check()
            .is_err()
        );
        assert!(
            LimitCfg {
                minutes: Some(0),
                ..ok.clone()
            }
            .check()
            .is_err()
        );
        assert!(
            LimitCfg {
                minutes: Some(2000),
                ..ok.clone()
            }
            .check()
            .is_err()
        );
        assert!(
            LimitCfg {
                minutes: None,
                mb: Some(500),
                ..ok
            }
            .check()
            .is_ok()
        );
    }
}
