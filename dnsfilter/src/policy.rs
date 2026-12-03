//! Filter config (/etc/wsa/filter.toml) and per-client policy.
//!
//! A client gets the group whose subnet matches its address most specifically. Each group has the
//! categories it blocks, its own allow / deny domains, SafeSearch and ECH settings.

use crate::lists::DomainLists;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashSet;
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where blocked names point (the block page). Unset: blocked names get no address (NXDOMAIN).
    pub block_ipv4: Option<std::net::Ipv4Addr>,
    pub block_ipv6: Option<std::net::Ipv6Addr>,
    #[serde(default = "d_ttl")]
    pub block_ttl: u32,
    /// Audit only: decide and log as usual, but block nothing ("would block" in the log). SafeSearch is
    /// not forced either. Kept on, because they only keep sites visible: ECH removal, QUIC -> HTTPS, canaries.
    #[serde(default)]
    pub audit: bool,
    #[serde(default = "d_queue")]
    pub queue: u16,
    #[serde(default = "d_log")]
    pub log_file: PathBuf,
    #[serde(default = "d_socket")]
    pub socket: PathBuf,
    #[serde(default = "d_heartbeat")]
    pub heartbeat_file: PathBuf,
    /// Queue for the first packets of HTTPS / QUIC / DNS-over-TLS connections (site names).
    #[serde(default = "d_flow_queue")]
    pub flow_queue: u16,
    #[serde(default = "d_flow_log")]
    pub flow_log_file: PathBuf,
    /// The bridge port facing the users. Only connections started from this side are checked.
    /// Default: the `lan=` port in /etc/wsa/bridge (written by wsa-bridge).
    pub lan_port: Option<String>,
    #[serde(default, rename = "list")]
    pub lists: Vec<ListCfg>,
    #[serde(rename = "group")]
    pub groups: Vec<GroupCfg>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListCfg {
    pub category: String,
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupCfg {
    pub name: String,
    pub subnets: Vec<IpNet>,
    #[serde(default)]
    pub block_categories: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default = "d_true")]
    pub safe_search: bool,
    #[serde(default = "d_true")]
    pub strip_ech: bool,
    /// Tell browsers / phones not to bypass this DNS (Firefox DoH, iCloud Private Relay canary names).
    #[serde(default = "d_true")]
    pub bypass_canaries: bool,
    /// Block encrypted DNS that would bypass the filter: known DNS-over-HTTPS servers and DNS-over-TLS.
    #[serde(default = "d_true")]
    pub block_doh: bool,
    /// QUIC (HTTP/3): "block" makes browsers fall back to HTTPS over TCP, where the site name is checked.
    #[serde(default)]
    pub quic: Quic,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Quic {
    #[default]
    Block,
    Allow,
}

/// Public DNS-over-HTTPS / DNS-over-TLS service names (blocked when a group has block_doh).
pub const DOH_SERVERS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "8888.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "doh.dns.sb",
    "dns.controld.com",
    "freedns.controld.com",
    "doh.libredns.gr",
    "dns.switch.ch",
    "chrome.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "doh.xfinity.com",
    "dns.alidns.com",
    "doh.pub",
    "dns.twnic.tw",
];

fn d_ttl() -> u32 {
    60
}
fn d_queue() -> u16 {
    0
}
fn d_log() -> PathBuf {
    "/var/log/wsa/dns.jsonl".into()
}
fn d_socket() -> PathBuf {
    "/run/wsa/dns.sock".into()
}
fn d_heartbeat() -> PathBuf {
    "/run/wsa/filter.heartbeat".into()
}
fn d_flow_queue() -> u16 {
    1
}
fn d_flow_log() -> PathBuf {
    "/var/log/wsa/flows.jsonl".into()
}
fn d_true() -> bool {
    true
}

pub struct Group {
    pub name: String,
    pub subnets: Vec<IpNet>,
    pub block: HashSet<String>,
    pub allow: DomainLists,
    pub deny: DomainLists,
    pub safe_search: bool,
    pub strip_ech: bool,
    pub bypass_canaries: bool,
    pub block_doh: bool,
    pub quic: Quic,
}

pub struct Policy {
    pub groups: Vec<Group>,
    pub lists: DomainLists,
    pub doh: DomainLists,
    pub block_ipv4: Option<std::net::Ipv4Addr>,
    pub block_ipv6: Option<std::net::Ipv6Addr>,
    pub block_ttl: u32,
    pub audit: bool,
}

/// Why a name was decided the way it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Allowed by the group's allow list (even though a list may contain it).
    AllowListed,
    Block {
        category: String,
    },
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.groups.is_empty() {
            return Err("at least one [[group]] is needed".into());
        }
        for g in &c.groups {
            if g.subnets.is_empty() {
                return Err(format!("group {}: no subnets", g.name));
            }
        }
        Ok(c)
    }

    /// Build the policy, loading the lists. A missing list file is reported but not fatal: the filter
    /// keeps running with what it has (lists may not be downloaded yet).
    pub fn build(&self, warn: &mut dyn FnMut(String)) -> Policy {
        let mut lists = DomainLists::default();
        for l in &self.lists {
            match File::open(&l.path) {
                Ok(f) => match lists.add_list(&l.category, BufReader::new(f)) {
                    Ok(n) => warn(format!(
                        "list {} ({}): {n} domains",
                        l.category,
                        l.path.display()
                    )),
                    Err(e) => warn(format!("list {}: {e}", l.path.display())),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => warn(format!(
                    "list {}: not downloaded (off in /etc/wsa/lists.conf?) - skipped",
                    l.category
                )),
                Err(e) => warn(format!("list {} not loaded: {e}", l.path.display())),
            }
        }
        let groups = self
            .groups
            .iter()
            .map(|g| {
                let mut allow = DomainLists::default();
                let mut deny = DomainLists::default();
                g.allow.iter().for_each(|d| allow.add_domain("allow", d));
                g.deny.iter().for_each(|d| deny.add_domain("deny-list", d));
                Group {
                    name: g.name.clone(),
                    subnets: g.subnets.clone(),
                    block: g.block_categories.iter().cloned().collect(),
                    allow,
                    deny,
                    safe_search: g.safe_search,
                    strip_ech: g.strip_ech,
                    bypass_canaries: g.bypass_canaries,
                    block_doh: g.block_doh,
                    quic: g.quic,
                }
            })
            .collect();
        let mut doh = DomainLists::default();
        DOH_SERVERS.iter().for_each(|d| doh.add_domain("doh", d));
        Policy {
            groups,
            lists,
            doh,
            block_ipv4: self.block_ipv4,
            block_ipv6: self.block_ipv6,
            block_ttl: self.block_ttl,
            audit: self.audit,
        }
    }
}

impl Policy {
    /// Is `ip` the block page's address (where blocked names point)?
    pub fn is_block_page(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.block_ipv4 == Some(a),
            IpAddr::V6(a) => self.block_ipv6 == Some(a),
        }
    }

    /// The group with the most specific subnet containing `ip`.
    pub fn group_for(&self, ip: IpAddr) -> Option<&Group> {
        self.groups
            .iter()
            .flat_map(|g| {
                g.subnets
                    .iter()
                    .filter(|n| n.contains(&ip))
                    .map(move |n| (n.prefix_len(), g))
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, g)| g)
    }

    pub fn decide(&self, group: &Group, name: &str) -> Verdict {
        if group.allow.lookup(name).is_some() {
            return Verdict::AllowListed;
        }
        if group.deny.lookup(name).is_some() {
            return Verdict::Block {
                category: "deny-list".into(),
            };
        }
        if group.block_doh
            && (self.doh.lookup(name).is_some() || self.lists.lookup(name) == Some("doh"))
        {
            return Verdict::Block {
                category: "doh".into(),
            };
        }
        match self.lists.lookup(name) {
            Some(cat) if group.block.contains(cat) => Verdict::Block {
                category: cat.to_string(),
            },
            _ => Verdict::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"
        block_ipv4 = "192.0.2.10"
        [[group]]
        name = "Default"
        subnets = ["0.0.0.0/0", "::/0"]
        block_categories = ["malware"]
        [[group]]
        name = "Students"
        subnets = ["10.1.0.0/16"]
        block_categories = ["malware", "gambling"]
        allow = ["school-casino-lesson.example"]
        deny = ["distraction.example"]
        safe_search = true
        [[group]]
        name = "Staff"
        subnets = ["10.1.5.0/24"]
        block_categories = []
        safe_search = false
    "#;

    fn policy() -> Policy {
        let c = Config::parse(CFG).unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("gambling", "casino.example");
        p.lists
            .add_domain("gambling", "school-casino-lesson.example");
        p.lists.add_domain("malware", "evil.example");
        p
    }

    #[test]
    fn most_specific_group_wins() {
        let p = policy();
        assert_eq!(
            p.group_for("10.1.5.7".parse().unwrap()).unwrap().name,
            "Staff"
        );
        assert_eq!(
            p.group_for("10.1.9.7".parse().unwrap()).unwrap().name,
            "Students"
        );
        assert_eq!(
            p.group_for("192.168.1.2".parse().unwrap()).unwrap().name,
            "Default"
        );
        assert_eq!(
            p.group_for("2001:db8::1".parse().unwrap()).unwrap().name,
            "Default"
        );
    }

    #[test]
    fn decisions() {
        let p = policy();
        let students = p.group_for("10.1.9.7".parse().unwrap()).unwrap();
        let staff = p.group_for("10.1.5.7".parse().unwrap()).unwrap();
        let block = |c: &str| Verdict::Block { category: c.into() };
        assert_eq!(p.decide(students, "www.casino.example"), block("gambling"));
        assert_eq!(
            p.decide(students, "school-casino-lesson.example"),
            Verdict::AllowListed
        );
        assert_eq!(
            p.decide(students, "distraction.example"),
            block("deny-list")
        );
        assert_eq!(p.decide(students, "fine.example"), Verdict::Allow);
        assert_eq!(p.decide(staff, "casino.example"), Verdict::Allow);
        assert_eq!(p.decide(staff, "evil.example"), Verdict::Allow); // staff blocks nothing in this config
        assert_eq!(p.decide(students, "dns.google"), block("doh"));
        assert_eq!(
            p.decide(students, "mozilla.cloudflare-dns.com"),
            block("doh")
        );
        assert_eq!(p.decide(students, "google.com"), Verdict::Allow);
        assert_eq!(students.quic, Quic::Block);
    }

    #[test]
    fn config_errors() {
        assert!(Config::parse("").is_err());
        assert!(Config::parse("[[group]]\nname = \"x\"\nsubnets = []").is_err());
        assert!(Config::parse("[[group]]\nname = \"x\"\nsubnets = [\"nonsense\"]").is_err());
        assert!(
            Config::parse("typo = 1\n[[group]]\nname = \"x\"\nsubnets = [\"0.0.0.0/0\"]").is_err()
        );
    }
}
