//! Filter config (/etc/wsa/filter.toml) and per-client policy.
//!
//! A client gets the group whose subnet matches its address most specifically. Each group has the
//! categories it blocks, its own allow / deny domains, SafeSearch and ECH settings.

use crate::lists::DomainLists;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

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
    /// No longer used (there is no box-wide Warn mode: Warn is set per category). Still read so that older
    /// settings files load.
    #[serde(default, rename = "warn")]
    pub _warn: bool,
    /// How long Continue on the warning page opens that site for that device.
    #[serde(default = "d_warn_minutes")]
    pub warn_minutes: u32,
    /// No longer used: a category set to Block or Warn by hand always acts, Audit only or not. Still read so
    /// that older settings files load.
    #[serde(default, rename = "audit_overrides")]
    pub _audit_overrides: bool,
    #[serde(default = "d_queue")]
    pub queue: u16,
    #[serde(default = "d_log")]
    pub log_file: PathBuf,
    #[serde(default = "d_socket")]
    pub socket: PathBuf,
    #[serde(default = "d_heartbeat")]
    pub heartbeat_file: PathBuf,
    /// What is open to the internet (connections started from the WAN side), for the web UI.
    #[serde(default = "d_inbound")]
    pub inbound_file: PathBuf,
    /// Address -> group name, for devices whose signed-in user is in a group's AD groups (JSON object).
    #[serde(default = "d_assign")]
    pub assign_file: PathBuf,
    /// Device address -> categories used up today (time and data limits; written by the web interface).
    #[serde(default = "d_limits")]
    pub limits_file: PathBuf,
    /// Queue for the first packets of HTTPS / QUIC / DNS-over-TLS connections (site names).
    #[serde(default = "d_flow_queue")]
    pub flow_queue: u16,
    #[serde(default = "d_flow_log")]
    pub flow_log_file: PathBuf,
    /// Proxy mode settings (JSON, written by the web interface; see proxy.rs).
    #[serde(default = "d_proxy")]
    pub proxy_file: PathBuf,
    /// DNS server mode settings (JSON, written by the web interface; see dnsserver.rs).
    #[serde(default = "d_dns_server")]
    pub dns_server_file: PathBuf,
    /// Watch only settings (JSON, written by the web interface; see watch.rs).
    #[serde(default = "d_watch")]
    pub watch_file: PathBuf,
    /// HTTPS inspection settings (JSON, written by the web interface; see inspect.rs).
    #[serde(default = "d_inspect")]
    pub inspect_file: PathBuf,
    /// The app list (apps.rs) and the admin's changes to which apps are protected (web UI).
    #[serde(default = "d_apps")]
    pub apps_file: PathBuf,
    #[serde(default = "d_apps_local")]
    pub apps_local: PathBuf,
    /// Trusted download sites (downloads.rs) and the admin's changes to them (web UI).
    #[serde(default = "d_downloads")]
    pub downloads_file: PathBuf,
    #[serde(default = "d_downloads_local")]
    pub downloads_local: PathBuf,
    /// Virus scanning settings (scan.rs; written by the web UI). Missing: off.
    #[serde(default = "d_scan")]
    pub scan_file: PathBuf,
    /// The bridge port facing the users. Only connections started from this side are checked.
    /// Default: the `lan=` port in /etc/wsa/bridge (written by wsa-bridge).
    pub lan_port: Option<String>,
    #[serde(default, rename = "list")]
    pub lists: Vec<ListCfg>,
    #[serde(rename = "group")]
    pub groups: Vec<GroupCfg>,
    /// Traffic passing through, never filtered: other sites' subnets (from Active Directory) and the admin's
    /// "don't filter" list. Lookups are logged as "through", nothing is changed or blocked.
    #[serde(default)]
    pub through: Vec<ThroughCfg>,
    /// An administrator's category corrections: a site (and everything under it) in another category, or in none.
    #[serde(default, rename = "correction")]
    pub corrections: Vec<CorrectionCfg>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionCfg {
    pub site: String,
    /// The right category ("" or left out: none).
    #[serde(default)]
    pub category: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThroughCfg {
    /// Shown in the activity log ("Sales", "Hangar").
    pub name: String,
    pub subnets: Vec<IpNet>,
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
    /// Active Directory groups: a device whose signed-in user is in one gets this group (the web UI works
    /// out who is where and writes `assign_file`).
    #[serde(default)]
    pub ad_groups: Vec<String>,
    /// Device names (patterns like "KIOSK-*"): a device with a matching name gets this group (also through
    /// `assign_file`). A group with AD groups or device names is chosen by who/what the device is; its
    /// subnets then only limit where it applies (the web UI checks them) and match nobody on their own.
    #[serde(default)]
    pub device_names: Vec<String>,
    /// Exceptions to this group's app rules: "<app>=<site or address>" (apps.rs AppExcept).
    #[serde(default)]
    pub app_except: Vec<String>,
    /// Rules by time of day: `[[group.schedule]]` (schedule.rs).
    #[serde(default)]
    pub schedule: Vec<crate::schedule::ScheduleCfg>,
    /// A category's own action, whatever the mode: "<category>=block", "=warn" or "=monitor" (allowed and
    /// logged as monitored). Security categories always block.
    #[serde(default)]
    pub category_actions: Vec<String>,
    /// Time and data limits a day, per device: `[[group.limit]]` (limits.rs).
    #[serde(default)]
    pub limit: Vec<crate::limits::LimitCfg>,
    /// What the group is for: "" (people), "iot" (things nobody signs in on: no content filtering, security
    /// categories still blocked, everything logged). The web UI keeps such a group's settings to its kind.
    #[serde(default)]
    pub kind: String,
    /// Allow list only (lockdown: exams, kiosks): everything not on the allow list is blocked as
    /// "allow-only", except protected apps (updates, sign-in) and local names (see `is_local_name`).
    #[serde(default)]
    pub allow_only: bool,
    /// Audit only for this group: blocks and warnings are only logged ("would block"). The box-wide
    /// Config::audit does the same for every group.
    #[serde(default)]
    pub audit: bool,
    /// Sign-in network: the "am I online?" checks of phones and computers (`CAPTIVE_PROBES`) go to the block page,
    /// which sends devices nobody is signed in on to the web interface's sign-in page.
    #[serde(default)]
    pub captive: bool,
}

/// The names phones, tablets and computers fetch to see whether a network wants a sign-in first (exact names
/// only). On a `GroupCfg::captive` group they get the block page's address; the block page answers each as its
/// owner's server would once the device is signed in.
pub const CAPTIVE_PROBES: &[&str] = &[
    "captive.apple.com",
    "www.appleiphonecell.com",
    "www.itools.info",
    "www.ibook.info",
    "www.airport.us",
    "www.thinkdifferent.us",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "www.msftconnecttest.com",
    "ipv6.msftconnecttest.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "connectivity-check.ubuntu.com",
];

/// Whether `name` is one of `CAPTIVE_PROBES`.
pub fn is_captive_probe(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    CAPTIVE_PROBES.contains(&n.as_str())
}

/// Names that never leave the network: no dot (a computer's own name), reverse lookups, and the usual
/// private suffixes. Allow list only does not block them, so signing in to a domain keeps working.
pub fn is_local_name(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    !n.contains('.')
        || [
            ".arpa",
            ".local",
            ".lan",
            ".internal",
            ".localdomain",
            ".home",
            ".corp",
            ".intranet",
        ]
        .iter()
        .any(|s| n.ends_with(s))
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
    // Apple: its own DoH, and iCloud Private Relay (Apple's documented names for turning it off on a network)
    "doh.dns.apple.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.icloud.com",
    "mask-h.icloud.com",
    // Private Relay for Apple's own services, and its front ends under apple-dns.net (which leaves the category)
    "apple-native-relay.apple.com",
    "mask.apple-dns.net",
    "mask-api.fe2.apple-dns.net",
];

fn d_ttl() -> u32 {
    60
}
fn d_warn_minutes() -> u32 {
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
fn d_assign() -> PathBuf {
    "/var/lib/wsa/web/assign.json".into()
}
fn d_limits() -> PathBuf {
    "/var/lib/wsa/web/limits.json".into()
}
fn d_inbound() -> PathBuf {
    "/run/wsa/inbound.json".into()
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
fn d_proxy() -> PathBuf {
    crate::proxy::CONF.into()
}
fn d_watch() -> PathBuf {
    PathBuf::from(crate::watch::CONF)
}

fn d_dns_server() -> PathBuf {
    crate::dnsserver::CONF.into()
}
fn d_inspect() -> PathBuf {
    crate::inspect::CONF.into()
}
fn d_apps() -> PathBuf {
    PathBuf::from("/usr/local/lib/wsa/apps.json")
}
fn d_apps_local() -> PathBuf {
    PathBuf::from("/etc/wsa/apps.json")
}
fn d_downloads() -> PathBuf {
    PathBuf::from("/usr/local/lib/wsa/downloads.json")
}
fn d_downloads_local() -> PathBuf {
    PathBuf::from("/etc/wsa/downloads.json")
}
fn d_scan() -> PathBuf {
    PathBuf::from("/etc/wsa/scan.json")
}
fn d_true() -> bool {
    true
}

pub struct Group {
    pub name: String,
    pub subnets: Vec<IpNet>,
    /// Chosen by AD groups or device names (through the assignment file), not by its subnets.
    pub by_members: bool,
    pub block: crate::schedule::Blocks,
    pub allow: DomainLists,
    pub deny: DomainLists,
    /// Allow / deny entries with a path ("example.com/games"): only seen in plain HTTP and inspected HTTPS.
    pub allow_paths: Vec<(String, String)>,
    pub deny_paths: Vec<(String, String)>,
    pub safe_search: bool,
    pub strip_ech: bool,
    pub bypass_canaries: bool,
    pub block_doh: bool,
    pub quic: Quic,
    pub app_except: crate::apps::AppExcept,
    /// Categories with their own action (see GroupCfg::category_actions).
    pub actions: HashMap<String, Act>,
    /// GroupCfg::kind ("" or "iot").
    pub kind: String,
    /// GroupCfg::allow_only.
    pub allow_only: bool,
    /// GroupCfg::audit.
    pub audit: bool,
    /// GroupCfg::captive.
    pub captive: bool,
}

/// A category's own action in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Block,
    Warn,
    Monitor,
}

impl Act {
    fn parse(s: &str) -> Option<(String, Act)> {
        let (c, a) = s.split_once('=')?;
        let a = match a.trim() {
            "block" => Act::Block,
            "warn" => Act::Warn,
            "monitor" => Act::Monitor,
            _ => return None,
        };
        let c = c.trim();
        (!c.is_empty() && !HARD.contains(&c)).then(|| (c.to_string(), a))
    }
}

pub struct Policy {
    pub groups: Vec<Group>,
    /// (label, subnet): traffic passing through, never filtered (see Config::through).
    pub through: Vec<(String, IpNet)>,
    pub lists: DomainLists,
    pub doh: DomainLists,
    pub block_ipv4: Option<std::net::Ipv4Addr>,
    pub block_ipv6: Option<std::net::Ipv6Addr>,
    pub block_ttl: u32,
    /// Audit only for the whole box (each group can also be Audit only, see Group::audit).
    pub audit: bool,
    pub warn_secs: u64,
    /// Sites people chose to continue to from the warning page; kept across reloads.
    pub passes: Passes,
    /// Redirects to other sites seen lately; kept across reloads.
    pub redirects: Redirects,
    /// Address -> group name (from AD groups); wins over subnets. Kept across reloads.
    pub assign: Assign,
    /// Devices over a time or data limit today. Kept across reloads.
    pub limits: crate::limits::Limits,
    /// Apps by site name, greeting and port (apps.rs).
    pub apps: crate::apps::Apps,
    /// Addresses protected apps' names resolved to. Kept across reloads.
    pub protected_ips: crate::apps::ProtectedIps,
    /// Addresses excepted names resolved to (per group and app). Kept across reloads.
    pub except_ips: crate::apps::ExceptIps,
    /// Trusted download sites: never checked by the download type rules.
    pub trusted_downloads: crate::downloads::Trusted,
    /// Virus scanning (off unless turned on).
    pub scan: crate::scan::Scan,
}

#[derive(Clone, Default)]
pub struct Assign(pub Arc<std::sync::RwLock<HashMap<IpAddr, String>>>);

impl Assign {
    /// Read the assignment file (missing or broken: no assignments).
    pub fn load(&self, path: &std::path::Path) {
        let map: HashMap<IpAddr, String> = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<HashMap<String, String>>(&t).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| Some((k.parse().ok()?, v)))
            .collect();
        if let Ok(mut w) = self.0.write() {
            *w = map;
        }
    }
}

/// Categories that are always blocked, also when set to Warn or Monitor.
pub const HARD: &[&str] = &[
    "malware",
    "phishing",
    "cryptojacking",
    "threats",
    "deny-list",
    "doh",
];

/// (client, site) -> until (unix seconds). The site is the name's base domain (see `base_domain`).
#[derive(Clone, Default)]
pub struct Passes(Arc<Mutex<HashMap<(IpAddr, String), u64>>>);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Passes {
    pub fn grant(&self, client: IpAddr, name: &str, secs: u64) {
        if let Ok(mut m) = self.0.lock() {
            let t = now();
            m.retain(|_, until| *until > t);
            m.insert((client, base_domain(name)), t + secs);
        }
    }
    /// The same pass as one already given, ending when that one does (a continued page's warned image site).
    pub fn grant_until(&self, client: IpAddr, name: &str, until: u64) {
        if let Ok(mut m) = self.0.lock() {
            let t = now();
            m.retain(|_, u| *u > t);
            if until > t {
                m.insert((client, base_domain(name)), until);
            }
        }
    }
    pub fn has(&self, client: IpAddr, name: &str) -> bool {
        self.until(client, name).is_some()
    }
    /// When CLIENT's pass for NAME (or a domain above it) ends; None without one.
    pub fn until(&self, client: IpAddr, name: &str) -> Option<u64> {
        let m = self.0.lock().ok()?;
        if m.is_empty() {
            return None;
        }
        let t = now();
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = n.as_str();
        loop {
            if let Some(u) = m.get(&(client, rest.to_string())).filter(|u| **u > t) {
                return Some(*u);
            }
            match rest.split_once('.') {
                Some((_, r)) if r.contains('.') => rest = r,
                _ => return None,
            }
        }
    }
}

/// Redirects to another site seen in inspected or proxied traffic (pokerstars.com sends people to
/// fanduel.com): the block page says where someone came from, and allowing a requested site can offer to
/// allow where it sends people too. Kept across reloads, in memory only.
#[derive(Clone, Default)]
pub struct Redirects(Arc<Mutex<RedirectsInner>>);

#[derive(Default)]
struct RedirectsInner {
    /// (client, the site it was sent to) -> (the name it came from, when): for the block page
    recent: HashMap<(IpAddr, String), (String, u64)>,
    /// site -> the sites it sends people to, with when last seen
    seen: HashMap<String, HashMap<String, u64>>,
    /// site -> the other names its pages asked for (from Referer/Origin): when last, how often, how often blocked
    parts: HashMap<String, HashMap<String, (u64, u32, u32)>>,
    /// When the maps were last cleaned (at most every 10 s, so a flood of redirects cannot keep rescanning them)
    cleaned: u64,
}

/// Most (client, site) pairs and redirecting sites kept; new ones past this are not remembered until old ones end.
const REDIRECTS_MAX: usize = 4096;

/// How long "you came from" holds after a redirect, and how long a site's redirects are remembered.
const CAME_FROM_SECS: u64 = 120;
const SEEN_SECS: u64 = 7 * 86400;

/// The host of an absolute or scheme-relative Location ("https://www.x.com/a", "//x.com"); None for a path.
pub fn location_host(loc: &str) -> Option<String> {
    let l = loc.trim();
    let rest = if let Some(i) = l.find("://") {
        let scheme = &l[..i];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        &l[i + 3..]
    } else {
        l.strip_prefix("//")?
    };
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit('@').next()?;
    let host = if let Some(h) = host.strip_prefix('[') {
        h.split(']').next()?
    } else {
        host.split(':').next()?
    };
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty() && h.contains('.')).then_some(h)
}

impl Redirects {
    /// A 3xx answer from `from` to `location`: remembered when it goes to another site.
    pub fn note(&self, client: IpAddr, from: &str, location: &str) {
        let Some(to) = location_host(location) else {
            return;
        };
        let (fb, tb) = (base_domain(from), base_domain(&to));
        if fb == tb {
            return;
        }
        let Ok(mut m) = self.0.lock() else { return };
        let t = now();
        if (m.recent.len() >= REDIRECTS_MAX || m.seen.len() >= REDIRECTS_MAX) && m.cleaned + 10 <= t
        {
            m.cleaned = t;
            m.recent.retain(|_, v| v.1 + CAME_FROM_SECS > t);
            m.seen.retain(|_, v| {
                v.retain(|_, w| *w + SEEN_SECS > t);
                !v.is_empty()
            });
        }
        let key = (client, tb.clone());
        if m.recent.len() < REDIRECTS_MAX || m.recent.contains_key(&key) {
            m.recent
                .insert(key, (from.trim_end_matches('.').to_ascii_lowercase(), t));
        }
        if m.seen.len() < REDIRECTS_MAX || m.seen.contains_key(&fb) {
            let to_list = m.seen.entry(fb).or_default();
            if to_list.len() < 20 || to_list.contains_key(&tb) {
                to_list.insert(tb, t);
            }
        }
    }
    /// Where `client` was just sent to `name` from (in the last two minutes).
    pub fn came_from(&self, client: IpAddr, name: &str) -> Option<String> {
        let m = self.0.lock().ok()?;
        let (from, t) = m.recent.get(&(client, base_domain(name)))?;
        (*t + CAME_FROM_SECS > now()).then(|| from.clone())
    }
    /// A page on `from` asked for `host` (blocked or let through): remembered for "What it needed" when it is
    /// another site (a page's own names are part of the site anyway).
    pub fn note_part(&self, from: &str, host: &str, blocked: bool) {
        let (fb, h) = (
            base_domain(from),
            host.trim_end_matches('.').to_ascii_lowercase(),
        );
        if h.is_empty() || fb == base_domain(&h) {
            return;
        }
        let Ok(mut m) = self.0.lock() else { return };
        let t = now();
        if m.parts.len() >= REDIRECTS_MAX && m.cleaned + 10 <= t {
            m.cleaned = t;
            m.parts.retain(|_, v| {
                v.retain(|_, w| w.0 + SEEN_SECS > t);
                !v.is_empty()
            });
        }
        if m.parts.len() < REDIRECTS_MAX || m.parts.contains_key(&fb) {
            let list = m.parts.entry(fb).or_default();
            if list.len() < 80 || list.contains_key(&h) {
                let e = list.entry(h).or_insert((t, 0, 0));
                *e = (t, e.1.saturating_add(1), e.2.saturating_add(blocked as u32));
            }
        }
    }
    /// The other names `name`'s pages asked for in the last week: (name, when last, how often, how often blocked),
    /// most recent first.
    pub fn parts(&self, name: &str) -> Vec<(String, u64, u32, u32)> {
        let Ok(m) = self.0.lock() else { return vec![] };
        let t = now();
        let mut v: Vec<(String, u64, u32, u32)> = m
            .parts
            .get(&base_domain(name))
            .map(|x| {
                x.iter()
                    .filter(|(_, w)| w.0 + SEEN_SECS > t)
                    .map(|(k, w)| (k.clone(), w.0, w.1, w.2))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    }
    /// The other sites `name` sent people to in the last week, most recent first.
    pub fn targets(&self, name: &str) -> Vec<String> {
        let Ok(m) = self.0.lock() else { return vec![] };
        let t = now();
        let mut v: Vec<(String, u64)> = m
            .seen
            .get(&base_domain(name))
            .map(|x| {
                x.iter()
                    .filter(|(_, w)| **w + SEEN_SECS > t)
                    .map(|(k, w)| (k.clone(), *w))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.into_iter().map(|x| x.0).collect()
    }
}

/// The site a name belongs to: the last two labels, or three for names like example.co.uk.
pub fn base_domain(name: &str) -> String {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = n.split('.').collect();
    let k = if labels.len() >= 3
        && labels[labels.len() - 1].len() == 2
        && labels[labels.len() - 2].len() <= 3
    {
        3
    } else {
        2
    };
    labels[labels.len().saturating_sub(k)..].join(".")
}

/// "example.com/games" -> ("example.com", "/games"); None for a plain domain.
pub fn path_rule(entry: &str) -> Option<(String, String)> {
    let (host, path) = entry.trim().split_once('/')?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if !ok {
        return None;
    }
    Some((host, format!("/{}", path.to_ascii_lowercase())))
}

fn host_matches(host: &str, rule: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == rule || host.ends_with(&format!(".{rule}"))
}

fn path_matches(rules: &[(String, String)], host: &str, path: &str) -> Option<String> {
    let path = path.to_ascii_lowercase();
    rules
        .iter()
        .find(|(h, p)| host_matches(host, h) && path.starts_with(p.as_str()))
        .map(|(h, p)| format!("{h}{p}"))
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
    /// Warn mode: show the warning page (the person has not chosen to continue yet).
    Warn {
        category: String,
    },
    /// Warn mode: the person chose to continue to this site; let it through.
    Passed {
        category: String,
    },
    /// A category set to Monitor: let it through, logged as monitored.
    Monitor {
        category: String,
    },
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.groups.is_empty() {
            return Err("at least one [[group]] is needed".into());
        }
        // A group with no subnets and no AD groups applies to nobody (a group shared from another site that
        // has no subnets here yet), but at least one group must apply to someone.
        if c.groups
            .iter()
            .all(|g| g.subnets.is_empty() && g.ad_groups.is_empty() && g.device_names.is_empty())
        {
            return Err("no group has subnets, AD groups or device names".into());
        }
        for g in &c.groups {
            for s in &g.schedule {
                crate::schedule::Schedule::parse(s)
                    .map_err(|e| format!("group {}: {e}", g.name))?;
            }
            for l in &g.limit {
                l.check().map_err(|e| format!("group {}: {e}", g.name))?;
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
        let n = lists.exempt(&crate::lists::builtin_exceptions());
        if n > 0 {
            warn(format!("built-in exceptions: {n} list entries changed"));
        }
        lists.correct(
            &self
                .corrections
                .iter()
                .map(|c| (c.site.clone(), c.category.clone()))
                .collect::<Vec<_>>(),
            HARD,
        );
        let groups = self
            .groups
            .iter()
            .map(|g| {
                let mut allow = DomainLists::default();
                let mut deny = DomainLists::default();
                let (mut allow_paths, mut deny_paths) = (Vec::new(), Vec::new());
                for d in &g.allow {
                    match path_rule(d) {
                        Some(r) => allow_paths.push(r),
                        None => allow.add_domain("allow", d),
                    }
                }
                for d in &g.deny {
                    match path_rule(d) {
                        Some(r) => deny_paths.push(r),
                        None => deny.add_domain("deny-list", d),
                    }
                }
                Group {
                    name: g.name.clone(),
                    kind: g.kind.clone(),
                    allow_only: g.allow_only,
                    audit: g.audit,
                    captive: g.captive,
                    subnets: g.subnets.clone(),
                    by_members: !g.ad_groups.is_empty() || !g.device_names.is_empty(),
                    block: crate::schedule::Blocks::new(
                        g.block_categories.iter().cloned(),
                        g.schedule
                            .iter()
                            .filter_map(|c| crate::schedule::Schedule::parse(c).ok())
                            .collect(),
                    ),
                    allow,
                    deny,
                    allow_paths,
                    deny_paths,
                    safe_search: g.safe_search,
                    strip_ech: g.strip_ech,
                    bypass_canaries: g.bypass_canaries,
                    block_doh: g.block_doh,
                    quic: g.quic,
                    app_except: crate::apps::AppExcept::parse(&g.app_except, &mut |m| {
                        warn(format!("group {}: {m}", g.name))
                    }),
                    actions: g
                        .category_actions
                        .iter()
                        .filter_map(|x| {
                            let r = Act::parse(x);
                            if r.is_none() {
                                warn(format!("group {}: category action {x:?} ignored", g.name));
                            }
                            r
                        })
                        .collect(),
                }
            })
            .collect();
        let mut doh = DomainLists::default();
        DOH_SERVERS.iter().for_each(|d| doh.add_domain("doh", d));
        let apps = match crate::apps::Apps::load(&self.apps_file, &self.apps_local) {
            Ok(a) => {
                warn(format!("apps: {} known", a.count));
                a
            }
            Err(e) => {
                warn(format!("apps: not loaded ({e}); app rules are off"));
                crate::apps::Apps::default()
            }
        };
        Policy {
            groups,
            through: self
                .through
                .iter()
                .flat_map(|t| t.subnets.iter().map(move |n| (t.name.clone(), *n)))
                .collect(),
            lists,
            doh,
            block_ipv4: self.block_ipv4,
            block_ipv6: self.block_ipv6,
            block_ttl: self.block_ttl,
            audit: self.audit,
            warn_secs: u64::from(self.warn_minutes.clamp(1, 24 * 60)) * 60,
            passes: Passes::default(),
            redirects: Redirects::default(),
            assign: Assign::default(),
            limits: crate::limits::Limits::default(),
            apps,
            protected_ips: crate::apps::ProtectedIps::default(),
            except_ips: crate::apps::ExceptIps::default(),
            trusted_downloads: crate::downloads::Trusted::load(
                &self.downloads_file,
                &self.downloads_local,
                warn,
            ),
            scan: crate::scan::Scan::load(&self.scan_file, warn),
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

    /// The label of the most specific "passing through" subnet containing `ip` (another site, the admin's
    /// don't-filter list), if any.
    pub fn through_for(&self, ip: IpAddr) -> Option<&str> {
        self.through
            .iter()
            .filter(|(_, n)| n.contains(&ip))
            .max_by_key(|(_, n)| n.prefix_len())
            .map(|(l, _)| l.as_str())
    }

    /// The group assigned to `ip` (AD groups, device names), else the group with the most specific subnet
    /// containing `ip` among the groups chosen by address (on a tie, the later group).
    pub fn group_for(&self, ip: IpAddr) -> Option<&Group> {
        if self.through_for(ip).is_some() {
            return None; // passing through: never filtered
        }
        let assigned = self.assign.0.read().ok().and_then(|m| m.get(&ip).cloned());
        if let Some(name) = assigned
            && let Some(g) = self.groups.iter().find(|g| g.name == name)
        {
            return Some(g);
        }
        self.groups
            .iter()
            .filter(|g| !g.by_members)
            .flat_map(|g| {
                g.subnets
                    .iter()
                    .filter(|n| n.contains(&ip))
                    .map(move |n| (n.prefix_len(), g))
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, g)| g)
    }

    /// Every step `group_for` and `decide_for` take for `client` and `name`, for people (the web UI's
    /// "Why?"). Mirrors them exactly; the tests check both give the same answer.
    pub fn explain(&self, client: IpAddr, name: &str) -> serde_json::Value {
        use serde_json::json;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(t) = self.through_for(client) {
            return json!({"name": name, "group": null, "through": t, "subnets": [], "by_who": [],
                "verdict": "allow", "steps": [], "audit": self.audit});
        }
        let assigned = self
            .assign
            .0
            .read()
            .ok()
            .and_then(|m| m.get(&client).cloned())
            .filter(|n| self.groups.iter().any(|g| &g.name == n));
        // address groups containing the client, most specific first (on a tie, the later group first)
        let mut by_addr: Vec<(usize, &Group, &IpNet)> = self
            .groups
            .iter()
            .enumerate()
            .filter(|(_, g)| !g.by_members)
            .flat_map(|(i, g)| {
                g.subnets
                    .iter()
                    .filter(|n| n.contains(&client))
                    .map(move |n| (i, g, n))
            })
            .collect();
        by_addr.sort_by_key(|(i, _, n)| std::cmp::Reverse((n.prefix_len(), *i)));
        let subnets: Vec<_> = by_addr
            .iter()
            .map(|(_, g, n)| json!({"group": g.name, "subnet": n.to_string()}))
            .collect();
        let by_who: Vec<&str> = self
            .groups
            .iter()
            .filter(|g| g.by_members)
            .map(|g| g.name.as_str())
            .collect();
        let (group, how) = match &assigned {
            Some(n) => (self.groups.iter().find(|g| &g.name == n), "assigned"),
            None => (by_addr.first().map(|(_, g, _)| *g), "subnet"),
        };
        let Some(g) = group else {
            return json!({"name": name, "group": null, "subnets": subnets, "by_who": by_who,
                "verdict": "allow", "steps": [], "audit": self.audit});
        };
        let (v, category, audited, steps) = self.explain_steps(g, Some(client), &name);
        json!({"name": name, "group": g.name, "kind": g.kind, "how": how, "subnets": subnets, "by_who": by_who,
            "verdict": v, "audited": audited, "category": category,
            "steps": steps, "audit": self.audit_for(g)})
    }

    /// What each group would do with `name` (no device: no time limits or Continue passes).
    pub fn explain_all(&self, name: &str) -> serde_json::Value {
        use serde_json::json;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let groups: Vec<_> = self
            .groups
            .iter()
            .map(|g| {
                let (v, category, audited, steps) = self.explain_steps(g, None, &name);
                json!({"group": g.name, "kind": g.kind, "verdict": v, "category": category,
                    "audited": audited, "steps": steps, "audit": self.audit_for(g)})
            })
            .collect();
        json!({"name": name, "groups": groups, "audit": self.audit})
    }

    /// The steps for one group: (verdict, category, audited, steps). With a client, its used-up time limits
    /// and Continue passes count too.
    fn explain_steps(
        &self,
        g: &Group,
        client: Option<IpAddr>,
        name: &str,
    ) -> (&'static str, Option<String>, bool, Vec<serde_json::Value>) {
        use serde_json::json;
        let name = name.to_string();
        let mut steps = Vec::new();
        let mut verdict: Option<(&'static str, String)> = None;
        if g.captive && is_captive_probe(&name) {
            steps.push(json!({"step": "captive", "result": "stop"}));
            return ("block", Some("captive".into()), false, steps);
        }
        let allow = g.allow.lookup_entry(&name);
        // an Always allow entry wins: say which blocked category it overrides, if any
        let overrides = allow.as_ref().and_then(|_| {
            self.lists
                .lookup_entry(&name)
                .filter(|e| g.block.contains(e.1))
                .map(|e| e.1.to_string())
        });
        steps.push(
            json!({"step": "allow", "entry": allow.as_ref().map(|e| &e.0), "overrides": overrides,
            "result": if allow.is_some() { "stop" } else { "pass" }}),
        );
        if allow.is_some() {
            verdict = Some(("allowlisted", String::new()));
        }
        if verdict.is_none() {
            let deny = g.deny.lookup_entry(&name);
            steps.push(json!({"step": "deny", "entry": deny.as_ref().map(|e| &e.0),
                "result": if deny.is_some() { "stop" } else { "pass" }}));
            if deny.is_some() {
                verdict = Some(("block", "deny-list".into()));
            }
        }
        if verdict.is_none() {
            let hit = if g.block_doh {
                self.doh
                    .lookup_entry(&name)
                    .map(|e| (e.0, "built-in list"))
                    .or_else(|| {
                        self.lists
                            .lookup_entry(&name)
                            .filter(|e| e.1 == "doh")
                            .map(|e| (e.0, "doh list"))
                    })
            } else {
                None
            };
            steps.push(json!({"step": "doh", "on": g.block_doh, "entry": hit.as_ref().map(|e| &e.0),
                "source": hit.as_ref().map(|e| e.1),
                "result": if !g.block_doh { "off" } else if hit.is_some() { "stop" } else { "pass" }}));
            if hit.is_some() {
                verdict = Some(("block", "doh".into()));
            }
        }
        if verdict.is_none()
            && let Some((entry, app)) = self.apps.by_name_entry(&name)
        {
            let key = format!("app:{app}");
            let blocked = g.block.contains(&key);
            let protected = self.apps.is_protected(app);
            steps.push(
                json!({"step": "app", "entry": entry, "app": app, "protected": protected,
                "result": if blocked || protected { "stop" } else { "pass" }}),
            );
            if blocked {
                verdict = Some(("block", key));
            } else if protected {
                verdict = Some(("allow", String::new()));
            }
        }
        if verdict.is_none() {
            let hit = self.lists.lookup_entry(&name);
            let blocked = hit.as_ref().is_some_and(|e| g.block.contains(e.1));
            let cats = g.block.now();
            let active = g.block.active();
            steps.push(
                json!({"step": "categories", "entry": hit.as_ref().map(|e| &e.0),
                "category": hit.as_ref().map(|e| e.1), "group_blocks": cats, "schedules": active,
                "corrected": self.lists.is_corrected(&name),
                "result": if blocked { "stop" } else { "pass" }}),
            );
            if let (true, Some(e)) = (blocked, hit) {
                verdict = Some(("block", e.1.to_string()));
            }
        }
        if verdict.is_none() && g.allow_only {
            let local = is_local_name(&name);
            steps.push(json!({"step": "allow_only", "local": local, "result": if local { "pass" } else { "stop" }}));
            if !local {
                verdict = Some(("block", "allow-only".into()));
            }
        }
        let (mut v, mut category) = verdict.unwrap_or(("allow", String::new()));
        if v == "allow"
            && let Some(c) = client.and_then(|ip| self.limits.over(ip, self.lists.lookup(&name)))
        {
            steps.push(json!({"step": "limit", "category": c, "result": "stop"}));
            v = "block";
            category = c;
        }
        let own = g.actions.get(&category).map(|a| match a {
            Act::Block => "block",
            Act::Warn => "warn",
            Act::Monitor => "monitor",
        });
        if v == "block" {
            let hard = HARD.contains(&category.as_str());
            match self.act_for(g, &category) {
                Act::Block => {
                    if own.is_some() && !hard {
                        steps.push(json!({"step": "action", "action": own, "enforced": !self.audits(g, &category)}));
                    }
                }
                Act::Monitor => {
                    steps.push(json!({"step": "action", "action": "monitor"}));
                    v = "monitor";
                }
                Act::Warn => {
                    let passed = client.is_some_and(|ip| self.passes.has(ip, &name));
                    if own.is_some() {
                        steps.push(json!({"step": "action", "action": "warn"}));
                    }
                    steps.push(json!({"step": "warn", "hard": false, "continued": passed}));
                    v = if passed { "passed" } else { "warn" };
                }
            }
        }
        let audited = v == "block" && self.audits(g, &category);
        (
            v,
            if category.is_empty() {
                None
            } else {
                Some(category)
            },
            audited,
            steps,
        )
    }

    /// A whole address (plain HTTP, or inspected HTTPS): the group's path entries first, then the name.
    pub fn decide_url(&self, group: &Group, client: IpAddr, host: &str, path: &str) -> Verdict {
        if path_matches(&group.allow_paths, host, path).is_some() {
            return Verdict::AllowListed;
        }
        if path_matches(&group.deny_paths, host, path).is_some() {
            return Verdict::Block {
                category: "deny-list".into(),
            };
        }
        self.decide_for(group, client, host)
    }

    /// Does this group have any download type rule? (Nothing else about downloads is looked at when not.)
    pub fn checks_downloads(group: &Group) -> bool {
        crate::downloads::CATEGORIES
            .iter()
            .any(|c| group.block.any(c))
    }

    /// A download of `kind` from `site`: None when the group has no rule for it, the site is trusted or on the
    /// group's allow list; Monitor when the type is set to Monitor (let through, logged); else Block. Also in
    /// warn mode or set to Warn: a download has no page to continue from (the block page says whom to ask;
    /// allowing the site lets its downloads through).
    pub fn decide_download(
        &self,
        group: &Group,
        client: IpAddr,
        site: &str,
        kind: crate::downloads::Kind,
    ) -> Option<Verdict> {
        let category = kind.category().to_string();
        if !group.block.contains(&category)
            || group.allow.lookup(site).is_some()
            || self.trusted_downloads.has(site)
        {
            return None;
        }
        let _ = client;
        if self.act_for(group, &category) == Act::Monitor {
            return Some(Verdict::Monitor { category });
        }
        Some(Verdict::Block { category })
    }

    /// Audit only for `group`: the whole box or this group.
    pub fn audit_for(&self, group: &Group) -> bool {
        self.audit || group.audit
    }

    /// The action for a blocked `category` in `group`: what it is set to (Block when not set). Security
    /// categories always block. In Audit only a warning is not shown either: it says Block, and the caller
    /// only logs it (see `audits`). Monitor stays Monitor.
    pub fn act_for(&self, group: &Group, category: &str) -> Act {
        if HARD.contains(&category) || category == "allow-only" || category == "captive" {
            return Act::Block;
        }
        match group.actions.get(category).copied() {
            Some(Act::Monitor) => Act::Monitor,
            Some(Act::Warn) if !self.audit_for(group) => Act::Warn,
            _ => Act::Block,
        }
    }

    /// Whether a block in `group` is only logged ("would block"): Audit only, for the box or the group.
    pub fn audits(&self, group: &Group, category: &str) -> bool {
        category != "captive" && self.audit_for(group)
    }

    /// `decide`, then the category's action for this client: Block, Warn (or Passed when they chose to
    /// continue), or Monitor.
    pub fn decide_for(&self, group: &Group, client: IpAddr, name: &str) -> Verdict {
        let v = match self.decide(group, name) {
            Verdict::Allow => match self.limits.over(client, self.lists.lookup(name)) {
                Some(category) => Verdict::Block { category },
                None => Verdict::Allow,
            },
            v => v,
        };
        match v {
            Verdict::Block { category } => match self.act_for(group, &category) {
                Act::Block => Verdict::Block { category },
                Act::Monitor => Verdict::Monitor { category },
                Act::Warn if self.passes.has(client, name) => Verdict::Passed { category },
                Act::Warn => Verdict::Warn { category },
            },
            v => v,
        }
    }

    pub fn decide(&self, group: &Group, name: &str) -> Verdict {
        if group.captive && is_captive_probe(name) {
            return Verdict::Block {
                category: "captive".into(),
            };
        }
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
        // apps: a blocked app's names; a protected app's names are never caught by a category list
        if let Some(app) = self.apps.by_name(name) {
            let key = format!("app:{app}");
            if group.block.contains(&key) && !group.app_except.name(app, name) {
                return Verdict::Block { category: key };
            }
            if self.apps.is_protected(app) {
                return Verdict::Allow;
            }
        }
        match self.lists.lookup(name) {
            Some(cat) if group.block.contains(cat) => Verdict::Block {
                category: cat.to_string(),
            },
            _ if group.allow_only && !is_local_name(name) => Verdict::Block {
                category: "allow-only".into(),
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
    fn a_used_up_limit_blocks_but_the_allow_list_wins() {
        let mut p = policy();
        p.lists.add_domain("games", "game.example");
        p.lists.add_domain("gambling", "casino2.example");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("limits.json");
        std::fs::write(&f, r#"{"10.1.9.7": ["games"], "10.1.9.8": ["*"]}"#).unwrap();
        p.limits.load(&f);
        let a: IpAddr = "10.1.9.7".parse().unwrap();
        let b: IpAddr = "10.1.9.8".parse().unwrap();
        let g = p.group_for(a).unwrap();
        let cat = |v: Verdict| match v {
            Verdict::Block { category } => Some(category),
            _ => None,
        };
        assert_eq!(
            cat(p.decide_for(g, a, "game.example")).as_deref(),
            Some("limit:games")
        );
        assert_eq!(cat(p.decide_for(g, a, "fine.example")), None);
        assert_eq!(
            cat(p.decide_for(g, b, "fine.example")).as_deref(),
            Some("limit:all")
        );
        // a category the group blocks anyway keeps its own name; the allow list still wins
        assert_eq!(
            cat(p.decide_for(g, b, "casino2.example")).as_deref(),
            Some("gambling")
        );
        assert!(matches!(
            p.decide_for(g, b, "school-casino-lesson.example"),
            Verdict::AllowListed
        ));
        // the Why? steps say which blocked category the Always allow entry overrides
        let st = &p.explain(b, "school-casino-lesson.example")["steps"][0];
        assert_eq!(
            (st["step"].as_str(), st["overrides"].as_str()),
            (Some("allow"), Some("gambling"))
        );
        assert!(p.explain(b, "casino2.example")["steps"][0]["overrides"].is_null());
        for (ip, name) in [
            (a, "game.example"),
            (b, "fine.example"),
            (a, "fine.example"),
        ] {
            let e = p.explain(ip, name);
            assert_eq!(
                e["category"].as_str(),
                cat(p.decide_for(g, ip, name)).as_deref(),
                "{ip} {name}"
            );
        }
        assert_eq!(
            p.explain(a, "game.example")["steps"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["step"],
            "limit"
        );
    }

    #[test]
    fn a_category_can_have_its_own_action() {
        let cfg = CFG.replace(
            "safe_search = true\n",
            "safe_search = true\n        category_actions = [\"gambling=warn\", \"games=monitor\", \"malware=monitor\"]\n        block_categories = [\"malware\", \"gambling\", \"games\", \"adult\"]\n",
        );
        let cfg = cfg.replacen("block_categories = [\"malware\", \"gambling\"]\n", "", 1);
        let build = |extra: &str| {
            let c = Config::parse(&format!("{extra}\n{cfg}")).unwrap();
            let mut p = c.build(&mut |_| {});
            p.lists.add_domain("gambling", "casino.example");
            p.lists.add_domain("games", "game.example");
            p.lists.add_domain("adult", "adult.example");
            p.lists.add_domain("malware", "evil.example");
            p
        };
        let me: IpAddr = "10.1.9.7".parse().unwrap();
        let kind = |p: &Policy, n: &str| {
            let g = p.group_for(me).unwrap();
            let v = match p.decide_for(g, me, n) {
                Verdict::Block { category } if p.audits(g, &category) => "audit",
                Verdict::Block { .. } => "block",
                Verdict::Warn { .. } => "warn",
                Verdict::Monitor { .. } => "monitor",
                Verdict::Passed { .. } => "passed",
                _ => "allow",
            };
            let e = p.explain(me, n);
            let ev = if e["audited"] == true {
                "audit"
            } else {
                e["verdict"].as_str().unwrap()
            };
            assert_eq!(ev, v, "explain disagrees for {n}: {e}");
            v
        };
        // block mode: the categories' own actions; security categories always block
        let p = build("");
        assert_eq!(kind(&p, "casino.example"), "warn");
        assert_eq!(kind(&p, "game.example"), "monitor");
        assert_eq!(kind(&p, "adult.example"), "block");
        assert_eq!(kind(&p, "evil.example"), "block");
        // (older settings files with the old switches still load)
        let p = build("warn = true\naudit_overrides = true");
        assert_eq!(kind(&p, "adult.example"), "block");
        assert_eq!(kind(&p, "casino.example"), "warn");
        // audit only, for the box: blocks and warnings are only logged, Monitor stays, security too
        let p = build("audit = true");
        assert_eq!(kind(&p, "casino.example"), "audit");
        assert_eq!(kind(&p, "adult.example"), "audit");
        assert_eq!(kind(&p, "evil.example"), "audit");
        assert_eq!(kind(&p, "game.example"), "monitor");
        // ... or for one group
        let mut p = build("");
        for g in &mut p.groups {
            g.audit = true;
        }
        assert_eq!(kind(&p, "casino.example"), "audit");
        assert_eq!(kind(&p, "adult.example"), "audit");
        assert_eq!(kind(&p, "game.example"), "monitor");
    }

    #[test]
    fn explain_every_group() {
        let c = Config::parse(
            r#"
            block_ipv4 = "192.0.2.10"
            [[group]]
            name = "Staff"
            subnets = ["10.0.0.0/8"]
            block_categories = ["malware", "games"]
            category_actions = ["games=warn"]
            [[group]]
            name = "Guests"
            subnets = ["192.168.0.0/16"]
            block_categories = ["malware"]
            allow = ["play.example"]
        "#,
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("games", "play.example");
        let r = p.explain_all("www.play.example.");
        assert_eq!(r["name"], "www.play.example");
        let gs = r["groups"].as_array().unwrap();
        assert_eq!(gs.len(), 2);
        assert_eq!(gs[0]["group"], "Staff");
        assert_eq!(gs[0]["verdict"], "warn");
        assert_eq!(gs[0]["category"], "games");
        assert_eq!(gs[1]["group"], "Guests");
        assert_eq!(gs[1]["verdict"], "allowlisted");
    }

    #[test]
    fn captive_probes_on_a_sign_in_network() {
        let c = Config::parse(
            r#"
            block_ipv4 = "192.0.2.10"
            audit = true
            [[group]]
            name = "Staff"
            subnets = ["10.1.0.0/16"]
            [[group]]
            name = "Guests"
            subnets = ["0.0.0.0/0"]
            captive = true
        "#,
        )
        .unwrap();
        let p = c.build(&mut |_| {});
        let guest: IpAddr = "10.9.0.5".parse().unwrap();
        let staff: IpAddr = "10.1.0.5".parse().unwrap();
        let captive = Verdict::Block {
            category: "captive".into(),
        };
        let g = p.group_for(guest).unwrap();
        for n in [
            "captive.apple.com.",
            "connectivitycheck.gstatic.com",
            "WWW.MSFTCONNECTTEST.COM",
        ] {
            assert_eq!(p.decide_for(g, guest, n), captive, "{n}");
        }
        // exact names only, and even in Audit only (it is not a block, the sign-in needs it)
        assert_eq!(p.decide_for(g, guest, "apple.com"), Verdict::Allow);
        assert_eq!(
            p.decide_for(g, guest, "x.captive.apple.com"),
            Verdict::Allow
        );
        assert!(!p.audits(g, "captive"));
        assert!(p.audits(g, "games"));
        assert_eq!(p.explain(guest, "captive.apple.com")["category"], "captive");
        // a group that is not a sign-in network: the checks resolve as usual
        let s = p.group_for(staff).unwrap();
        assert_eq!(p.decide_for(s, staff, "captive.apple.com"), Verdict::Allow);
    }

    #[test]
    fn allow_list_only() {
        let c = Config::parse(
            r#"
            block_ipv4 = "192.0.2.10"
            [[group]]
            name = "Exams"
            subnets = ["0.0.0.0/0"]
            block_categories = ["malware"]
            allow = ["exam.example"]
            allow_only = true
        "#,
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("malware", "evil.example");
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let g = p.group_for(ip).unwrap();
        assert_eq!(
            p.decide_for(g, ip, "www.exam.example"),
            Verdict::AllowListed
        );
        let other = Verdict::Block {
            category: "allow-only".into(),
        };
        assert_eq!(p.decide_for(g, ip, "news.example"), other);
        assert_eq!(
            p.decide_for(g, ip, "evil.example"),
            Verdict::Block {
                category: "malware".into()
            }
        );
        for local in [
            "dc01",
            "dc01.corp.local",
            "5.0.0.10.in-addr.arpa",
            "files.intranet",
        ] {
            assert_eq!(p.decide_for(g, ip, local), Verdict::Allow, "{local}");
        }
        let e = p.explain(ip, "news.example");
        assert_eq!(e["verdict"], "block");
        assert_eq!(e["category"], "allow-only");
        assert_eq!(
            e["steps"].as_array().unwrap().last().unwrap()["step"],
            "allow_only"
        );
        // set to Warn it still blocks: there is nothing to continue to
        let mut p = c.build(&mut |_| {});
        for g in &mut p.groups {
            g.actions.insert("allow-only".into(), Act::Warn);
        }
        let g = p.group_for(ip).unwrap();
        assert_eq!(p.decide_for(g, ip, "news.example"), other);
    }

    #[test]
    fn explain_agrees_with_decide() {
        let p = policy();
        for (ip, name) in [
            ("10.1.9.7", "casino.example"),
            ("10.1.9.7", "www.casino.example"),
            ("10.1.9.7", "school-casino-lesson.example"),
            ("10.1.9.7", "distraction.example"),
            ("10.1.9.7", "evil.example"),
            ("10.1.5.7", "casino.example"),
            ("10.1.5.7", "fine.example"),
            ("192.168.1.2", "evil.example"),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            let e = p.explain(ip, name);
            let g = p.group_for(ip).unwrap();
            assert_eq!(e["group"], g.name.as_str(), "{ip} {name}");
            let (v, cat) = match p.decide_for(g, ip, name) {
                Verdict::Allow => ("allow", None),
                Verdict::AllowListed => ("allowlisted", None),
                Verdict::Block { category } => ("block", Some(category)),
                Verdict::Warn { category } => ("warn", Some(category)),
                Verdict::Passed { category } => ("passed", Some(category)),
                Verdict::Monitor { category } => ("monitor", Some(category)),
            };
            assert_eq!(e["verdict"], v, "{ip} {name}");
            assert_eq!(e["category"].as_str(), cat.as_deref(), "{ip} {name}");
        }
        let e = p.explain("10.1.9.7".parse().unwrap(), "www.casino.example");
        let last = e["steps"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(last["entry"], "casino.example");
        assert_eq!(last["category"], "gambling");
        assert_eq!(e["subnets"][0]["subnet"], "10.1.0.0/16");
        assert_eq!(e["subnets"][1]["group"], "Default");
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
    fn member_groups_do_not_match_by_address() {
        // "Kiosks" covers the whole network but is chosen by device name: on its own it takes nobody
        let c = Config::parse(&format!(
            "{CFG}\n[[group]]\nname = \"Kiosks\"\nsubnets = [\"0.0.0.0/0\", \"::/0\"]\ndevice_names = [\"KIOSK-*\"]\n\
             [[group]]\nname = \"Engineers\"\nsubnets = [\"10.1.5.7/32\"]\nad_groups = [\"Mech\"]"
        ))
        .unwrap();
        let p = c.build(&mut |_| {});
        assert_eq!(
            p.group_for("192.168.1.2".parse().unwrap()).unwrap().name,
            "Default"
        );
        assert_eq!(
            p.group_for("10.1.5.7".parse().unwrap()).unwrap().name,
            "Staff"
        );
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("assign.json");
        std::fs::write(&f, r#"{"192.168.1.2": "Kiosks"}"#).unwrap();
        p.assign.load(&f);
        assert_eq!(
            p.group_for("192.168.1.2".parse().unwrap()).unwrap().name,
            "Kiosks"
        );
    }

    #[test]
    fn ad_group_assignment_wins_over_subnets() {
        let p = policy();
        let ip: IpAddr = "192.168.1.2".parse().unwrap();
        assert_eq!(p.group_for(ip).unwrap().name, "Default");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("assign.json");
        std::fs::write(
            &f,
            r#"{"192.168.1.2": "Students", "bad": "Staff", "10.9.9.9": "Nope"}"#,
        )
        .unwrap();
        p.assign.load(&f);
        assert_eq!(p.group_for(ip).unwrap().name, "Students");
        // an unknown group name falls back to the subnets
        assert_eq!(
            p.group_for("10.9.9.9".parse().unwrap()).unwrap().name,
            "Default"
        );
        std::fs::write(&f, "not json").unwrap();
        p.assign.load(&f);
        assert_eq!(p.group_for(ip).unwrap().name, "Default");
        // a group may have AD groups and no subnets
        assert!(
            Config::parse("[[group]]\nname = \"A\"\nsubnets = []\nad_groups = [\"Staff\"]").is_ok()
        );
        assert!(Config::parse("[[group]]\nname = \"A\"\nsubnets = []").is_err());
        // ...or device names only
        assert!(
            Config::parse("[[group]]\nname = \"A\"\nsubnets = []\ndevice_names = [\"KIOSK-*\"]")
                .is_ok()
        );
        // a group for nobody (shared from another site) is fine next to one that applies to someone
        assert!(
            Config::parse("[[group]]\nname = \"A\"\nsubnets = [\"0.0.0.0/0\"]\n[[group]]\nname = \"B\"\nsubnets = []")
                .is_ok()
        );
    }

    #[test]
    fn redirects_to_another_site() {
        assert_eq!(
            location_host("https://www.FanDuel.com/x?y"),
            Some("www.fanduel.com".into())
        );
        assert_eq!(
            location_host("//cdn.example.org"),
            Some("cdn.example.org".into())
        );
        assert_eq!(location_host("http://u:p@[2001:db8::1]:8080/"), None); // (an address: no dot)
        assert_eq!(
            location_host("http://a.example:8080/"),
            Some("a.example".into())
        );
        assert_eq!(location_host("/login"), None);
        assert_eq!(location_host("javascript://x.com"), None);
        let r = Redirects::default();
        let me: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        r.note(me, "www.poker.example", "https://www.cards.example/");
        r.note(me, "poker.example", "https://www.poker.example/"); // same site: not a redirect elsewhere
        assert_eq!(
            r.came_from(me, "cards.example"),
            Some("www.poker.example".into())
        );
        assert_eq!(
            r.came_from(me, "www.cards.example."),
            Some("www.poker.example".into())
        );
        assert_eq!(r.came_from(other, "cards.example"), None);
        assert_eq!(
            r.targets("poker.example"),
            vec!["cards.example".to_string()]
        );
        assert!(r.targets("cards.example").is_empty());
        // a flood of made-up redirects stays within the cap and keeps what was there
        for i in 0..REDIRECTS_MAX + 500 {
            r.note(
                me,
                &format!("r{i}.example"),
                &format!("https://t{i}.example/"),
            );
        }
        let m = r.0.lock().unwrap();
        assert!(m.recent.len() <= REDIRECTS_MAX && m.seen.len() <= REDIRECTS_MAX);
        drop(m);
        assert_eq!(
            r.targets("poker.example"),
            vec!["cards.example".to_string()]
        );
        // what a site's pages needed that was blocked
        r.note_part("www.shop.example", "cdn.shop.example", true); // its own part: not listed
        r.note_part("www.shop.example", "pay.cards.example", true);
        r.note_part("shop.example", "PAY.cards.example.", false);
        r.note_part("www.shop.example", "fonts.other.example", false);
        let p = r.parts("shop.example");
        assert_eq!(p.len(), 2);
        let pay = p.iter().find(|x| x.0 == "pay.cards.example").unwrap();
        assert_eq!((pay.2, pay.3), (2, 1));
        let fonts = p.iter().find(|x| x.0 == "fonts.other.example").unwrap();
        assert_eq!((fonts.2, fonts.3), (1, 0));
        assert!(r.parts("cards.example").is_empty());
        for i in 0..REDIRECTS_MAX + 500 {
            r.note_part(&format!("s{i}.example"), "x.other.example", true);
        }
        assert!(r.0.lock().unwrap().parts.len() <= REDIRECTS_MAX);
        assert_eq!(r.parts("www.shop.example").len(), 2);
    }

    #[test]
    fn warn_and_continue() {
        let mut p = policy();
        for g in &mut p.groups {
            for c in ["gambling", "malware", "deny-list"] {
                g.actions.insert(c.into(), Act::Warn);
            }
        }
        let me: IpAddr = "10.1.9.7".parse().unwrap();
        let other: IpAddr = "10.1.9.8".parse().unwrap();
        let students = p.group_for(me).unwrap();
        let warn = |c: &str| Verdict::Warn { category: c.into() };
        assert_eq!(
            p.decide_for(students, me, "www.casino.example"),
            warn("gambling")
        );
        // security and the Always block list stay blocked
        assert_eq!(
            p.decide_for(students, me, "evil.example"),
            Verdict::Block {
                category: "malware".into()
            }
        );
        assert_eq!(
            p.decide_for(students, me, "distraction.example"),
            Verdict::Block {
                category: "deny-list".into()
            }
        );
        p.passes.grant(me, "www.casino.example", 60);
        let passed = Verdict::Passed {
            category: "gambling".into(),
        };
        assert_eq!(p.decide_for(students, me, "www.casino.example."), passed);
        assert_eq!(p.decide_for(students, me, "cdn.casino.example"), passed);
        assert_eq!(
            p.decide_for(students, other, "www.casino.example"),
            warn("gambling")
        );
        p.passes.grant(other, "casino.example", 0); // expired at once
        assert_eq!(
            p.decide_for(students, other, "casino.example"),
            warn("gambling")
        );
        assert_eq!(base_domain("a.b.example.co.uk."), "example.co.uk");
        assert_eq!(base_domain("www.casino.example"), "casino.example");
        assert_eq!(base_domain("localhost"), "localhost");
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
    fn path_entries() {
        let c = Config::parse(
            "[[group]]\nname = \"S\"\nsubnets = [\"0.0.0.0/0\"]\nblock_categories = [\"games\"]\n\
             deny = [\"video.example/Shorts\", \"plain.example\"]\nallow = [\"games.example/maths\"]",
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("games", "games.example");
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let g = p.group_for(ip).unwrap();
        let block = |c: &str| Verdict::Block { category: c.into() };
        assert_eq!(
            p.decide_url(g, ip, "www.video.example", "/shorts/abc"),
            block("deny-list")
        );
        assert_eq!(
            p.decide_url(g, ip, "video.example", "/watch?v=1"),
            Verdict::Allow
        );
        assert_eq!(p.decide(g, "video.example"), Verdict::Allow); // the name alone is not blocked
        assert_eq!(
            p.decide_url(g, ip, "games.example", "/maths/fractions"),
            Verdict::AllowListed
        );
        assert_eq!(
            p.decide_url(g, ip, "games.example", "/arcade"),
            block("games")
        );
        assert_eq!(
            p.decide_url(g, ip, "plain.example", "/x"),
            block("deny-list")
        );
        assert_eq!(path_rule("example.com"), None);
        assert_eq!(
            path_rule("Example.com/A/b"),
            Some(("example.com".into(), "/a/b".into()))
        );
        assert_eq!(path_rule("bad host/x"), None);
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

    #[test]
    fn downloads() {
        use crate::downloads::{Kind, Trusted};
        let c = Config::parse(
            "[[group]]\nname = \"Staff\"\nsubnets = [\"0.0.0.0/0\"]\n\
             block_categories = [\"dl:programs\", \"dl:encrypted\"]\nallow = [\"tools.example.org\"]",
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.trusted_downloads = Trusted::from_json(
            r#"{"trusted": [{"names": ["download.example.com"]}]}"#,
            r#"{}"#,
        );
        let g = &p.groups[0];
        let ip: IpAddr = "192.0.2.5".parse().unwrap();
        assert!(Policy::checks_downloads(g));
        assert!(matches!(
            p.decide_download(g, ip, "files.example.net", Kind::Programs),
            Some(Verdict::Block { category }) if category == "dl:programs"
        ));
        assert!(
            p.decide_download(g, ip, "files.example.net", Kind::DiskImages)
                .is_none()
        );
        assert!(
            p.decide_download(g, ip, "a.download.example.com", Kind::Programs)
                .is_none()
        );
        assert!(
            p.decide_download(g, ip, "tools.example.org", Kind::Encrypted)
                .is_none()
        );
        // no download rule: nothing is looked at
        assert!(!Policy::checks_downloads(&policy().groups[0])); // a download type set to Monitor goes through and is logged; set to Warn it is still blocked
        let c = Config::parse(
            "[[group]]\nname = \"Staff\"\nsubnets = [\"0.0.0.0/0\"]\n\
             block_categories = [\"dl:programs\", \"dl:scripts\"]\n\
             category_actions = [\"dl:programs=monitor\", \"dl:scripts=warn\"]",
        )
        .unwrap();
        let p = c.build(&mut |_| {});
        let g = &p.groups[0];
        assert!(matches!(
            p.decide_download(g, ip, "files.example.net", Kind::Programs),
            Some(Verdict::Monitor { .. })
        ));
        assert!(matches!(
            p.decide_download(g, ip, "files.example.net", Kind::Scripts),
            Some(Verdict::Block { .. })
        ));
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::*;

    #[test]
    fn group_schedules_parse_and_bad_ones_are_refused() {
        let ok = r#"
            [[group]]
            name = "Students"
            subnets = ["10.1.0.0/16"]
            block_categories = ["games"]
            [[group.schedule]]
            name = "Lunch"
            days = ["mon", "tue", "wed", "thu", "fri"]
            from = "12:00"
            to = "13:00"
            allow_categories = ["games"]
        "#;
        let p = Config::parse(ok).unwrap().build(&mut |_| {});
        assert_eq!(p.groups[0].block.schedules.len(), 1);
        assert!(p.groups[0].block.contains_at("games", 9 * 60));
        assert!(!p.groups[0].block.contains_at("games", 12 * 60 + 30));
        let bad = ok.replace("12:00", "noon");
        let e = Config::parse(&bad).unwrap_err();
        assert!(e.contains("Students") && e.contains("Lunch"), "{e}");
    }

    #[test]
    fn group_limits_parse_and_bad_ones_are_refused() {
        let ok = r#"
            [[group]]
            name = "Students"
            subnets = ["10.1.0.0/16"]
            [[group.limit]]
            name = "Games"
            categories = ["games"]
            minutes = 60
            [[group.limit]]
            name = "Data"
            categories = []
            mb = 500
        "#;
        assert!(Config::parse(ok).is_ok());
        let e = Config::parse(&ok.replace("minutes = 60", "minutes = 0")).unwrap_err();
        assert!(e.contains("Students") && e.contains("Games"), "{e}");
        assert!(Config::parse(&ok.replace("mb = 500", "")).is_err());
    }
}
