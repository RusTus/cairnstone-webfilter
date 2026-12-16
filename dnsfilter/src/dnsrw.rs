//! Rewrite one DNS response on its way to a client.
//!
//! - Blocked name (the name asked for, or any CNAME it leads to): answer with the block page address.
//! - SafeSearch: Google / Bing / YouTube / DuckDuckGo answered with their safe-search addresses.
//! - ECH: strip the Encrypted Client Hello key from HTTPS/SVCB answers, so browsers send a visible site
//!   name the filter can check.
//! - Audit only (`audit = true`): nothing is blocked or forced to SafeSearch; would-be blocks are logged.
//! - Anything else: untouched (the original bytes go through).

use crate::policy::{Policy, Verdict};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::svcb::SvcParamKey;
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// The real addresses behind names this filter answered with the block page's address: after Continue, the
/// filter itself must reach the real site, and its own lookups (through the network's DNS servers, whose answers
/// may have been rewritten here too) can only give it the block page's address. Kept for a while, bounded.
/// name -> (addresses, kept until)
type RealAddrs = HashMap<String, (Vec<IpAddr>, u64)>;
static REAL: LazyLock<Mutex<RealAddrs>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const REAL_SECS: u64 = 600;
const REAL_MAX: usize = 4096;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn real_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Remember `ips` as the real addresses of `name` (added to what is known, never the block page's address).
pub(crate) fn remember_real(name: &str, ips: &[IpAddr]) {
    if ips.is_empty() {
        return;
    }
    let Ok(mut m) = REAL.lock() else { return };
    let t = now_secs();
    if m.len() >= REAL_MAX {
        m.retain(|_, (_, until)| *until > t);
        if m.len() >= REAL_MAX {
            // still full: drop the ones that run out soonest
            let mut v: Vec<(String, u64)> = m.iter().map(|(k, (_, u))| (k.clone(), *u)).collect();
            v.sort_by_key(|(_, u)| *u);
            for (k, _) in v.into_iter().take(REAL_MAX / 8) {
                m.remove(&k);
            }
        }
    }
    let e = m.entry(real_key(name)).or_insert_with(|| (Vec::new(), 0));
    for ip in ips {
        if !e.0.contains(ip) {
            e.0.push(*ip);
        }
    }
    e.0.truncate(16);
    e.1 = t + REAL_SECS;
}

/// The real addresses of `name` seen in answers this filter rewrote in the last few minutes.
pub(crate) fn real_addrs(name: &str) -> Vec<IpAddr> {
    let Ok(m) = REAL.lock() else {
        return Vec::new();
    };
    match m.get(&real_key(name)) {
        Some((ips, until)) if *until > now_secs() => ips.clone(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Pass,
    Block {
        category: String,
    },
    /// Audit only: would have been blocked; the answer goes through unchanged.
    Audit {
        category: String,
    },
    /// Warn mode: answered with the warning page (same address as the block page, short TTL).
    Warn {
        category: String,
    },
    /// Warn mode: the person chose to continue; passed unchanged.
    Passed {
        category: String,
    },
    /// A category set to Monitor: passed unchanged, logged as monitored.
    Monitor {
        category: String,
    },
    SafeSearch,
    EchStripped,
    /// A vendor "is DNS filtered here?" check answered "yes" (NXDOMAIN), so the device keeps using this DNS.
    Canary,
    /// Passing through (another site, the don't-filter list): logged, never changed. `group` holds the label.
    Through,
}

/// Names that browsers and phones look up to decide whether to bypass local DNS. The vendors document that
/// an NXDOMAIN answer means "this network filters DNS - don't bypass it":
/// Firefox DNS-over-HTTPS (use-application-dns.net), Apple iCloud Private Relay (mask*.icloud.com).
pub const CANARIES: &[&str] = &[
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
];

#[derive(Debug)]
pub struct Outcome {
    pub qname: String,
    pub qtype: String,
    pub group: String,
    pub action: Action,
    /// Addresses / names in the (original) answer, for the activity log.
    pub answers: Vec<String>,
    /// New response bytes, when the response was changed.
    pub rewritten: Option<Vec<u8>>,
}

/// SafeSearch target addresses, kept fresh by a background resolver.
#[derive(Default, Debug, Clone)]
pub struct SafeTargets(pub HashMap<String, Vec<IpAddr>>);

/// The safe-search host a name must be answered with, if any.
pub fn safe_search_target(name: &str) -> Option<&'static str> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    match n.as_str() {
        "www.bing.com" => return Some("strict.bing.com"),
        "duckduckgo.com"
        | "www.duckduckgo.com"
        | "start.duckduckgo.com"
        | "html.duckduckgo.com" => {
            return Some("safe.duckduckgo.com");
        }
        "www.youtube.com"
        | "m.youtube.com"
        | "youtubei.googleapis.com"
        | "youtube.googleapis.com"
        | "www.youtube-nocookie.com" => return Some("restrict.youtube.com"),
        _ => {}
    }
    // Google: google.com and www.google.<country> (e.g. www.google.co.uk, www.google.de)
    if n == "google.com" {
        return Some("forcesafesearch.google.com");
    }
    if let Some(tld) = n.strip_prefix("www.google.") {
        let labels: Vec<&str> = tld.split('.').collect();
        let ok = match labels.as_slice() {
            [a] => a.len() >= 2 && a.len() <= 3,
            [a, b] => matches!(*a, "co" | "com") && b.len() == 2,
            _ => false,
        };
        if ok {
            return Some("forcesafesearch.google.com");
        }
    }
    None
}

pub const SAFE_TARGETS: [&str; 4] = [
    "forcesafesearch.google.com",
    "strict.bing.com",
    "restrict.youtube.com",
    "safe.duckduckgo.com",
];

fn name_str(n: &Name) -> String {
    let s = n.to_ascii();
    s.trim_end_matches('.').to_ascii_lowercase()
}

fn answer_summary(msg: &Message) -> Vec<String> {
    msg.answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(a.0.to_string()),
            RData::AAAA(a) => Some(a.0.to_string()),
            RData::CNAME(c) => Some(format!("cname:{}", name_str(&c.0))),
            _ => None,
        })
        .collect()
}

fn reset_sections(msg: &mut Message) {
    msg.answers.clear();
    msg.authorities.clear();
    msg.additionals.clear();
    msg.signature = None;
    msg.metadata.authentic_data = false;
    msg.metadata.truncation = false;
}

/// Process one DNS message going to `client`. None: not a DNS response we handle (passes unchanged).
#[cfg(test)]
pub fn process(
    payload: &[u8],
    client: IpAddr,
    policy: &Policy,
    safe: &SafeTargets,
) -> Option<Outcome> {
    process_inline(payload, client, policy, safe, false)
}

/// As `process`. `warn_inline`: inspection on the bridge is running and this answer crosses the bridge, so a
/// warned name keeps its real address: the warning page shows inside the connection to the real site (for
/// inspected devices), and Continue lets the next connection straight through, with no DNS to wait for or undo.
/// That holds whoever asked (a device, or a DNS server such as a domain controller asking for many). Blocked names
/// are still answered with the block page's address.
pub fn process_inline(
    payload: &[u8],
    client: IpAddr,
    policy: &Policy,
    safe: &SafeTargets,
    warn_inline: bool,
) -> Option<Outcome> {
    let msg = Message::from_vec(payload).ok()?;
    if msg.metadata.message_type != MessageType::Response || msg.metadata.op_code != OpCode::Query {
        return None;
    }
    let [q] = msg.queries.as_slice() else {
        return None;
    };
    if q.query_class != DNSClass::IN {
        return None;
    }
    let qname = name_str(&q.name);
    let qtype = q.query_type;
    if let Some(label) = policy.through_for(client) {
        return Some(Outcome {
            qname,
            qtype: qtype.to_string(),
            group: label.to_string(),
            action: Action::Through,
            answers: answer_summary(&msg),
            rewritten: None,
        });
    }
    let group = policy.group_for(client)?;
    let mut out = Outcome {
        qname: qname.clone(),
        qtype: qtype.to_string(),
        group: group.name.clone(),
        action: Action::Pass,
        answers: answer_summary(&msg),
        rewritten: None,
    };

    // 0. Bypass canaries: answer "no such name".
    if group.bypass_canaries && CANARIES.contains(&qname.as_str()) {
        let mut m = msg.clone();
        reset_sections(&mut m);
        m.metadata.response_code = ResponseCode::NXDomain;
        out.action = Action::Canary;
        out.rewritten = m.to_vec().ok();
        return Some(out);
    }

    // 1. Block: the name asked for, or any name in its CNAME chain.
    let mut names = vec![qname.clone()];
    names.extend(msg.answers.iter().filter_map(|r| match &r.data {
        RData::CNAME(c) => Some(name_str(&c.0)),
        _ => None,
    }));
    let verdicts: Vec<Verdict> = names
        .iter()
        .map(|n| policy.decide_for(group, client, n))
        .collect();
    let pick = |want: fn(&Verdict) -> Option<&String>| verdicts.iter().find_map(want).cloned();
    let hard = pick(|v| match v {
        Verdict::Block { category } => Some(category),
        _ => None,
    });
    let warned = pick(|v| match v {
        Verdict::Warn { category } => Some(category),
        _ => None,
    });
    let passed = pick(|v| match v {
        Verdict::Passed { category } => Some(category),
        _ => None,
    });
    let monitored = pick(|v| match v {
        Verdict::Monitor { category } => Some(category),
        _ => None,
    });
    let is_warn = hard.is_none() && warned.is_some();
    let blocked = hard.or(warned);
    // an allow-listed name asked for directly is never blocked through its CNAMEs
    let blocked = match policy.decide(group, &qname) {
        Verdict::AllowListed => None,
        _ => blocked,
    };
    if let Some(category) = &blocked
        && !is_warn
        && policy.audits(group, category)
    {
        out.action = Action::Audit {
            category: category.clone(),
        };
        return Some(out);
    }
    if let Some(category) = blocked {
        let real: Vec<IpAddr> = msg
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                _ => None,
            })
            .filter(|ip| !policy.is_block_page(*ip))
            .collect();
        remember_real(&qname, &real);
        if is_warn && warn_inline {
            out.action = Action::Warn { category };
            return Some(out);
        }
        // a warning is answered briefly, so Continue takes effect soon
        let ttl = if is_warn { 5 } else { policy.block_ttl };
        let mut m = msg.clone();
        reset_sections(&mut m);
        m.metadata.response_code = ResponseCode::NoError;
        match (qtype, policy.block_ipv4, policy.block_ipv6) {
            (RecordType::A, Some(ip), _) => {
                m.answers
                    .push(Record::from_rdata(q.name.clone(), ttl, RData::A(A(ip))));
            }
            (RecordType::AAAA, _, Some(ip)) => {
                m.answers.push(Record::from_rdata(
                    q.name.clone(),
                    ttl,
                    RData::AAAA(AAAA(ip)),
                ));
            }
            (RecordType::A, None, _) => m.metadata.response_code = ResponseCode::NXDomain,
            // AAAA without a v6 block address, HTTPS, MX...: an empty answer (the A query carries the block)
            _ => {}
        }
        out.action = if is_warn {
            Action::Warn { category }
        } else {
            Action::Block { category }
        };
        out.rewritten = m.to_vec().ok();
        return Some(out);
    }
    if let Some(category) = passed {
        out.action = Action::Passed { category };
    } else if let Some(category) = monitored {
        out.action = Action::Monitor { category };
    }

    // 2. SafeSearch
    if group.safe_search
        && !policy.audit_for(group)
        && let Some(target) = safe_search_target(&qname)
    {
        let ips = safe.0.get(target).cloned().unwrap_or_default();
        let want: Vec<IpAddr> = ips
            .into_iter()
            .filter(|ip| match qtype {
                RecordType::A => ip.is_ipv4(),
                RecordType::AAAA => ip.is_ipv6(),
                _ => false,
            })
            .collect();
        let resolved = !safe.0.get(target).map(Vec::is_empty).unwrap_or(true);
        // until the target is resolved, pass the answer (fail open) rather than break search
        if resolved
            && (matches!(qtype, RecordType::A | RecordType::AAAA) || qtype == RecordType::HTTPS)
        {
            let mut m = msg.clone();
            reset_sections(&mut m);
            m.metadata.response_code = ResponseCode::NoError;
            if let Ok(t) = Name::from_ascii(format!("{target}.")) {
                if matches!(qtype, RecordType::A | RecordType::AAAA) {
                    m.answers.push(Record::from_rdata(
                        q.name.clone(),
                        300,
                        RData::CNAME(CNAME(t.clone())),
                    ));
                }
                for ip in want {
                    let rd = match ip {
                        IpAddr::V4(v4) => RData::A(A(v4)),
                        IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
                    };
                    m.answers.push(Record::from_rdata(t.clone(), 300, rd));
                }
            }
            out.action = Action::SafeSearch;
            out.rewritten = m.to_vec().ok();
            return Some(out);
        }
    }

    // 3. Strip ECH keys
    if group.strip_ech {
        let mut m = msg.clone();
        let mut changed = false;
        for r in m.answers.iter_mut() {
            let svcb = match &mut r.data {
                RData::HTTPS(h) => &mut h.0,
                RData::SVCB(s) => s,
                _ => continue,
            };
            let before = svcb.svc_params.len();
            svcb.svc_params
                .retain(|(k, _)| *k != SvcParamKey::EchConfigList);
            changed |= svcb.svc_params.len() != before;
        }
        if changed {
            m.metadata.authentic_data = false;
            out.action = Action::EchStripped;
            out.rewritten = m.to_vec().ok();
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Config;
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::HTTPS;
    use hickory_proto::rr::rdata::svcb::{Alpn, EchConfigList, SVCB, SvcParamValue};

    fn policy() -> Policy {
        let c = Config::parse(
            r#"
            block_ipv4 = "192.0.2.10"
            [[group]]
            name = "All"
            subnets = ["0.0.0.0/0"]
            block_categories = ["malware", "gambling"]
            allow = ["good.example"]
            "#,
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("gambling", "casino.example");
        p.lists.add_domain("malware", "tracker-cname.example");
        p.lists.add_domain("gambling", "good.example");
        p
    }

    fn response(name: &str, qtype: RecordType, answers: Vec<Record>) -> Vec<u8> {
        let mut m = Message::response(0x1234, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.metadata.recursion_available = true;
        let n = Name::from_ascii(name).unwrap();
        m.add_query(Query::query(n, qtype));
        m.answers = answers;
        m.to_vec().unwrap()
    }

    fn a(name: &str, ip: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            300,
            RData::A(A(ip.parse().unwrap())),
        )
    }

    fn client() -> IpAddr {
        "10.0.0.5".parse().unwrap()
    }

    #[test]
    fn allowed_name_passes_untouched() {
        let p = policy();
        let r = response(
            "fine.example.",
            RecordType::A,
            vec![a("fine.example.", "198.51.100.1")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(o.action, Action::Pass);
        assert!(o.rewritten.is_none());
        assert_eq!(o.answers, vec!["198.51.100.1"]);
    }

    #[test]
    fn warn_answers_briefly_then_passes_after_continue() {
        let mut p = policy();
        for g in &mut p.groups {
            g.actions
                .insert("gambling".into(), crate::policy::Act::Warn);
        }
        let r = response(
            "www.casino.example.",
            RecordType::A,
            vec![a("www.casino.example.", "198.51.100.7")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(
            o.action,
            Action::Warn {
                category: "gambling".into()
            }
        );
        let m = Message::from_vec(&o.rewritten.unwrap()).unwrap();
        assert_eq!(m.answers[0].ttl, 5);
        // the real address is kept, for the filter itself to reach the site after Continue
        let real: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(real_addrs("WWW.Casino.example.").contains(&real));
        p.passes.grant(client(), "www.casino.example", 60);
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(
            o.action,
            Action::Passed {
                category: "gambling".into()
            }
        );
        assert!(o.rewritten.is_none());
    }

    #[test]
    fn warned_names_keep_their_address_when_the_bridge_inspects() {
        let mut p = policy();
        for g in &mut p.groups {
            g.actions
                .insert("gambling".into(), crate::policy::Act::Warn);
        }
        let r = response(
            "www.casino.example.",
            RecordType::A,
            vec![a("www.casino.example.", "198.51.100.7")],
        );
        let o = process_inline(&r, client(), &p, &SafeTargets::default(), true).unwrap();
        assert_eq!(
            o.action,
            Action::Warn {
                category: "gambling".into()
            }
        );
        assert!(o.rewritten.is_none(), "the real address goes through");
        // not inspecting on the bridge: the warning page's address, as before
        let o = process_inline(&r, client(), &p, &SafeTargets::default(), false).unwrap();
        assert!(o.rewritten.is_some());
        // blocked names: the block page's address either way
        let p = policy();
        let o = process_inline(&r, client(), &p, &SafeTargets::default(), true).unwrap();
        assert!(matches!(o.action, Action::Block { .. }) && o.rewritten.is_some());
    }

    #[test]
    fn real_addresses_kept_once() {
        remember_real("a.example", &[]);
        assert!(real_addrs("a.example").is_empty());
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        remember_real("b.example.", &[ip, ip]);
        assert_eq!(real_addrs("b.example"), vec![ip]);
        assert!(real_addrs("c.example").is_empty());
    }

    #[test]
    fn audit_only_logs_but_passes_untouched() {
        let mut p = policy();
        p.audit = true;
        let r = response(
            "www.casino.example.",
            RecordType::A,
            vec![a("www.casino.example.", "198.51.100.7")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(
            o.action,
            Action::Audit {
                category: "gambling".into()
            }
        );
        assert!(o.rewritten.is_none());
        // SafeSearch is not forced either
        let mut safe = SafeTargets::default();
        safe.0.insert(
            "forcesafesearch.google.com".into(),
            vec!["192.0.2.99".parse().unwrap()],
        );
        p.groups[0].safe_search = true;
        let r = response(
            "www.google.com.",
            RecordType::A,
            vec![a("www.google.com.", "198.51.100.8")],
        );
        let o = process(&r, client(), &p, &safe).unwrap();
        assert_eq!(o.action, Action::Pass);
    }

    #[test]
    fn blocked_name_gets_block_page_address() {
        let p = policy();
        let r = response(
            "www.casino.example.",
            RecordType::A,
            vec![a("www.casino.example.", "198.51.100.7")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(
            o.action,
            Action::Block {
                category: "gambling".into()
            }
        );
        let m = Message::from_vec(&o.rewritten.unwrap()).unwrap();
        assert_eq!(m.metadata.id, 0x1234);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(
            m.answers[0].data,
            RData::A(A("192.0.2.10".parse().unwrap()))
        );
    }

    #[test]
    fn passing_through_is_logged_never_changed() {
        let mut p = policy();
        p.through = vec![
            ("Sales".into(), "10.0.0.0/16".parse().unwrap()),
            ("Hangar".into(), "10.0.0.0/24".parse().unwrap()),
        ];
        let r = response(
            "www.casino.example.",
            RecordType::A,
            vec![a("www.casino.example.", "198.51.100.7")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(o.action, Action::Through);
        assert_eq!(o.group, "Hangar"); // the most specific subnet
        assert!(o.rewritten.is_none());
        assert!(p.group_for(client()).is_none());
        assert_eq!(
            p.explain(client(), "www.casino.example")["through"],
            "Hangar"
        );
        // another address is still filtered
        let o = process(&r, "10.1.0.5".parse().unwrap(), &p, &SafeTargets::default()).unwrap();
        assert!(matches!(o.action, Action::Block { .. }));
    }

    #[test]
    fn bypass_canaries_get_nxdomain() {
        let p = policy();
        for name in ["use-application-dns.net.", "mask.icloud.com."] {
            let r = response(name, RecordType::A, vec![]);
            let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
            assert_eq!(o.action, Action::Canary);
            let m = Message::from_vec(&o.rewritten.unwrap()).unwrap();
            assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
            assert!(m.answers.is_empty());
        }
        let r = response("www.icloud.com.", RecordType::A, vec![]);
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(o.action, Action::Pass);
    }

    #[test]
    fn blocked_aaaa_without_v6_address_is_empty() {
        let p = policy();
        let r = response("casino.example.", RecordType::AAAA, vec![]);
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        let m = Message::from_vec(&o.rewritten.unwrap()).unwrap();
        assert!(m.answers.is_empty());
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    }

    #[test]
    fn blocked_through_cname_chain() {
        let p = policy();
        let cname = Record::from_rdata(
            Name::from_ascii("innocent.example.").unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_ascii("x.tracker-cname.example.").unwrap())),
        );
        let r = response(
            "innocent.example.",
            RecordType::A,
            vec![cname, a("x.tracker-cname.example.", "198.51.100.9")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(
            o.action,
            Action::Block {
                category: "malware".into()
            }
        );
    }

    #[test]
    fn allow_list_beats_category() {
        let p = policy();
        let r = response(
            "good.example.",
            RecordType::A,
            vec![a("good.example.", "198.51.100.3")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(o.action, Action::Pass);
    }

    #[test]
    fn safe_search_rewrites_google() {
        let p = policy();
        let mut safe = SafeTargets::default();
        safe.0.insert(
            "forcesafesearch.google.com".into(),
            vec!["216.239.38.120".parse().unwrap()],
        );
        let r = response(
            "www.google.com.",
            RecordType::A,
            vec![a("www.google.com.", "142.250.1.1")],
        );
        let o = process(&r, client(), &p, &safe).unwrap();
        assert_eq!(o.action, Action::SafeSearch);
        let m = Message::from_vec(&o.rewritten.unwrap()).unwrap();
        assert!(
            matches!(&m.answers[0].data, RData::CNAME(c) if c.0.to_ascii() == "forcesafesearch.google.com.")
        );
        assert_eq!(
            m.answers[1].data,
            RData::A(A("216.239.38.120".parse().unwrap()))
        );
    }

    #[test]
    fn safe_search_not_yet_resolved_passes() {
        let p = policy();
        let r = response(
            "www.google.com.",
            RecordType::A,
            vec![a("www.google.com.", "142.250.1.1")],
        );
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(o.action, Action::Pass);
    }

    #[test]
    fn safe_search_names() {
        assert_eq!(
            safe_search_target("www.google.co.uk."),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(
            safe_search_target("www.google.de"),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(
            safe_search_target("WWW.YOUTUBE.COM"),
            Some("restrict.youtube.com")
        );
        assert_eq!(safe_search_target("www.bing.com"), Some("strict.bing.com"));
        assert_eq!(
            safe_search_target("duckduckgo.com"),
            Some("safe.duckduckgo.com")
        );
        assert_eq!(safe_search_target("mail.google.com"), None);
        assert_eq!(safe_search_target("www.google.evil.example"), None);
    }

    #[test]
    fn ech_is_stripped_other_params_kept() {
        let p = policy();
        let svcb = SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h2".into()])),
                ),
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3, 4])),
                ),
            ],
        );
        let rec = Record::from_rdata(
            Name::from_ascii("site.example.").unwrap(),
            300,
            RData::HTTPS(HTTPS(svcb)),
        );
        let r = response("site.example.", RecordType::HTTPS, vec![rec]);
        let o = process(&r, client(), &p, &SafeTargets::default()).unwrap();
        assert_eq!(o.action, Action::EchStripped);
        let m = Message::from_vec(&o.rewritten.unwrap()).unwrap();
        let RData::HTTPS(h) = &m.answers[0].data else {
            panic!()
        };
        assert_eq!(h.0.svc_params.len(), 1);
        assert_eq!(h.0.svc_params[0].0, SvcParamKey::Alpn);
    }

    #[test]
    fn queries_and_garbage_are_ignored() {
        let p = policy();
        let mut q = Message::query();
        q.add_query(Query::query(
            Name::from_ascii("casino.example.").unwrap(),
            RecordType::A,
        ));
        assert!(process(&q.to_vec().unwrap(), client(), &p, &SafeTargets::default()).is_none());
        assert!(process(b"\x00\x01garbage", client(), &p, &SafeTargets::default()).is_none());
    }
}
