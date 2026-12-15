//! Connection checks: the first packets of each HTTPS, QUIC and DNS-over-TLS connection from the LAN.
//!
//! HTTPS: the site name (SNI) is read from the TLS ClientHello, which may span several TCP segments, and
//! checked against the client's policy - the same decision as DNS, so a device that skips our DNS (hard-coded
//! resolver, cached answer, its own DNS-over-HTTPS) is still filtered. QUIC is blocked per group so browsers
//! fall back to TCP, where the name is visible. DNS-over-TLS (port 853) is blocked with `block_doh`.

use crate::apps::Proto;
use crate::packet::{TcpSegment, UdpPacket};
use crate::policy::{Policy, Quic, Verdict};
use crate::tls::{self, Hello};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MAX_BUF: usize = 32 * 1024;
const MAX_SEGMENTS: u8 = 8;
const PENDING_TTL: Duration = Duration::from_secs(30);
const DONE_TTL: Duration = Duration::from_secs(120);
/// The same client reaching the same site with the same result is logged once per this period (browsers
/// open several connections at once, and retry blocked ones).
/// Connections being read at once (each holds up to 32 KB): a flood of new connections must not use up the
/// box's memory. Past it, new connections pass without being read (the filter fails open, as on a crash).
const MAX_PENDING: usize = 4096;
/// Small "already decided" tables: past this they are emptied (those connections are only looked at again).
const MAX_DONE: usize = 262_144;
const REPEAT_QUIET: Duration = Duration::from_secs(60);

type Key = (IpAddr, u16, IpAddr, u16);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Accept,
    /// Block the connection; `reset`: also send the client a TCP reset so it fails at once.
    Block {
        reset: bool,
    },
}

/// One line for the connection log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEvent {
    pub client: IpAddr,
    pub server: IpAddr,
    pub port: u16,
    pub proto: &'static str,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ech: bool,
    pub group: String,
    pub action: &'static str,
    pub category: Option<String>,
    /// The app recognised (apps.rs), and how: "name", "greeting" or "port".
    pub app: Option<String>,
    pub how: Option<&'static str>,
}

/// A QUIC connection whose ClientHello is still being put together.
struct QuicPending {
    hello: crate::quic::Assembly,
    packets: u32,
    since: Instant,
}

struct Pending {
    next_seq: u32,
    buf: Vec<u8>,
    segments: u8,
    since: Instant,
}

#[derive(Default)]
pub struct Flows {
    pending: HashMap<Key, Pending>,
    done: HashMap<Key, Instant>,
    quic_pending: HashMap<Key, QuicPending>,
    udp_done: HashMap<Key, (Decision, Instant)>,
    recent: HashMap<(IpAddr, String, &'static str, &'static str), Instant>,
    last_gc: Option<Instant>,
    /// Allowed connections to report usage for when they end (see conntrack.rs).
    pub open: Option<crate::conntrack::OpenFlows>,
}

impl Flows {
    /// A client-to-server TCP segment (port 443 or 853).
    pub fn tcp(
        &mut self,
        seg: &TcpSegment,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        let (d, ev) = self.tcp_check(seg, policy, now);
        (d, self.quiet_repeats(ev, now))
    }

    /// A client-to-server UDP packet to port 443 (QUIC).
    pub fn quic(
        &mut self,
        pkt: &UdpPacket,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        let (d, ev) = self.quic_check(pkt, policy, now);
        (d, self.quiet_repeats(ev, now))
    }

    /// A client-to-server UDP packet to any other port: an app's greeting, or a rough match by port.
    pub fn udp(
        &mut self,
        pkt: &UdpPacket,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        let (d, ev) = self.udp_check(pkt, policy, now);
        (d, self.quiet_repeats(ev, now))
    }

    fn udp_check(
        &mut self,
        pkt: &UdpPacket,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        self.gc(now);
        let key = (pkt.src, pkt.src_port, pkt.dst, pkt.dst_port);
        if let Some((d, _)) = self.udp_done.get(&key) {
            return (d.clone(), None);
        }
        let Some(group) = policy.group_for(pkt.src) else {
            return (Decision::Accept, None);
        };
        let hit = match policy.apps.by_greeting(Proto::Udp, pkt.payload) {
            _ if internal(pkt.dst) => None,
            Some(app) => Some(app_decision(policy, group, app, "greeting", pkt.dst)),
            None => app_by_port(Proto::Udp, pkt.dst_port, pkt.dst, group, policy),
        };
        let (d, ev) = match hit {
            Some((d, note)) => (
                d,
                Some(app_event(
                    pkt.src,
                    pkt.dst,
                    pkt.dst_port,
                    "udp",
                    group,
                    note,
                )),
            ),
            None => (Decision::Accept, None),
        };
        // remember the decision for the rest of this connection's first packets
        self.udp_done.insert(key, (d.clone(), now));
        (d, ev)
    }

    fn quiet_repeats(&mut self, ev: Option<FlowEvent>, now: Instant) -> Option<FlowEvent> {
        let ev = ev?;
        let site = ev.sni.clone().unwrap_or_else(|| ev.server.to_string());
        let key = (ev.client, site, ev.action, ev.proto);
        match self.recent.get(&key) {
            Some(t) if now.duration_since(*t) < REPEAT_QUIET => None,
            _ => {
                self.recent.insert(key, now);
                Some(ev)
            }
        }
    }

    fn tcp_check(
        &mut self,
        seg: &TcpSegment,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        self.gc(now);
        let key = (seg.src, seg.src_port, seg.dst, seg.dst_port);
        let other = seg.dst_port != 443 && seg.dst_port != 853;
        // (a first packet to another port: an app's port match is decided there)
        if (seg.syn && !other)
            || (!seg.syn && seg.payload.is_empty())
            || self.done.contains_key(&key)
        {
            return (Decision::Accept, None);
        }
        // the block page itself: let it through (the DNS log already records why the client is here)
        if policy.is_block_page(seg.dst) {
            self.done.insert(key, now);
            return (Decision::Accept, None);
        }
        let Some(group) = policy.group_for(seg.src) else {
            self.done.insert(key, now);
            return (Decision::Accept, None);
        };
        let event = |sni: Option<String>, alpn, ech, action, category| FlowEvent {
            client: seg.src,
            server: seg.dst,
            port: seg.dst_port,
            proto: if seg.dst_port == 853 { "dot" } else { "tls" },
            app: sni
                .as_deref()
                .and_then(|n| policy.apps.by_name(n))
                .map(str::to_string),
            how: sni
                .as_deref()
                .and_then(|n| policy.apps.by_name(n))
                .map(|_| "name"),
            sni,
            alpn,
            ech,
            group: group.name.clone(),
            action,
            category,
        };
        let other_port = seg.dst_port != 443 && seg.dst_port != 853;
        // a rough app match by port, decided at the first packet (only where the admin turned it on)
        if seg.syn && other_port {
            if internal(seg.dst) {
                return (Decision::Accept, None);
            }
            if let Some((d, note)) = app_by_port(Proto::Tcp, seg.dst_port, seg.dst, group, policy)
                && note.action != "allow"
            {
                self.done.insert(key, now);
                let ev = app_event(seg.src, seg.dst, seg.dst_port, "tcp", group, note);
                return (d, Some(ev));
            }
            return (Decision::Accept, None);
        }
        if seg.dst_port == 853 && group.block_doh {
            self.done.insert(key, now);
            if policy.audit_for(group) {
                let ev = event(None, vec![], false, "audit", Some("doh".into()));
                return (Decision::Accept, Some(ev));
            }
            let ev = event(None, vec![], false, "block", Some("doh".into()));
            return (Decision::Block { reset: true }, Some(ev));
        }

        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            // (at most once a second: under a flood a sweep per packet would cost more than it saves)
            if self
                .last_gc
                .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(1))
            {
                self.last_gc = None;
            }
            self.gc(now);
            if self.pending.len() >= MAX_PENDING {
                return (Decision::Accept, None);
            }
        }
        let p = self.pending.entry(key).or_insert(Pending {
            next_seq: seg.seq,
            buf: Vec::new(),
            segments: 0,
            since: now,
        });
        let off = seg.seq.wrapping_sub(p.next_seq);
        if off != 0 {
            // a retransmission of data we already have (off "negative") passes; a gap means we lost the
            // start - stop looking at this connection
            if off > u32::MAX / 2 {
                return (Decision::Accept, None);
            }
            self.pending.remove(&key);
            self.done.insert(key, now);
            return (Decision::Accept, None);
        }
        p.buf.extend_from_slice(seg.payload);
        p.next_seq = p.next_seq.wrapping_add(seg.payload.len() as u32);
        p.segments += 1;
        let hello = if p.buf.len() > MAX_BUF || p.segments > MAX_SEGMENTS {
            Hello::NotTls
        } else {
            tls::parse(&p.buf)
        };
        match hello {
            Hello::Incomplete => (Decision::Accept, None),
            Hello::NotTls => {
                let first = std::mem::take(&mut p.buf);
                self.pending.remove(&key);
                self.done.insert(key, now);
                // not TLS: a program's own protocol?
                let hit = match policy.apps.by_greeting(Proto::Tcp, &first) {
                    _ if internal(seg.dst) => None,
                    Some(app) => Some(app_decision(policy, group, app, "greeting", seg.dst)),
                    // (a port match the group turned on was decided at the first packet: this is for the log)
                    None if other_port => {
                        app_by_port(Proto::Tcp, seg.dst_port, seg.dst, group, policy)
                    }
                    None => None,
                };
                match hit {
                    Some((d, note)) => {
                        let ev = app_event(seg.src, seg.dst, seg.dst_port, "tcp", group, note);
                        (d, Some(ev))
                    }
                    None => (Decision::Accept, None),
                }
            }
            Hello::Complete(h) => {
                self.pending.remove(&key);
                self.done.insert(key, now);
                let verdict = match &h.sni {
                    Some(name) => policy.decide_for(group, seg.src, name),
                    None => Verdict::Allow,
                };
                // audit only: log what would be blocked, let it through (and count its data like any other)
                let (verdict, note) = match verdict {
                    Verdict::Block { category } if policy.audits(group, &category) => {
                        (Verdict::Allow, Some(("audit", category)))
                    }
                    Verdict::Monitor { category } => (Verdict::Allow, Some(("monitor", category))),
                    // continued past the warning page
                    Verdict::Passed { category } => (Verdict::Allow, Some(("allow", category))),
                    v => (v, None),
                };
                match verdict {
                    Verdict::Block { category } => {
                        let ev = event(h.sni, h.alpn, h.ech, "block", Some(category));
                        (Decision::Block { reset: true }, Some(ev))
                    }
                    // warn mode, not continued yet: the warning page comes through DNS; a connection made
                    // with an older DNS answer is stopped like a block
                    Verdict::Warn { category } => {
                        let ev = event(h.sni, h.alpn, h.ech, "warn", Some(category));
                        (Decision::Block { reset: true }, Some(ev))
                    }
                    _ => {
                        if let (Some(open), Some(sni)) = (&self.open, &h.sni)
                            && let Ok(mut m) = open.lock()
                        {
                            m.insert(
                                key,
                                crate::conntrack::OpenFlow {
                                    sni: sni.clone(),
                                    group: group.name.clone(),
                                    started: now,
                                    proto: 6,
                                },
                            );
                        }
                        let ev = match note {
                            Some((a, c)) => event(h.sni, h.alpn, h.ech, a, Some(c)),
                            None => event(h.sni, h.alpn, h.ech, "allow", None),
                        };
                        (Decision::Accept, Some(ev))
                    }
                }
            }
        }
    }

    /// A client-to-server UDP packet to port 443 (QUIC).
    fn quic_check(
        &mut self,
        pkt: &UdpPacket,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        self.gc(now);
        let Some(group) = policy.group_for(pkt.src) else {
            return (Decision::Accept, None);
        };
        let key = (pkt.src, pkt.src_port, pkt.dst, pkt.dst_port);
        if group.quic == Quic::Allow {
            return self.quic_inspect(key, pkt, group, policy, now);
        }
        // log each blocked QUIC connection once (browsers retry a few packets before falling back)
        let ev = self.done.insert(key, now).is_none().then(|| FlowEvent {
            client: pkt.src,
            server: pkt.dst,
            port: pkt.dst_port,
            proto: "quic",
            sni: None,
            alpn: vec![],
            ech: false,
            group: group.name.clone(),
            action: "block",
            category: Some("quic".into()),
            app: None,
            how: None,
        });
        (Decision::Block { reset: false }, ev)
    }

    /// QUIC allowed: read the site name from the Initial packets and decide like for HTTPS over TCP.
    fn quic_inspect(
        &mut self,
        key: Key,
        pkt: &UdpPacket,
        group: &crate::policy::Group,
        policy: &Policy,
        now: Instant,
    ) -> (Decision, Option<FlowEvent>) {
        if self.done.contains_key(&key) || policy.is_block_page(pkt.dst) {
            return (Decision::Accept, None);
        }
        let Some(pieces) = crate::quic::initial_crypto(pkt.payload) else {
            // not an Initial we can read (later packets, other QUIC versions): stop looking
            if !self.quic_pending.contains_key(&key) {
                self.done.insert(key, now);
            }
            return (Decision::Accept, None);
        };
        if !self.quic_pending.contains_key(&key) && self.quic_pending.len() >= MAX_PENDING {
            // (at most once a second: under a flood a sweep per packet would cost more than it saves)
            if self
                .last_gc
                .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(1))
            {
                self.last_gc = None;
            }
            self.gc(now);
            if self.quic_pending.len() >= MAX_PENDING {
                return (Decision::Accept, None);
            }
        }
        let p = self.quic_pending.entry(key).or_insert(QuicPending {
            hello: Default::default(),
            packets: 0,
            since: now,
        });
        p.packets += 1;
        let h = match p.hello.add(pieces) {
            crate::quic::Progress::More if p.packets < 8 => return (Decision::Accept, None),
            crate::quic::Progress::Done(h) => h,
            _ => {
                self.quic_pending.remove(&key);
                self.done.insert(key, now);
                return (Decision::Accept, None);
            }
        };
        self.quic_pending.remove(&key);
        self.done.insert(key, now);
        let ev = |action, category| FlowEvent {
            client: pkt.src,
            server: pkt.dst,
            port: pkt.dst_port,
            proto: "quic",
            sni: h.sni.clone(),
            alpn: h.alpn.clone(),
            ech: h.ech,
            group: group.name.clone(),
            action,
            category,
            app: h
                .sni
                .as_deref()
                .and_then(|n| policy.apps.by_name(n))
                .map(str::to_string),
            how: h
                .sni
                .as_deref()
                .and_then(|n| policy.apps.by_name(n))
                .map(|_| "name"),
        };
        let verdict = match &h.sni {
            Some(name) => policy.decide_for(group, pkt.src, name),
            None => Verdict::Allow,
        };
        match verdict {
            Verdict::Block { category } if policy.audits(group, &category) => {
                (Decision::Accept, Some(ev("audit", Some(category))))
            }
            Verdict::Monitor { category } => {
                (Decision::Accept, Some(ev("monitor", Some(category))))
            }
            // the browser falls back to HTTPS over TCP, where the warning or block page follows
            Verdict::Block { category } => (
                Decision::Block { reset: false },
                Some(ev("block", Some(category))),
            ),
            Verdict::Warn { category } => (
                Decision::Block { reset: false },
                Some(ev("warn", Some(category))),
            ),
            v => {
                if let (Some(open), Some(sni)) = (&self.open, &h.sni)
                    && let Ok(mut m) = open.lock()
                {
                    m.insert(
                        key,
                        crate::conntrack::OpenFlow {
                            sni: sni.clone(),
                            group: group.name.clone(),
                            started: now,
                            proto: 17,
                        },
                    );
                }
                let cat = match v {
                    Verdict::Passed { category } => Some(category),
                    _ => None,
                };
                (Decision::Accept, Some(ev("allow", cat)))
            }
        }
    }

    fn gc(&mut self, now: Instant) {
        if self
            .last_gc
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(5))
        {
            return;
        }
        self.last_gc = Some(now);
        self.pending
            .retain(|_, p| now.duration_since(p.since) < PENDING_TTL);
        self.done.retain(|_, t| now.duration_since(*t) < DONE_TTL);
        self.udp_done
            .retain(|_, (_, t)| now.duration_since(*t) < DONE_TTL);
        self.quic_pending
            .retain(|_, p| now.duration_since(p.since) < PENDING_TTL);
        self.recent
            .retain(|_, t| now.duration_since(*t) < REPEAT_QUIET);
        if self.done.len() > MAX_DONE {
            self.done.clear();
        }
        if self.udp_done.len() > MAX_DONE {
            self.udp_done.clear();
        }
        if self.recent.len() > MAX_DONE {
            self.recent.clear();
        }
        // connections whose end report never came (missed under load): forget after a day
        if let Some(Ok(mut m)) = self.open.as_ref().map(|o| o.lock()) {
            m.retain(|_, f| now.duration_since(f.started) < Duration::from_secs(86400));
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> (usize, usize) {
        (self.pending.len(), self.done.len())
    }
}

/// What an app rule decided, for the log.
pub struct AppNote {
    action: &'static str,
    category: Option<String>,
    app: String,
    how: &'static str,
}

/// A program recognised by its greeting or its port: blocked when the group blocks the app (greeting) or
/// turned on its port match (port), unless the server belongs to a protected app.
fn app_decision(
    policy: &Policy,
    group: &crate::policy::Group,
    app: &str,
    how: &'static str,
    server: IpAddr,
) -> (Decision, AppNote) {
    let rule = if how == "port" {
        format!("app:{app}:ports")
    } else {
        format!("app:{app}")
    };
    let protected = policy
        .apps
        .protected_ip(server, &policy.protected_ips)
        .is_some_and(|p| p != app);
    // the group's own exception for this app (your IT company's server)
    let excepted = group
        .app_except
        .ip(app, server, &group.name, &policy.except_ips);
    let note = |action, category| AppNote {
        action,
        category,
        app: app.to_string(),
        how,
    };
    if protected || excepted || !group.block.contains(&rule) {
        return (Decision::Accept, note("allow", None));
    }
    // the rule's own action: Monitor lets it through, logged; Warn acts like Block (no page to show)
    // (the port rule follows the app's own choice)
    let key = format!("app:{app}");
    if policy.act_for(group, &key) == crate::policy::Act::Monitor {
        return (Decision::Accept, note("monitor", Some(rule)));
    }
    if policy.audits(group, &key) {
        return (Decision::Accept, note("audit", Some(rule)));
    }
    // warn mode too: a program's own protocol cannot show a warning page
    (Decision::Block { reset: true }, note("block", Some(rule)))
}

/// An address inside an organisation's own networks, never "the internet": private (RFC 1918), shared (RFC 6598,
/// 100.64/10), link-local, loopback and IPv6 unique-local / link-local. A program's connection to one (another
/// site over a site-to-site VPN, a server in the building) is not an app reaching out, so apps are not detected or
/// blocked by greeting or port there.
pub fn internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped()
                    .is_some_and(|v4| internal(IpAddr::V4(v4)))
        }
    }
}

/// The first app listed for this port whose port match the group turned on; otherwise the first app listed
/// (logged, for the "what would this break" preview).
fn app_by_port(
    proto: Proto,
    port: u16,
    server: IpAddr,
    group: &crate::policy::Group,
    policy: &Policy,
) -> Option<(Decision, AppNote)> {
    let mut listed = policy.apps.by_port(proto, port).peekable();
    let first = *listed.peek()?;
    let chosen = listed
        .find(|a| group.block.contains(&format!("app:{a}:ports")))
        .unwrap_or(first);
    Some(app_decision(policy, group, chosen, "port", server))
}

fn app_event(
    client: IpAddr,
    server: IpAddr,
    port: u16,
    proto: &'static str,
    group: &crate::policy::Group,
    n: AppNote,
) -> FlowEvent {
    FlowEvent {
        client,
        server,
        port,
        proto,
        sni: None,
        alpn: vec![],
        ech: false,
        group: group.name.clone(),
        action: n.action,
        category: n.category,
        app: Some(n.app),
        how: Some(n.how),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{self, tests::v4_tcp};
    use crate::policy::Config;
    use crate::tls::tests::hello_record;

    fn policy() -> Policy {
        let c = Config::parse(
            r#"
            [[group]]
            name = "Everyone"
            subnets = ["0.0.0.0/0"]
            block_categories = ["gambling"]
            [[group]]
            name = "Open"
            subnets = ["10.0.9.0/24"]
            block_categories = ["gambling"]
            block_doh = false
            quic = "allow"
            "#,
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("gambling", "casino.example");
        p
    }

    fn seg(client: [u8; 4], port: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        v4_tcp(client, [192, 0, 2, 1], 40000, port, seq, payload)
    }

    #[test]
    fn blocks_listed_site_split_over_segments() {
        let p = policy();
        let mut f = Flows::default();
        let t = Instant::now();
        let rec = hello_record("www.casino.example", 1800);
        let (a, b) = rec.split_at(1200);
        let s1 = seg([10, 0, 0, 5], 443, 100, a);
        let (d, ev) = f.tcp(&packet::parse_tcp(&s1).unwrap(), &p, t);
        assert_eq!((d, ev), (Decision::Accept, None));
        let s2 = seg([10, 0, 0, 5], 443, 100 + a.len() as u32, b);
        let (d, ev) = f.tcp(&packet::parse_tcp(&s2).unwrap(), &p, t);
        assert_eq!(d, Decision::Block { reset: true });
        let ev = ev.unwrap();
        assert_eq!(ev.sni.as_deref(), Some("www.casino.example"));
        assert_eq!(ev.category.as_deref(), Some("gambling"));
        assert_eq!(f.tracked(), (0, 1));
        // later packets of the same connection are not looked at again
        let s3 = seg([10, 0, 0, 5], 443, 5000, b"x");
        assert_eq!(
            f.tcp(&packet::parse_tcp(&s3).unwrap(), &p, t).0,
            Decision::Accept
        );
    }

    #[test]
    fn quic_allowed_is_read_and_decided() {
        let p = policy(); // group "Open" (10.0.9.0/24) allows QUIC
        let mut f = Flows::default();
        let t = Instant::now();
        let hello = crate::quic::tests::hello("www.casino.example", 0);
        let pkt = crate::quic::tests::initial(1, &[7; 8], 0, &[(0, &hello)]);
        let q = packet::tests::v4_udp([10, 0, 9, 5], [192, 0, 2, 1], 50000, 443, &pkt);
        let (d, ev) = f.quic(&packet::parse(&q).unwrap(), &p, t);
        let ev = ev.unwrap();
        assert_eq!(d, Decision::Block { reset: false });
        assert_eq!(
            (ev.proto, ev.action, ev.sni.as_deref()),
            ("quic", "block", Some("www.casino.example"))
        );
        let hello = crate::quic::tests::hello("fine.example", 1600);
        let (a, b) = hello.split_at(900);
        let p1 = crate::quic::tests::initial(1, &[8; 8], 0, &[(0, a)]);
        let p2 = crate::quic::tests::initial(1, &[8; 8], 1, &[(900, b)]);
        let q1 = packet::tests::v4_udp([10, 0, 9, 5], [192, 0, 2, 1], 50001, 443, &p1);
        let q2 = packet::tests::v4_udp([10, 0, 9, 5], [192, 0, 2, 1], 50001, 443, &p2);
        assert_eq!(
            f.quic(&packet::parse(&q1).unwrap(), &p, t),
            (Decision::Accept, None)
        );
        let (d, ev) = f.quic(&packet::parse(&q2).unwrap(), &p, t);
        let ev = ev.unwrap();
        assert_eq!(
            (d, ev.action, ev.sni.as_deref()),
            (Decision::Accept, "allow", Some("fine.example"))
        );
        // later packets of that connection are not looked at again
        assert_eq!(
            f.quic(&packet::parse(&q2).unwrap(), &p, t),
            (Decision::Accept, None)
        );
    }

    #[test]
    fn warn_resets_until_continued() {
        let mut p = policy();
        for g in &mut p.groups {
            g.actions
                .insert("gambling".into(), crate::policy::Act::Warn);
        }
        let mut f = Flows::default();
        let s = seg(
            [10, 0, 0, 5],
            443,
            1,
            &hello_record("www.casino.example", 0),
        );
        let (d, ev) = f.tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now());
        assert_eq!(
            (d, ev.unwrap().action),
            (Decision::Block { reset: true }, "warn")
        );
        p.passes
            .grant("10.0.0.5".parse().unwrap(), "casino.example", 60);
        let s = v4_tcp(
            [10, 0, 0, 5],
            [192, 0, 2, 1],
            40001,
            443,
            1,
            &hello_record("www.casino.example", 0),
        );
        let (d, ev) = f.tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now());
        let ev = ev.unwrap();
        assert_eq!(
            (d, ev.action, ev.category.as_deref()),
            (Decision::Accept, "allow", Some("gambling"))
        );
    }

    #[test]
    fn audit_only_logs_would_block_and_accepts() {
        let mut p = policy();
        p.audit = true;
        let mut f = Flows::default();
        let s = seg(
            [10, 0, 0, 5],
            443,
            1,
            &hello_record("www.casino.example", 0),
        );
        let (d, ev) = f.tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now());
        assert_eq!(d, Decision::Accept);
        let ev = ev.unwrap();
        assert_eq!(
            (ev.action, ev.category.as_deref()),
            ("audit", Some("gambling"))
        );
        let s = seg([10, 0, 0, 5], 853, 1, b"x");
        let (d, ev) = f.tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now());
        assert_eq!((d, ev.unwrap().action), (Decision::Accept, "audit"));
    }

    #[test]
    fn allows_and_logs_other_sites() {
        let p = policy();
        let mut f = Flows::default();
        let s = seg([10, 0, 0, 5], 443, 1, &hello_record("fine.example", 0));
        let (d, ev) = f.tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now());
        assert_eq!(d, Decision::Accept);
        let ev = ev.unwrap();
        assert_eq!(
            (ev.action, ev.sni.as_deref()),
            ("allow", Some("fine.example"))
        );
        assert_eq!(ev.alpn, vec!["h2"]);
    }

    #[test]
    fn retransmission_and_non_tls() {
        let p = policy();
        let mut f = Flows::default();
        let t = Instant::now();
        let rec = hello_record("casino.example", 1800);
        let s1 = seg([10, 0, 0, 5], 443, 100, &rec[..1000]);
        f.tcp(&packet::parse_tcp(&s1).unwrap(), &p, t);
        // the same first segment again: still waiting
        assert_eq!(
            f.tcp(&packet::parse_tcp(&s1).unwrap(), &p, t).0,
            Decision::Accept
        );
        let s2 = seg([10, 0, 0, 5], 443, 1100, &rec[1000..]);
        assert_eq!(
            f.tcp(&packet::parse_tcp(&s2).unwrap(), &p, t).0,
            Decision::Block { reset: true }
        );
        // plain text on 443: ignored from then on
        let other = v4_tcp(
            [10, 0, 0, 6],
            [192, 0, 2, 1],
            1,
            443,
            1,
            b"GET / HTTP/1.1\r\n",
        );
        assert_eq!(
            f.tcp(&packet::parse_tcp(&other).unwrap(), &p, t),
            (Decision::Accept, None)
        );
    }

    #[test]
    fn doh_dot_and_quic() {
        let p = policy();
        let mut f = Flows::default();
        let t = Instant::now();
        let doh = seg([10, 0, 0, 5], 443, 1, &hello_record("dns.google", 0));
        assert_eq!(
            f.tcp(&packet::parse_tcp(&doh).unwrap(), &p, t).0,
            Decision::Block { reset: true }
        );
        let dot = seg([10, 0, 0, 5], 853, 1, b"\x16\x03\x01");
        assert_eq!(
            f.tcp(&packet::parse_tcp(&dot).unwrap(), &p, t).0,
            Decision::Block { reset: true }
        );
        // the "Open" group allows both
        let dot = seg([10, 0, 9, 5], 853, 1, b"\x16\x03\x01");
        assert_eq!(
            f.tcp(&packet::parse_tcp(&dot).unwrap(), &p, t).0,
            Decision::Accept
        );

        let q = packet::tests::v4_udp([10, 0, 0, 5], [192, 0, 2, 1], 50000, 443, b"quic");
        let (d, ev) = f.quic(&packet::parse(&q).unwrap(), &p, t);
        assert_eq!(d, Decision::Block { reset: false });
        assert!(ev.is_some());
        let (_, ev) = f.quic(&packet::parse(&q).unwrap(), &p, t);
        assert!(ev.is_none(), "logged once per connection");
        let q = packet::tests::v4_udp([10, 0, 9, 5], [192, 0, 2, 1], 50000, 443, b"quic");
        assert_eq!(
            f.quic(&packet::parse(&q).unwrap(), &p, t).0,
            Decision::Accept
        );
    }

    #[test]
    fn repeats_logged_once_and_block_page_passes() {
        let mut p = policy();
        p.block_ipv4 = Some("192.0.2.1".parse().unwrap());
        let mut f = Flows::default();
        let t = Instant::now();
        let hello = hello_record("fine.example", 0);
        let a = v4_tcp([10, 0, 0, 5], [198, 51, 100, 1], 40000, 443, 1, &hello);
        let b = v4_tcp([10, 0, 0, 5], [198, 51, 100, 1], 40001, 443, 1, &hello);
        assert!(f.tcp(&packet::parse_tcp(&a).unwrap(), &p, t).1.is_some());
        assert!(
            f.tcp(&packet::parse_tcp(&b).unwrap(), &p, t).1.is_none(),
            "same site again: quiet"
        );
        let c = v4_tcp([10, 0, 0, 5], [198, 51, 100, 1], 40002, 443, 1, &hello);
        let later = t + Duration::from_secs(61);
        assert!(
            f.tcp(&packet::parse_tcp(&c).unwrap(), &p, later)
                .1
                .is_some()
        );
        // a blocked name that resolved to the block page: connections to the block page pass
        let bp = seg([10, 0, 0, 5], 443, 1, &hello_record("casino.example", 0));
        assert_eq!(
            f.tcp(&packet::parse_tcp(&bp).unwrap(), &p, t),
            (Decision::Accept, None)
        );
    }

    #[test]
    fn expiry() {
        let p = policy();
        let mut f = Flows::default();
        let t = Instant::now();
        let s = seg(
            [10, 0, 0, 5],
            443,
            1,
            &hello_record("x.example", 3000)[..500],
        );
        f.tcp(&packet::parse_tcp(&s).unwrap(), &p, t);
        assert_eq!(f.tracked(), (1, 0));
        f.gc(t + Duration::from_secs(60));
        assert_eq!(f.tracked(), (0, 0));
    }

    fn app_policy(blocks: &[&str]) -> Policy {
        let mut p = policy();
        p.apps = crate::apps::Apps::from_json(
            r#"{"apps": [
            {"id": "bittorrent", "detect": ["bittorrent"], "ports": ["tcp:6881-6889"]},
            {"id": "wireguard", "detect": ["wireguard"], "ports": ["udp:51820"]},
            {"id": "steam", "names": ["steampowered.com"]},
            {"id": "teams", "names": ["teams.microsoft.com"], "ranges": ["192.0.2.0/28"], "protected": true}]}"#,
        );
        for g in &mut p.groups {
            g.block.extend(blocks.iter().map(|b| b.to_string()));
        }
        p
    }

    fn syn(client: [u8; 4], server: [u8; 4], port: u16) -> Vec<u8> {
        let mut b = v4_tcp(client, server, 40001, port, 1, &[]);
        b[33] = 0x02;
        b
    }

    #[test]
    fn apps_by_greeting() {
        let bt = b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0";
        let server = [198, 51, 100, 4];
        // not blocked: logged with the app, for reports and the preview
        let p = app_policy(&[]);
        let mut f = Flows::default();
        let b = v4_tcp([10, 0, 0, 5], server, 40000, 7000, 1, bt);
        let (d, ev) = f.tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        let ev = ev.unwrap();
        assert_eq!(d, Decision::Accept);
        assert_eq!(
            (ev.action, ev.app.as_deref(), ev.how, ev.proto),
            ("allow", Some("bittorrent"), Some("greeting"), "tcp")
        );
        // blocked: any port
        let p = app_policy(&["app:bittorrent"]);
        let mut f = Flows::default();
        let (d, ev) = f.tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        assert_eq!(d, Decision::Block { reset: true });
        assert_eq!(ev.unwrap().category.as_deref(), Some("app:bittorrent"));
        // audit only: logged as would-block, let through
        let mut p = app_policy(&["app:bittorrent"]);
        p.audit = true;
        let (d, ev) = Flows::default().tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        assert_eq!((d, ev.unwrap().action), (Decision::Accept, "audit"));
        // ordinary traffic on another port is not an app
        let http = v4_tcp(
            [10, 0, 0, 5],
            server,
            40002,
            8080,
            1,
            b"GET / HTTP/1.1\r\n\r\n",
        );
        let (d, ev) = Flows::default().tcp(&packet::parse_tcp(&http).unwrap(), &p, Instant::now());
        assert_eq!((d, ev), (Decision::Accept, None));
    }

    #[test]
    fn apps_not_detected_to_internal_addresses() {
        // another site over a site-to-site VPN, a server in the building: not "the internet"
        let bt = b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0";
        let p = app_policy(&["app:bittorrent"]);
        for server in [
            [172, 20, 5, 9],
            [10, 20, 0, 4],
            [192, 168, 1, 2],
            [100, 64, 0, 7],
        ] {
            let b = v4_tcp([10, 0, 0, 5], server, 40000, 7000, 1, bt);
            let (d, ev) = Flows::default().tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
            assert_eq!((d, ev), (Decision::Accept, None), "{server:?}");
        }
        let b = v4_tcp([10, 0, 0, 5], [203, 0, 113, 9], 40000, 7000, 1, bt);
        let (d, _) = Flows::default().tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        assert_eq!(d, Decision::Block { reset: true });
        assert!(internal("fd00::1".parse().unwrap()) && internal("fe80::1".parse().unwrap()));
        assert!(
            internal("::ffff:192.168.0.1".parse().unwrap())
                && !internal("2001:db8::1".parse().unwrap())
        );
        assert!(!internal("100.128.0.1".parse().unwrap()) && !internal("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn app_exceptions_by_address_and_by_name() {
        let bt = b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0";
        let mut p = app_policy(&["app:bittorrent"]);
        p.groups[0].app_except = crate::apps::AppExcept::parse(
            &[
                "bittorrent=198.51.100.0/30".into(),
                "steam=store.steampowered.com".into(),
            ],
            &mut |_| {},
        );
        // an excepted address passes, logged as allowed
        let b = v4_tcp([10, 0, 0, 5], [198, 51, 100, 2], 40000, 7000, 1, bt);
        let (d, ev) = Flows::default().tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        assert_eq!((d, ev.unwrap().action), (Decision::Accept, "allow"));
        // another address is still blocked
        let b = v4_tcp([10, 0, 0, 5], [198, 51, 100, 9], 40000, 7000, 1, bt);
        let (d, _) = Flows::default().tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        assert_eq!(d, Decision::Block { reset: true });
        // an address an excepted name resolved to, for this group only
        let g = p.groups[0].name.clone();
        p.except_ips
            .add("198.51.100.9".parse().unwrap(), &g, "bittorrent");
        let (d, _) = Flows::default().tcp(&packet::parse_tcp(&b).unwrap(), &p, Instant::now());
        assert_eq!(d, Decision::Accept);
        // a site name excepted from a blocked app passes in DNS; the app's other names do not
        p.groups[0].block.insert("app:steam".into());
        let g = &p.groups[0];
        assert_eq!(p.decide(g, "store.steampowered.com"), Verdict::Allow);
        assert!(matches!(
            p.decide(g, "steampowered.com"),
            Verdict::Block { .. }
        ));
    }

    #[test]
    fn apps_by_port_only_when_turned_on_and_never_protected_apps() {
        let server = [198, 51, 100, 4];
        let s = syn([10, 0, 0, 5], server, 6881);
        // blocking the app alone does not block its ports
        let p = app_policy(&["app:bittorrent"]);
        assert_eq!(
            Flows::default().tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now()),
            (Decision::Accept, None)
        );
        let p = app_policy(&["app:bittorrent:ports"]);
        let (d, ev) = Flows::default().tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now());
        let ev = ev.unwrap();
        assert_eq!(d, Decision::Block { reset: true });
        assert_eq!(
            (ev.how, ev.category.as_deref()),
            (Some("port"), Some("app:bittorrent:ports"))
        );
        // a Teams address (published range) on the same port: through
        let s = syn([10, 0, 0, 5], [192, 0, 2, 3], 6881);
        assert_eq!(
            Flows::default()
                .tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now())
                .0,
            Decision::Accept
        );
        // a Teams address from a DNS answer: through too
        p.protected_ips
            .add("198.51.100.4".parse().unwrap(), "teams");
        let s = syn([10, 0, 0, 5], server, 6881);
        assert_eq!(
            Flows::default()
                .tcp(&packet::parse_tcp(&s).unwrap(), &p, Instant::now())
                .0,
            Decision::Accept
        );
    }

    #[test]
    fn apps_over_udp() {
        let p = app_policy(&["app:wireguard"]);
        let mut f = Flows::default();
        let t = Instant::now();
        let mut wg = vec![1u8, 0, 0, 0];
        wg.resize(148, 9);
        let q = packet::tests::v4_udp([10, 0, 0, 5], [198, 51, 100, 9], 50000, 40000, &wg);
        let (d, ev) = f.udp(&packet::parse(&q).unwrap(), &p, t);
        assert_eq!(
            (d.clone(), ev.unwrap().app.as_deref()),
            (Decision::Block { reset: true }, Some("wireguard"))
        );
        // the rest of the connection's first packets: same decision, logged once
        let q2 = packet::tests::v4_udp(
            [10, 0, 0, 5],
            [198, 51, 100, 9],
            50000,
            40000,
            &[4, 0, 0, 0, 1, 2],
        );
        assert_eq!(f.udp(&packet::parse(&q2).unwrap(), &p, t), (d, None));
        // something else
        let q3 = packet::tests::v4_udp([10, 0, 0, 5], [198, 51, 100, 9], 50001, 123, &[0x23; 48]);
        assert_eq!(
            f.udp(&packet::parse(&q3).unwrap(), &p, t),
            (Decision::Accept, None)
        );
    }

    #[test]
    fn apps_by_name() {
        let mut p = app_policy(&["app:steam"]);
        p.lists.add_domain("gambling", "teams.microsoft.com"); // a list that wrongly catches a protected app
        let g = p.group_for("10.0.0.5".parse().unwrap()).unwrap();
        assert_eq!(
            p.decide(g, "store.steampowered.com"),
            Verdict::Block {
                category: "app:steam".into()
            }
        );
        assert_eq!(p.decide(g, "teams.microsoft.com"), Verdict::Allow);
        let e = p.explain("10.0.0.5".parse().unwrap(), "store.steampowered.com");
        assert_eq!(
            (e["verdict"].as_str(), e["category"].as_str()),
            (Some("block"), Some("app:steam"))
        );
    }
}
