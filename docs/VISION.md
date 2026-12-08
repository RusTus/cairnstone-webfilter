# Vision - a web filter for today's web

The old way (filter plain HTTP URLs, or decrypt everything with a proxy) does not fit the web any more:

- Nearly all traffic is HTTPS; much of it is **HTTP/3 over QUIC** (UDP), which old proxies cannot see.
- Browsers can encrypt DNS (**DoH / DoT**) and hide the site name in the TLS handshake (**Encrypted Client
  Hello, ECH**). Apple's iCloud Private Relay, Chrome's privacy features, VPN apps and phone hotspots all route
  around a filter.
- Certificate pinning and modern apps break "decrypt everything" proxies, and installing a CA on every device
  is painful and a privacy liability.
- Networks are full of devices that cannot run an agent: phones, consoles, TVs, IoT.

So the design is: **make the box the network's trusted DNS and the place every flow is attributed, see as much
as possible without decrypting, close the bypass routes, and offer decryption or an endpoint helper only where
the admin really needs full URLs.**

**The main job, especially for businesses: control what people and devices can do, and show clearly what
they actually did.** Antivirus-style protection is welcome, but the centrepiece is auditing - turning raw
traffic into a picture a manager, auditor or investigator can understand (section 0).

Everything below is a proposal to discuss. Marked: ★ = core, should be in 1.0; ◇ = later / optional.

---


## 0. Activity intelligence - the full picture, not 6,000 lines ★ (centrepiece)

A typical filter log is thousands of lines per person per day, and most of them are not the person: ads,
trackers, CDNs, fonts, analytics, OS updates, app telemetry, background sync. Opening one news page can make
over 100 connections. Cudabarra turns that into **activities** a human can read, and keeps every raw line
behind each one as evidence.

**From connections to activities**
- **Separate the person from the noise.** Each connection is labelled *primary* (something the person chose:
  opening a site, starting an app) or *secondary* (everything that site or app pulled in), plus *background*
  (OS and app chatter when nobody is using the device). Signals: timing bursts right after a primary DNS
  lookup, our own "site family" map (`ytimg.com` and `googlevideo.com` belong to YouTube), ad/tracker/CDN
  lists, and each device's learned background baseline.
- **Group into sessions with durations:** "YouTube, 14:02-14:37 (35 min, 1.2 GB down)" instead of 400
  lines. Active time is told apart from a tab left open (traffic shape, idle gaps).
- **Data direction matters:** uploads are shown separately from downloads. "Uploaded 2.3 GB to a personal
  cloud storage account at 18:40" is exactly what an auditor needs to see; "downloaded 2.3 GB" usually is not.

**Views**
- **Person timeline:** one person's day across all their devices (laptop, phone, tablet), as a readable story:
  sites, apps, searches (when visible), blocked attempts, bypass attempts, big uploads, with zoom from
  "day" to "hour" to the raw connections behind any entry.
- **Device timeline:** the same for things without a person - cameras, printers, servers, IoT. Shows what is
  normal for that device and highlights what is new (new country, new service, unusual hour, unusual volume).
- **Live view:** what is happening on the network right now, by person, device and app.
- **Questions in plain language:** "What did the sales laptop do on Tuesday afternoon?", "Who uploaded more
  than 1 GB to personal storage this week?", "Which devices talked to a new country today?". The AI answers
  with a short summary and a link to every connection it is based on, so nothing has to be taken on trust.
- **Scheduled reports and alerts:** weekly per-department summaries, alerts on rules ("large upload to personal
  storage", "VPN app used", "access to a high-risk category"), and anomaly alerts.

**What can be seen (honest limits)**
- Without decryption or a helper: who, which device, which site or app, when, how long, how much up and down,
  blocked and bypass attempts. That already covers most audit questions.
- With the browser companion (section 6) on managed devices: also full page addresses, page titles and search
  terms - still no decryption.
- With selective HTTPS inspection: also file names and types of uploads and downloads.

**Audit-grade evidence**
- **Tamper-evident logs:** records are chained with cryptographic hashes and signed regularly, so altering or
  deleting history is detectable. Exports for HR or legal carry the proof (chain-of-custody report).
- **Access to the data is itself audited:** separate roles (admin, auditor, manager limited to their own team);
  optional "four eyes" approval before anyone opens a named person's timeline; every view is logged.
- **Privacy and compliance controls:** retention per group (raw connections for N days, activity summaries
  longer), pseudonymised reporting by default with named views on approval, an employee-notice page, and
  settings meant to help with GDPR / works-council requirements.
- **Storage:** a compact columnar store on the box's SSD (raw connections + activities), export to a SIEM or
  an external archive for long retention.

## 1. DNS is the control plane ★

The box answers all DNS on the network (it transparently intercepts port 53 on the bridge, so nothing has to be
configured on clients).

- **Category, threat and allow/deny decisions** at resolution time - the cheapest, most compatible filter.
- **Safe search / restricted mode** by DNS rewrite (Google, Bing, YouTube, DuckDuckGo).
- **ECH-aware resolver:** ECH only works if the client gets the site's ECH key from DNS (the HTTPS/SVCB record).
  Our resolver strips the ECH parameter from those answers for filtered clients, so browsers fall back to a
  visible site name. Per-policy: networks that do not need it can leave ECH alone.
- **Offer encrypted DNS instead of only blocking it:** advertise our own DoH/DoT resolver with Discovery of
  Designated Resolvers (DDR), so modern devices encrypt their DNS - *to us*. Then block outside DoH/DoT
  resolvers, answer Firefox's canary domain so it does not switch to its own DoH, and answer Apple's Private
  Relay canary so iPhones/Macs turn it off on this network (with a clear explanation to users).
- **IP → name memory:** every answer we give is remembered per client, so later flows to that IP can be
  attributed to the name the client asked for, even when the TLS handshake hides it.

## 2. Flow attribution engine ★

For every new connection, combine all signals into "who, what device, which site/app, which category":

- DNS memory (above), **TLS SNI**, HTTP Host.
- **QUIC without blocking it:** the first QUIC packet (Initial) is protected with keys anyone can derive
  (by design of the protocol), so the bridge can read the site name from HTTP/3 connections too. Old filters
  simply block UDP 443; we do not have to.
- **Client fingerprints** (TLS / QUIC handshake fingerprints in the JA4 style) to tell a browser from a VPN app,
  a game, or malware - and to spot "this device just started acting like something else".
- **App identification** with an open DPI library (nDPI, LGPL) for apps that are not "websites": BitTorrent,
  VPN and proxy protocols, Tor, games, video calls, remote-desktop tools.

The verdict is made from the first few packets and cached on the connection; everything after that stays in
the kernel fast path.

## 3. A fast, fail-safe data path ★

- **eBPF / XDP or nftables-bridge fast path** in the kernel; only the first packets of a flow go to user space.
  Which one wins depends on the hardware survey (CPU, NIC driver XDP support) - we benchmark both on real units.
- **Layered fail-open, not just on/off:**
  1. Filter daemon unhealthy → kernel keeps forwarding with the last known rules (degraded, still filtering).
  2. Kernel path unhealthy → bridge forwards everything (software bypass).
  3. Box hung or powered off → hardware bypass relay connects WAN and LAN.
  The watchdog is only "petted" while *real traffic checks* pass (DNS answering, packets crossing the bridge),
  not merely while a process exists. Every bypass event is logged and alerted.
- Per-deployment choice of **fail-open** (home, small business: keep the internet up) vs **fail-closed**
  (high-security sites).

## 4. Identity without agents ★

Full design: [IDENTITY.md](IDENTITY.md) - authenticated people vs unauthenticated devices.

Policies by person and device, not just IP address:

- **Automatic device inventory:** DHCP, mDNS/Bonjour, NetBIOS, user agents and fingerprints identify "iPad",
  "PlayStation", "Windows laptop", "smart TV", so the admin can name and group devices in a click.
- **Sign-in options:** captive portal with Google Workspace / Microsoft Entra ID / local accounts; RADIUS
  accounting from Wi-Fi controllers; Active Directory / LDAP; passkeys for the admin UI.
- **Groups and schedules:** "Students", "Staff", "Guests", "Kids' devices after 21:00".

## 5. Close the bypass routes ★

A filter is only as good as its weakest bypass. Built-in, per-policy:

- Outside DoH / DoT / DoQ resolvers, ECH (see section 1), Private Relay and similar relays.
- VPN apps, Tor, open proxies, SSH tunnels (via app identification and fingerprints).
- **Hotspot / tethering detection** (TTL and fingerprint changes) and new unknown devices.
- A "bypass attempts" report: which devices try to get around the filter, and how.

## 6. Full URL visibility only where needed ◇

Two options, both opt-in:

- **Managed-browser companion:** a small open-source browser extension plus generated policy files for
  Chrome / Edge / Firefox and Google Admin / Intune (we generate the JSON / config profiles). It reports full
  URLs and search terms to the box and shows our block page - no decryption, works on school Chromebooks and
  managed laptops, also off-site. The same policy files can turn off ECH and browser DoH on managed devices.
- **Selective HTTPS inspection** for managed devices only, with automatic exclusions (banking, health, pinned
  apps) and our own CA - for sites that require it (file-type blocking, malware scanning in downloads).

## 7. Security gateway features (where it makes sense to merge) ★/◇

Because the box already sees every packet in-line, these add a lot for little extra effort:

- ★ **Threat blocking** from open feeds (malware, phishing, botnet C2, newly registered domains) at DNS and IP
  level; community IP blocklists (e.g. CrowdSec, Spamhaus DROP).
- ★ **Application control**: allow/block/limit apps (TikTok, games, BitTorrent) - from section 2.
- ★ **Bandwidth shaping** per app or group (CAKE / fq_codel in the kernel), e.g. "streaming limited during
  exams", "guest Wi-Fi gets 10 Mbit/s".
- ◇ **IPS** with Suricata (GPL) on hardware that can handle it - opt-in, measured impact shown in the UI.
- ◇ **Geo / country blocking** for inbound and outbound.
- ◇ **Gateway mode**: routed instead of bridged - the box becomes the firewall itself (NAT, VLANs, WireGuard
  remote access). This is a bigger step: bridge mode first, gateway mode once the core is solid.

Recommendation: be a **transparent security bridge** (web filter + app control + threat blocking + shaping)
that sits next to whatever firewall the customer already has. Full router/firewall replacement later.

## 8. AI where it actually helps ◇

- **Classify the unknown:** domains not on any list are fetched and classified by a small local model (on the
  box if the CPU allows, or on a companion machine / optional cloud the admin chooses). Results are cached and
  can be shared back to an open community list.
- **Plain-language policy:** "block gambling and dating for students, but let the economics class see betting
  sites on Fridays" → the AI drafts the rules, the admin reviews them before they apply.
- **Explain, don't just log:** daily summaries ("3 devices tried VPN apps; one new device appeared on the staff
  network"), anomaly alerts (a camera suddenly talking to a new country), safeguarding alerts for schools
  (self-harm, violence search terms - needs the browser companion or inspection to see searches).
- **Ask the activity (assistant in the web UI):** "what did the 3rd-floor printer talk to last night?",
  "who used the most bandwidth this week and on what?", "why can't Sam reach the supplier portal?". The
  assistant answers by calling the box's own read-only API (searches of the activity store, policy "why"
  lookups) rather than being sent raw logs, so only the rows a question needs leave the box. It shows what
  it looked up. Uses a hosted model through the vendor's API with the organisation's own key (an API key,
  separate from chat subscriptions); the model is a setting, not hard-coded. Admin-only, opt-in, with an
  option to replace user names and addresses with placeholders before anything is sent.
- **Several sites, one policy (box-to-box sync, no cloud needed):** an office with three sites joins its
  boxes once (paste a join code from one box into the others; they pin each other's certificates). Groups,
  categories, allow/block lists, schedules and device names then change everywhere when changed on any box.
  Per-site parts stay local: which subnets a group covers, ports and bridge, the box's own certificate - a
  group says *what* the rules are, each site says *who* it applies to (or the domain group, once users come
  from Active Directory, which is the same at every site). Every change is versioned with who made it, and
  a box that was offline catches up when it is back. Later: one combined Activity and Devices view across
  all sites. Each box keeps filtering on its own if the others are unreachable.
- Privacy first: off by default where it sends anything off the box; clear retention limits.

## 9. Modern operations ★

- **Web UI that is fast and clear**, plus a full **REST API**; every UI action is an API call.
- **Declarative config** (one YAML file, versioned, diffable, restorable; can be managed from Git).
- **Signed, A/B image updates with automatic rollback** if the new version fails health checks
  (reuse Cairnstone NAS's update signing).
- **Fleet management:** many boxes (several schools, branch offices) managed from one place, with shared policy.
- **Observability:** Prometheus metrics, syslog / SIEM export, OpenTelemetry; per-connection logs in a compact
  local store with retention and privacy controls (anonymise after N days, per-group logging levels).
- **Test harness:** replay recorded traffic (DoH, ECH, QUIC, VPN apps) through a VM bridge in CI, plus
  pull-the-plug tests on real hardware for fail-open.

## What we deliberately do not do

- Decrypt everything by default. It breaks apps, hurts privacy and creates legal risk.
- Ship a closed category database or a phone-home licence. Everything works offline with open data.
- Copy anyone's software, data or look (see [PLAN.md - Clean-room rules](PLAN.md#clean-room-rules)).

## Open choices to settle early

1. Data-path language: **Rust** - decided.
2. XDP vs nftables-bridge fast path - decided by benchmarks on the real units.
3. First audience (schools, small business, families) - drives identity, reporting and safeguarding priorities.
4. Bridge-only for 1.0, or gateway mode too.
