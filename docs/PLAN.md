# Cudabarra - project plan

Internal codename: **Cudabarra** - a joke name for us only; never used in the product, UI, releases or marketing. The public name is **Cairnstone Web Filter**, one of the Cairnstone family (Cairnstone NAS, Cairnstone Web Hosting, Cairnstone Web Filter). Repository: `cairnstone-webfilter` (was `cynthology-wsa`). Sister project of Cairnstone NAS (repository RusTus/cynthology), which is
maintained separately; we may borrow code from it (same author, GPL-3.0) but never change it from here.

## Why

Used Barracuda Web Security Gateway appliances (310, 410, 610, ...) sell cheaply on eBay and elsewhere because
the vendor will not re-activate them for a second owner. The hardware itself is good: Intel network ports, a
**fail-open (bypass) network pair** that connects WAN to LAN directly if the box hangs or loses power, a proper
1U chassis. Cudabarra puts a modern, open-source web filter on that hardware, and on any ordinary x86 machine
with 2+ Intel ports.

## Ground rules (legal and practical)

- **Clean-room.** None of the vendor's software, firmware images, drivers, category databases, configs, logos or
  trademarks. We wipe the disk and install our own OS. We do not dump, study or redistribute their software.
- We use the vendor's name only to say which hardware we run on ("runs on Barracuda 410 hardware"), never in our
  product name, UI or artwork.
- Our own code, our own names, our own artwork; only open-source components; category data from openly licensed
  lists.
- Works without the special hardware too: fail-open is a bonus, not a requirement.

## Clean-room rules

- We never read, run, copy or study the vendor's software (scripts, CGI, binaries, configs, databases) - not in
  this repository, not in a Claude session.
- Each unit's original disk is removed, labelled and set aside untouched; our OS goes on a new SSD.
- Hardware interfaces (which chip drives the bypass, which register or GPIO switches it) are learned by probing
  the hardware from a Linux live USB and from the chip makers' public docs and open drivers.
- If a hardware fact can only be learned from the vendor's system, a person other than the code author
  extracts **only that fact** into a short written note (e.g. "bypass card is maker X model Y"); the note, not
  the source, is what developers see.
- Pitfalls and lessons come from public material only: release notes, knowledge-base articles, admin guides,
  forums, open-source projects in the same space.

See also: **[VISION.md](VISION.md)** - the modern design ideas (DNS control plane, ECH/QUIC-aware
attribution, layered fail-open, agentless identity, security gateway features, AI).

## What it does (target for 1.0)

1. **Sits in-line as a transparent bridge** (between the LAN switch and the firewall). WAN port to the router/firewall, LAN port to the switch. No IP
   changes on the network; nothing to configure on client devices for basic filtering. A separate management
   port (or VLAN) for the web UI.
2. **Fails open.** If the filter software stops, the box hangs, or power is lost, the bypass hardware connects WAN
   and LAN directly so the network keeps working. Software-level fail-open too: if the filter daemon dies, the
   bridge forwards unfiltered (configurable: fail-open vs fail-closed). The watchdog is only petted after a
   real health check of the filter - never from a blind timer loop, or a hung filter would leave the network
   "filtered" by nothing.
   **Proxy mode** as an alternative deployment, for sites that push browser proxy settings by Group Policy.
3. **Filters by category and by list**, without breaking HTTPS:
   - DNS answers (block / safe-search rewrite) - catches most things, cheap.
   - TLS SNI and HTTP Host inspection on the bridge - catches clients that bypass our DNS.
   - Blocks known DNS-over-HTTPS / DNS-over-TLS resolvers and outside DNS servers. QUIC (HTTP/3): read the
     site name from QUIC's first packet where possible; block UDP 443 per policy (or when the name is hidden)
     so browsers fall back to HTTPS the filter can read.
   - Optional, opt-in **HTTPS inspection** (full URL paths, file types, malware scan) for networks that can
     install our CA certificate on their devices (managed PCs, certificate pushed by Group Policy). Full URL
     paths, file-type blocking, ClamAV on downloads. Off by default.
4. **People and devices** (see [IDENTITY.md](IDENTITY.md)): authenticated users get policy from their groups;
   unauthenticated devices (IoT, guests, unknown) get least-privilege policy by device class and trust level.
   **Policies per group**: by subnet / IP / VLAN first, then by user (captive portal, LDAP / Active Directory,
   Google Workspace / Entra ID sign-in). Schedules (e.g. games allowed after 15:00).
5. **Safe search / restricted mode** enforcement for Google, Bing, YouTube, DuckDuckGo.
   **Time and bandwidth quotas** per user / group (traffic shaping in the bridge).
6. **Block page** that explains why, with an optional "request access" button to the admin.
7. **Activity intelligence (the centrepiece)**: raw connections turned into readable activities and
   per-person / per-device timelines, noise (ads, CDNs, background) separated out, uploads highlighted,
   tamper-evident audit logs, plain-language questions. See VISION.md section 0.
   **Reports** (top sites, top blocked categories, devices hitting malware domains, email digest): who visited what, top blocked categories, per-user history, search-term reports, alerts
   (e.g. self-harm related searches - important for schools). Retention limits and privacy controls.
8. **Malware / phishing** protection from open threat feeds (URLhaus, phishing lists), updated several
   times a day; categories from UT1, HaGeZi and OISD lists.
9. **Modern admin web UI**, signed updates that can be rolled back, config backup/restore, HA-friendly.

## Architecture (first draft - to be confirmed by the hardware surveys)

```
            WAN port ─┐                         ┌─ LAN port
   (router/firewall)  │   bypass relay / NIC    │  (switch, clients)
                      └──────[ br0 bridge ]─────┘
                                  │
             nftables (bridge family) ── NFQUEUE ──► kfilter daemon
                 │                                   (SNI / Host / DoH / QUIC decisions,
                 │                                    per-client policy, logging)
                 └── DNS (udp/tcp 53) redirected ──► local resolver (Unbound + policy plugin/RPZ)
                                                    safe-search rewrites, category blocks
             watchdog / bypass control ◄── health monitor (pets watchdog only while filtering works)
             mgmt port ──► web UI + API (Python FastAPI, like Cairnstone NAS) ── SQLite config, log store
```

- **OS:** Debian 13 (trixie) minimal, same base as Cairnstone NAS, so install/update/signing tooling can be reused.
- **Data path:** Linux bridge + nftables. The fast path stays in the kernel; only the first packets of a
  connection (TLS ClientHello, HTTP request line) go to user space via NFQUEUE, then the verdict is cached
  per connection (conntrack mark). Language for the data-path daemon: **Rust** (decided), for speed and
  memory safety.
- **Control plane / UI:** Python + FastAPI backend and a web frontend, borrowing patterns from Cairnstone NAS.
- **Category data:** start with openly licensed lists (e.g. UT1 / Université Toulouse blacklists, CC BY-SA;
  Hagezi and OISD lists for ads/trackers/threats; URLhaus for malware), merged into our own compact format.
  Later: our own classifier for unknown domains.

## Data sources (categories, threats, applications)

All public, maintained and licensed for use; no vendor data. Check licences again before a release.

- **Categories: UT1 blacklists** (Universite Toulouse Capitole, about 70 categories, CC BY-SA 4.0 - credit
  required). Default source (`ut1:NAME` in /etc/wsa/lists.conf). Malware is merged into its phishing list.
- **Threats:** abuse.ch (URLhaus, ThreatFox, Feodo Tracker, SSLBL; free API key needed), malware-filter
  mirrors of URLhaus / phishing feeds (default), HaGeZi Threat Intelligence (GPL, optional), OpenPhish /
  PhishTank community feeds. Spamhaus DBL needs a commercial licence.
- **Popularity: Tranco** top-1M list, to make sure the most visited sites are categorised.
- **Applications: nDPI** (ntop, LGPL, 400+ protocols/apps) plus vendors' published endpoint lists
  (Microsoft 365, Google, AWS, Zoom, Apple).
- **Intrusion signatures:** Emerging Threats Open (Suricata rules), later.
- **Commercial feeds** (BrightCloud, zvelo): optional, customer brings their own key; never shipped.
- **Our own classifier** (later): suggests categories for unlisted domains seen in the logs.

Memory: about 450,000 domains (default lists) = 35 MB; with UT1 adult (4.6 M) = about 550 MB. A compact
in-memory format (sorted, prefix-shared) is planned before enabling large lists by default.

## Certificates

Two different jobs, two different answers:

- **The box's own name** (web UI, block page, captive login; e.g. `filter.example.com`): one click in the UI
  gets a **Let's Encrypt** certificate. Use the DNS-01 challenge (the box is usually not reachable from the
  internet), with DNS provider API plugins (Cloudflare, Route 53, ...), and renew automatically. Fallback:
  self-signed, or upload your own.
- **HTTPS inspection** needs a **CA** that can sign for any site. No public CA (Let's Encrypt included)
  issues one, so devices must trust a CA we control. Make that as easy as possible:
  1. **Subordinate CA from the company's own CA** (AD CS): the box makes a CSR, the admin signs it, and
     domain-joined PCs already trust it. Best option for AD sites; no deployment.
  2. **Own CA + deploy kit** in the UI: .cer download, GPO guide, Intune/MDM profile, Apple
     .mobileconfig, Firefox `ImportEnterpriseRoots` policy.
  3. **"Install certificate" page** for BYOD, per operating system.
- Inspection is **off by default** and selective: never decrypt banking, health or pinned apps; per-group
  and per-category rules. Most filtering (DNS, TLS SNI) works without it; inspection only adds page-level
  detail (single videos, downloads, safe search enforcement on the page).
- The CA private key never leaves the box, is never in backups unencrypted, and is never committed.

## Reused from Cairnstone NAS

Same author, same licence: we can copy (never change) these from RusTus/cynthology:
- Active Directory domain join, ClamAV integration
- The signed release / update / rollback pipeline (minisign, `get.sh`)
- Tailscale remote access
- The web UI style: dark theme, Synology-like layout with its own spin

## Installation model (same as Cairnstone NAS)

1. The user downloads the **Debian 13 netinst ISO** and does a bare-minimum install on the box's system disk:
   no desktop, only **SSH server** and standard system utilities.
2. They sign in over SSH (or on the console) and run **one command**:

   ```bash
   wget -qO- https://raw.githubusercontent.com/RusTus/cairnstone-webfilter/main/get.sh | sudo bash
   ```

3. `get.sh` (small bootstrap) checks the system (Debian 13, x86-64, root, no desktop), downloads the latest
   **signed release** (minisign, as in Cairnstone NAS's SIGNING.md) - or a branch for development, clearly marked
   unsigned - verifies it, and runs `install.sh` from it.
4. `install.sh` installs packages and our services, records what was installed, and prints the address of the
   web UI. Re-running `get.sh` upgrades in place; the previous release is kept for rollback.

Differences from a NAS that the installer must handle:

- **Never cut off the SSH session that is running it.** The installer does not touch the network ports' setup.
  It only detects the ports, suggests which is WAN / LAN / management, and starts the web UI on the current
  management address. Turning WAN + LAN into the filtering bridge happens afterwards, from the web UI, with a
  "keep these settings?" confirmation that **reverts automatically** if the admin's connection is lost.
- **Serial console:** appliances often have no screen. The installer enables the serial console in GRUB and
  the kernel (speed detected or set by the user), so the box can always be reached.
- **Known appliance models** (from the hardware surveys) are recognised by their DMI data: port labels mapped to
  interface names, bypass and watchdog drivers set up, front-panel LEDs/LCD if any.
- **Plain PCs** work the same way, minus the hardware bypass.
- Later: a ready-made installer ISO (Debian netinst + preseed + our script) for one-step installs.

## Phases

0. **Hardware survey (now).** Run `tools/survey.sh` on every unit you have (each model). Find: NIC chipsets,
   which ports are the bypass pair, how bypass is controlled (bypass NIC driver, watchdog-held relay, GPIO,
   SMBus/I²C), CPU/RAM/disk, serial console, BIOS quirks. Record results in `docs/HARDWARE.md`.
1. **Boot and bridge.** Debian 13 on the box, br0 across WAN+LAN, mgmt port up, fail-open working:
   kill the software -> traffic still flows; pull the power -> traffic still flows. Done when the
   [fail-open acceptance tests](HARDWARE.md#fail-open-acceptance-tests-phase-1-is-done-when-all-pass-on-each-model) pass.
2. **DNS filtering + block page** with category lists, per-subnet policy, safe search.
3. **SNI/Host filtering on the bridge**, DoH/DoT/QUIC control, connection logging.
4. **Admin web UI + reports.**
5. **Users** (captive portal, LDAP/AD, SSO), schedules, alerts.
6. **Installer (`get.sh` + `install.sh`) + signed updates**, docs, release 1.0. (The installer skeleton
   starts in phase 1, since every test box is set up with it.)
7. Later: opt-in HTTPS inspection, malware scanning, HA pair, cloud/central management of many boxes.

### Later: the filter as a VM on a NAS (the owner's own home setup; not advertised or supported for others)

For a home or small office that already has a NAS (such as Cairnstone NAS, which has a Virtual Machine Manager): the
filter runs in a VM, so the NAS's VM snapshots and backups cover it, alongside the filter's own settings backups.

- **The NAS keeps the bypass card** (a Silicom or similar, in the NAS) and gives its two ports to the VM as two virtual
  network cards. No PCI passthrough needed.
- **A small helper on the NAS runs the card's watchdog** only while the VM reports itself healthy (a heartbeat
  from the VM, for example over a virtio serial port). VM frozen, crashed or shut down -> the heartbeat stops -> the
  card fails open. NAS power lost -> the relay fails open by itself. The NAS can also put the card in bypass on purpose
  while it restarts the VM.
- **Live snapshots and backups while it runs** (the reason for all this: with PCI passthrough a VM must be shut
  down to be backed up). A snapshot can pause the VM for a moment: the helper knows when the NAS is taking one and
  waits, instead of failing open on every backup; a real hang still fails open.
- **In the filter: a "bypass run by the host" mode** that sends the heartbeat and shows the host's bypass state on
  the Ports card, instead of driving a card itself. Never pretend a virtual card is a bypass card: the page would
  claim fail-open that does not exist.
- A ready-made VM image, and a guide page. The NAS side (helper, one-click VM) is Cairnstone NAS's work, in its own
  repository.
- Limits: a NAS restart means unfiltered (bypassed) time; virtual networking costs some CPU (fine for a home or
  small office, not for hundreds of users); moving the running VM to another host only works if that host is in
  line on the same wires.

## Open questions

- Which models do we have, and how many of each? (Survey every model at least once.)
- Public product name (Cudabarra is the codename)?
- Main audience first: **businesses** (decided) - auditing user activity is the centrepiece.
