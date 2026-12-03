# Handoff - where the project stands

Read CLAUDE.md first (owner's rules), then docs/VISION.md, docs/IDENTITY.md, docs/PLAN.md, docs/HARDWARE.md.

## Decisions made

- Business audience first; the centrepiece is auditing (activity intelligence, VISION.md section 0).
- Identity: authenticated people (directory / local users) vs unauthenticated devices (IDENTITY.md).
- Debian 13 minimal + one-command installer (`get.sh` -> `install.sh`), like Cynthology.
- Rust for the data path and the fail-open guard; Python/FastAPI for the web UI, Cynthology style, dark theme.
- Transparent bridge first; gateway/router mode later.
- Commit and push straight to `main` and tag releases (owner's instruction). `.claude/settings.json`
  pre-approves git.

## Hardware (docs/HARDWARE.md)

All the vendor's appliances of this generation share one platform: MSI H110M ECO-S01 board, two Intel I210-AT
single-port NIC cards (igb) for WAN/LAN, onboard port for management, and a relay bypass board driven from the
motherboard's parallel port header (JLPT1). Non-latching relays, so power loss should fail open. Pin mapping
and whether the relay board has its own watchdog: still to test (commands in HARDWARE.md). Enterprise models
(Supermicro + RAID) are a later target.

## Done

- guard/: the fail-open guard (Rust, in CI). Health checks -> inline/bypass state machine -> parallel-port
  relay + Linux watchdog backends. Starts, stops and fails in bypass. `relay = none` on VMs.
- Installer: `get.sh` (downloads the source + dev-build binaries, checksums) -> `install.sh`. Never touches the
  SSH session's network. `wsa-bridge apply|confirm|remove|status` builds br0 with a 2-minute auto-revert.
- dnsfilter/ (wsa-dns, Rust): NFQUEUE on DNS answers crossing br0; categories, per-subnet groups,
  allow/deny, SafeSearch, ECH stripping, CNAME-chain blocking, JSONL activity log, `why` socket, heartbeat
  (checked by the guard). Fail-open via nft `queue ... bypass`. Netns end-to-end test (tests/e2e_dns.sh, in CI).
- Phase 3 (in wsa-dns, queue 1): TLS ClientHello SNI (multi-segment) checked against the same policy;
  blocked connections get a TCP reset sent out of the LAN port and are dropped via ct mark 0x5753. QUIC
  blocked per group (browsers fall back to TCP). DoH servers (built-in list) and DoT (853) blocked with
  `block_doh`. Firefox/iCloud canaries answered NXDOMAIN. Connection log /var/log/wsa/flows.jsonl. Only
  connections from the LAN port (`lan=` in /etc/wsa/bridge) are checked. e2e test covers all of it.
- blockpage/: stdlib Python block page on 80/443 (self-signed cert from the installer), Dark/Light/Auto.
- tools/wsa-lists + daily timer: downloads category lists from /etc/wsa/lists.conf (malware, phishing).
- docs/VM-TESTING.md: VMware setup (E1000 adapters; filter VM mgmt/WAN/LAN + a client VM on wsa-lan).
- docs/PLAN.md "Certificates": Let's Encrypt (DNS-01) for the box's name; own or company (AD CS) CA for
  HTTPS inspection, off by default.

## Next

1. Owner tests `get.sh` on the VMware VM, then `wsa-bridge apply`; fix what breaks.
2. Phase 3 rest: QUIC Initial SNI (decrypt Initial with the public keys) for `quic = "inspect"`;
   bytes/duration per connection (conntrack events); categories source (see docs/PLAN.md).
3. Web UI (FastAPI, docs/DESIGN.md look): dashboard, activity, policy, lists.
4. Signing key from the owner -> signed releases. Hardware relay test on the real box.
