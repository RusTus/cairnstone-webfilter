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

- guard/: the fail-open guard (Rust, 15 tests, in CI). Health checks -> inline/bypass state machine ->
  parallel-port relay + Linux watchdog backends. Starts, stops and fails in bypass. `relay = none` on VMs.
- docs/VM-TESTING.md: VMware setup (filter VM with mgmt/WAN/LAN adapters + a client VM on segment wsa-lan).

## Next

1. Owner is testing in a VMware VM first; hardware fail-open is lower priority until moving to the real box.
2. Build the installer skeleton (`get.sh`, `install.sh`): checks Debian 13 / root / x86-64, installs
   packages, detects interfaces and suggests mgmt/WAN/LAN, never touches the SSH session's network.
3. Bridge setup (WAN+LAN -> br0) applied from the web UI / CLI with automatic revert if the admin loses access.
4. Then DNS filtering + block page (phase 2).
