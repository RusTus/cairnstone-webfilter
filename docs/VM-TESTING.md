# Testing in a VMware VM

The filter sits between a router (WAN side) and the clients (LAN side). In VMware that is three network
adapters on the filter VM, plus one small client VM behind it.

```
  your network ── [mgmt]  filter VM  [WAN] ── VMware NAT (acts as the router, gives internet)
                                     [LAN] ── LAN segment "wsa-lan" ── client VM
```

## VMware Workstation

1. **Create the filter VM:** Debian 13 netinst ISO, guest OS "Debian 12.x 64-bit" (or newest Debian listed),
   2 CPUs, 4 GB RAM, 20 GB disk. Install Debian minimal: **only "SSH server" and "standard system
   utilities"**.
2. **Network adapters** (VM Settings > Add > Network Adapter, until there are three):
   - Adapter 1 - **Bridged**: management (SSH and web UI from your PC).
   - Adapter 2 - **NAT**: the WAN side. VMware's NAT network plays the router and gives internet access.
   - Adapter 3 - **LAN Segment** > LAN Segments... > Add **`wsa-lan`**: the LAN side.
3. **Client VM:** any small OS (Debian live, Windows, Ubuntu desktop) with one adapter on LAN Segment
   **`wsa-lan`**. Once the bridge is on, it gets its address from VMware's NAT DHCP *through* the filter -
   that proves the bridge works.

Adapter order matters: Debian names them in this order (e.g. `ens33`, `ens36`, `ens37`). The installer shows
each interface with its MAC address; compare with VM Settings > Network Adapter > Advanced to be sure.

**WAN and LAN must be on different networks.** If both are Bridged (or both NAT), the filter's bridge joins
the network to itself: a loop that floods it and can take down the host PC's network. `wsa-bridge apply`
tests for this and refuses.

**Adapter type:** use **E1000** (Intel 82545EM, Linux `e1000` driver), the VMware default. The real
appliances use Intel I210 (`igb`). Nothing in the filter depends on the driver: the bridge, nftables and
NFQUEUE work the same on both. Later XDP features fall back to generic (slower) mode on E1000, which is
fine for testing; performance numbers only count on the real hardware. The same applies when a bare-metal
appliance is converted into a VM.

## VMware ESXi / vSphere

Same three networks as port groups (management, a WAN port group with a route to the internet, an isolated
`wsa-lan` port group). On the **WAN and LAN port groups**, set Security: **Promiscuous mode, MAC address
changes and Forged transmits = Accept**. Without that, ESXi drops the client's frames that the filter bridges
(they carry the client's MAC, not the filter VM's).

## Not testable in a VM

Hardware bypass relays and the hardware watchdog. In a VM the fail-open guard runs with `relay = none`;
software bypass and health checks still work. Hardware fail-open is tested later on the real box.

## A test round for the new features

After installing (or updating: run the get.sh command again), from a browser on the management network:

0. Diagnostic report: Status page, "Make the report" (or `sudo wsa-report`). It should say "Virtual machine
   (VMware, Inc. ...)", list the three ports with their roles, and show no MAC addresses. Paste it into the
   conversation to start.
1. Sign in as an administrator: the **Getting started** checklist opens. Block threats there and pick a mode.
2. **Sign-in** page: turn on two-step sign-in with a phone app, sign out, sign in again with a code.
3. On the filter VM, add a help desk account (`sudo adduser desk` and `sudo adduser desk wsa-viewer`); sign in as
   it in another browser: pages show, "Read only" in the top bar, saving anything is refused.
4. On the client VM, open a blocked site: the block page offers **Ask for access**. Send a request; it shows on
   **Requests** (and the wall screen). Allow it: the site opens on the client within a minute or two.
5. **Alerts** page: set up email (a real mailbox), Send a test; turn on the summary report and press
   **Send one now**. Optional: a syslog server on another VM (for example `rsyslog` listening on UDP 514).
6. **Backup** page: download a backup with a passphrase, change something, restore it.
7. Update by running the get.sh command again: settings stay, the Backup page lists the previous version.
8. **Admin log**: everything above is listed, with sign-ins.
