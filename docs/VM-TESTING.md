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

## VMware ESXi / vSphere

Same three networks as port groups (management, a WAN port group with a route to the internet, an isolated
`wsa-lan` port group). On the **WAN and LAN port groups**, set Security: **Promiscuous mode, MAC address
changes and Forged transmits = Accept**. Without that, ESXi drops the client's frames that the filter bridges
(they carry the client's MAC, not the filter VM's).

## Not testable in a VM

Hardware bypass relays and the hardware watchdog. In a VM the fail-open guard runs with `relay = none`;
software bypass and health checks still work. Hardware fail-open is tested later on the real box.
