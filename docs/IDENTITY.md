# Identity model - people and devices

Every connection is always attributed to a **device**. It is also attributed to a **person** when we can
prove who is using that device. The two halves get different controls:

| | Authenticated (people) | Unauthenticated (devices) |
|---|---|---|
| Examples | Domain laptops, signed-in staff on Wi-Fi, users who signed in at the portal | IoT, cameras, printers, TVs, consoles, guests' phones, servers, anything new |
| Policy comes from | The person's groups (LDAP/AD, Entra ID, Google, local) | The device's class, trust level and network zone |
| Default stance | Allowed by role, audited per person | Least privilege: only what that kind of device needs |
| Reports | Person timeline across all their devices | Device timeline with "normal vs new" behaviour |

## Objects

- **User:** from a directory (Active Directory / LDAP, Microsoft Entra ID, Google Workspace) or created on the
  box. Has groups. A user can own devices.
- **Device:** identified by MAC address (when the box can see it), DHCP name and fingerprint, OS / type
  fingerprint, and the IPv4/IPv6 addresses it uses. Has a **class** (laptop, phone, printer, camera, IoT,
  server, console, unknown...), an optional **owner** and a **trust level**:
  1. *Managed* - company device, its users authenticate.
  2. *Registered* - known and named, owned by a person or assigned to a role (e.g. "lobby camera").
  3. *Recognised* - automatically classified ("probably an HP printer") but not approved by an admin.
  4. *Unknown / new* - first seen recently; quarantine policy applies.
- **Binding:** "user U is using device D (or address A) from time T1 to T2", with the **method** that proved
  it and a **confidence**. Bindings expire on logoff, address change, lease expiry or inactivity.
- **Zone:** a network segment (VLAN or subnet) with its own baseline policy - staff, guest, IoT, servers.

## Device detector (what a device is, without any sign-in)

`wsa-sense` listens on the LAN port and **sends nothing**. A kernel socket filter passes it only the
announcements devices make anyway, and it keeps one record per MAC address (`/var/lib/wsa/sense/devices.json`),
written only when something new is learned:

- **DHCP** (v4 and v6): the name the device gives itself, its vendor tag (`MSFT 5.0`, `android-dhcp-14`), the
  order it asks for options in (an OS hint), and from the server's reply the address it got.
- **mDNS / Bonjour**: names ("Rob's MacBook Pro"), models (`MacBookPro18,1`), services (AirPlay, printing, Cast).
- **NetBIOS name registrations**: Windows computer names and workgroup/domain.
- **SSDP / UPnP**: product strings of TVs, streamers, consoles, printers.
- **ARP**: which IP address each MAC uses now. **IEEE MAC prefixes**: the maker (downloaded daily). A
  locally administered MAC is reported as a private (randomised) address.
- In the web UI, **lookups** add clues (Windows checks msftconnecttest.com, Apple captive.apple.com...).

Admin-given names are stored by MAC when it is known, so they follow a device across DHCP address changes.

**Opt-in (off by default): "Identify new devices"** (sense/wsaidentify.py, service wsa-identify; switch on the Devices page,
"Identify" button per device) - one small burst per new MAC, results saved in identify.json:
reverse DNS at the company DNS server, NetBIOS node status, mDNS device-info query, UPnP description
fetch, SNMP sysName/sysDescr, SMB negotiation + NTLM challenge (Windows version, domain; no credentials). No port scans or OS fingerprint scans
(security tools treat those as attacks). Manual "Identify again" per device.

Users are **not** learnable this way on current Windows (NetBIOS stopped carrying the user name after XP;
asking a PC who is logged in needs admin rights). Users come from the methods below - first the domain
controller logon events.

## How people get authenticated (most transparent first)

1. **Domain logon events (agentless SSO).** A small collector reads logon events from the Active Directory
   domain controllers (via Windows Event Forwarding or a read-only service account) and binds "user logged on
   at this IP". Users do nothing.
2. **RADIUS accounting** from Wi-Fi controllers, 802.1X switches and VPN servers: "this user authenticated on
   this MAC/IP". Strong and transparent.
3. **Lightweight logon agent** (optional, Windows/macOS/Linux) for shared machines and **terminal servers**
   (many users behind one IP): the agent tells the box which user owns which connections.
4. **Captive portal**: web sign-in with Microsoft / Google SSO, LDAP or local accounts, passkeys supported. For
   BYOD and guests; a person can "claim" their phone once so it stays bound to them.
5. **Browser companion** (managed browsers): reports the signed-in managed profile.
6. **Device ownership**: a registered personal device is attributed to its owner, at a lower confidence
   ("probably Alice - owner of this phone").

Several methods can be on at once; the strongest current binding wins.

## Policy evaluation

1. **Zone baseline and security rules always apply** (threat blocking, bypass prevention, quarantine) - to
   everyone and everything. A person signing in never lifts a security floor.
2. **If the connection has a person:** their group policy decides (categories, apps, schedules, quotas).
3. **If not:** the device's class and trust level decide. A device in an "authentication required" zone
   that has no person gets the **unauthenticated policy** (e.g. portal + basic access only) until someone
   signs in.

## Controls made for unauthenticated devices

- **Learn, then lock:** watch a device (or device class) for a period, build its profile of normal
  destinations and apps, then switch to "allow only this profile" - anything new is blocked or alerted.
  Ideal for cameras, printers, building systems.
- **Quarantine for new devices:** limited access and an admin alert until the device is approved and
  classified (or its user signs in).
- **Per-class templates:** sensible starting policies ("printer: firmware updates and vendor cloud only",
  "smart TV: streaming services, no admin ports").
- **Drift alerts:** a device starts talking to a new country, a new service, at an unusual hour or volume.

## Attribution must be honest (audit)

Every activity in a timeline shows **how** it was attributed and **how sure** we are: "Alice (domain logon,
high)", "probably Alice (device owner, medium)", "unattributed - shared kiosk". Reports never present a guess
as a fact. The binding history itself is kept and is part of the tamper-evident log, so an auditor can see who
was bound to an address at any moment and why.

## Pitfalls to design for

- **Where the box sits decides what it can see.** If clients are behind a router or a layer-3 core switch,
  every packet carries that router's MAC, not the device's. Then device identity comes from IP plus data we
  pull in: DHCP server leases, switch/router ARP and MAC tables (SNMP or API), Wi-Fi controller data.
- **Terminal servers / Citrix / NAT behind another device:** one IP, many people. Needs the logon agent or
  the upstream device's logs; otherwise shown honestly as "shared address".
- **Random MAC addresses** on phones (private Wi-Fi addresses): usually stable per network, but they can
  rotate. Recognise devices by fingerprint and DHCP data as well, and let users re-claim via the portal.
- **IPv6 privacy addresses:** a device uses several addresses that change; map them to the device through
  neighbour discovery (NDP) and DHCPv6 snooping.
- **Stale bindings:** a laptop goes to sleep, the IP gets reused by another device. Bindings expire on
  lease/address change and logoff events, never just "last seen".
