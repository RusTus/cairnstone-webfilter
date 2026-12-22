# Administrator's guide

How to install, set up and run the web filter day to day. Every page in the web interface also has (i) icons
that explain its settings in plain words.

## 1. What it is

A box that sits between your router and the rest of the network, as a transparent bridge. Every device's traffic
passes through it; the filter looks at the names of the sites devices ask for (DNS) and at the site name in
secure connections (TLS and QUIC), blocks what the policy says, and logs what happened. Nothing has to be set up
on the devices.

If the filter or the box fails, traffic carries on unfiltered (fail-open): on supported hardware a bypass relay
connects the two ports directly; on other machines the filter steps aside in software. The wall screen and alerts
say so when it happens.

## 2. Installing

You need an x86-64 machine with at least two network ports (three is best: one for managing the box, two for the
bridge), 4 GB of memory or more, and a fresh minimal Debian 13 (trixie) install with SSH.

1. Install Debian 13 minimal. Give the management port an address you can reach.
2. As root (or with sudo), run:

   ```bash
   wget -qO- https://raw.githubusercontent.com/RusTus/cairnstone-webfilter/main/get.sh | bash
   ```

   The installer never touches the network port you are connected through. Running it again later updates the box
   (see section 9).
3. Choose the bridge ports. `ip -br link` lists the ports; the WAN port goes to the router, the LAN port to the
   network's switch:

   ```bash
   sudo wsa-bridge apply WAN_PORT LAN_PORT
   ```

   Check that devices still reach the internet, then make it permanent within 2 minutes (otherwise it undoes
   itself, so a mistake cannot cut you off):

   ```bash
   sudo wsa-bridge confirm
   ```

4. Open `https://BOX-ADDRESS:8443/` (the box's own screen shows it, section 2a) and sign in (section 3). The browser warns about the certificate until you
   give the box a real one (Settings, Web interface, "Box certificate").

Hardware checks (the bypass relay, the watchdog) are never run by the installer: they are separate, opt-in steps
(docs/HARDWARE.md).

## 2a. The box's own screen

A screen and keyboard on the box show, without signing in: the web address to open (with its port), the web
certificate's SHA-256 fingerprint (compare it with the one your browser shows the first time), the management
port with its address, gateway and DNS, whether the filter is running, which way traffic goes and whether the
hardware bypass is ready, and anything that needs attention. Alt+F2 gives a normal login prompt as always.

**Enter** opens a menu after an administrator signs in (root, or an account in the `wsa-admin` or `sudo` group):

| Item | What it does |
|---|---|
| Network address | The management port's name, DHCP or a fixed address, gateway and DNS. The same as Settings, Network: a change undoes itself after 2 minutes unless you choose Keep. |
| Test the network | Link, gateway, each DNS server, name lookups, HTTPS to the internet and to github.com (updates); ping an address; the neighbours the box sees. |
| Web interface | Its addresses, port and certificate. If "Who may open it" locked you out, **Let any address open it**. Restart it. |
| Admin password | A new password for an administrator on the box; turn off someone's two-step sign-in. |
| Services | Each service's state; restart one, or all. |
| Restart or shut down | Asks you to press Enter twice. |
| Shell | A root command line (type `exit` to come back). |

Everything done here is in the Admin log as "NAME (console)". After 10 minutes without a key the menu signs out.
Five wrong passwords lock the sign-in for a minute (longer after more).

It is drawn in the web interface's colours with a font sized to the screen. `sudo wsa-console off` puts the plain
login prompt back on the first screen (kept through updates), `sudo wsa-console on` brings this screen back. An
administrator can also run `sudo wsa-console` over SSH to see the same screens.

## 3. Who can sign in

The web interface uses the box's own system accounts, with their normal passwords.

| Role | Who | Can do |
|---|---|---|
| Administrator | `root`, members of `sudo` or `wsa-admin` | everything |
| Help desk (read only) | members of `wsa-viewer` | look at every page except secrets; change nothing except their own two-step sign-in |

To add an account, on the box:

```bash
sudo adduser NAME
```

```bash
sudo adduser NAME wsa-viewer
```

(or `wsa-admin` for an administrator). The **Sign-in** page lists who can sign in.

**Two-step sign-in.** On the Admin accounts page each person can turn on a code from an authenticator app on their phone,
on top of the password. Scan the QR code, type the code the app shows, and keep the 8 recovery codes somewhere safe:
each works once if the phone is lost. An administrator can reset it for someone (Admin accounts page, Reset).
Recommended for every administrator.

After 5 wrong sign-ins from one address, that address waits 15 minutes.

## 4. Getting started

The first time an administrator signs in, the **Getting started** checklist opens. It checks, live from the box:

1. the network bridge is up and confirmed;
2. threats are blocked (malware, phishing, crypto mining are recommended; content categories as your rules require);
3. how strict to start: **Audit only** (nothing is blocked, you see what would be) or **Live** (each category
   blocks, warns or monitors as set). A new box starts in Audit only; a common start is a week of that, then Live;
4. alerts are set up;
5. your two-step sign-in;
6. a downloaded copy of the settings.

Press **Finish** when done (you can finish early). It can be opened again from the bottom of the Status page.

Above the steps, **Ready to go live?** checks everything that matters before the box goes inline on a production
network (or moves from Audit only to Live): the bridge, WAN and LAN the right way round, traffic through the filter,
the services, the hardware bypass, the threat lists, the clock, a recent backup and the hardware. Red lines stop going
live; amber lines are worth a look. It only reads. The full checklist, with a quick test and how to go back, is in
[GO-LIVE.md](GO-LIVE.md).

Below it, in Audit only, **What blocking would stop** lists the sites that would have been blocked in the last 24
hours, per policy group, most devices first. **Allow** puts a site on that group's Always allow list (administrators);
malware and phishing sites are never offered. Clear the list of what people need for work, then switch to Block.

## 5. The policy

**Policy** page. One or more groups; a device can be put in a group two ways ("Applies to"):

- **By who**: Active Directory groups (signed-in users, with the domain controller script: Logged-on users page) or device
  names with `*` patterns (`KIOSK-*` is every kiosk). The group follows them anywhere on the network; its addresses
  then only limit where it applies (empty, or 0.0.0.0/0 and ::/0, means everywhere; a site's subnet means only
  there). Example: Kiosks (`KIOSK-*`), Mechanical engineers (AD group). A device's name for this is the name saved
  on the Devices page when there is one (only that), else its name in the domain while current: signed in within the
  last day. Names a device announces itself never count.
  **The group follows the device, never the address.** On the LAN the device is its network card: when another card
  turns up at an address, the name in the domain and the person signed in there are dropped for it at once; when a
  known card gets a new address (DHCP), its name and person go with it straight away, until a newer sign-in says
  otherwise. On a VPN tunnel address (with the FortiGate tunnel events, Settings, VPN users), only a sign-in during the
  tunnel there now counts, and it ends with the tunnel; without tunnel events, the time rules alone. The device page
  shows the group the filter uses now and **Group from** (for example "domain sign-in by PC-0042 with this network
  card at its previous address, 3 hours ago"), with why a name or person seen there is not used.
  **The agent comes first.** A PC with the Cairnstone Agent tells the box its name, network cards, addresses and who is
  signed in: when it starts, at once when any of them changes (a new address, a VPN tunnel, a sign-in or out) and
  every 5 minutes. While it is fresh this beats the domain controllers' sign-ins ("Group from: the agent on PC-0042");
  with nobody signed in, an earlier logon there no longer counts; with several people on a shared PC, the logons
  decide. After about 10 minutes without a word (the agent stopped, the PC left) the other sources count again, and
  its word is dropped at once when another network card is at the address or a VPN tunnel there began after it spoke.
- **By address**: no AD groups or names, only addresses or subnets. Example: Printers 172.16.1.0/24, Phones
  172.16.2.0/24. The most specific match wins.

Groups chosen by who come first, in order from the left (**Move left** changes the order); then the addresses; a
device that fits nothing gets the catch-all group (Everyone, 0.0.0.0/0). A new group starts with the whole network;
under the boxes it says how many of the devices seen this week the group gets, and warns when that is all of them.
Per group: categories to block, Always allow and
Always block lists, SafeSearch, and protection switches (encrypted DNS, QUIC, browser bypass). The **Audit only**
switch at the top applies to the whole box, every group included; a new box starts in Audit only. When it is off the
page shows a green **Live** badge. Each group also has its own **Audit only** switch (under Protection), to try one
group's settings while the others are live; its tab then shows an **Audit** badge. In Audit only nothing is blocked,
no warning page is shown and SafeSearch is not forced: what would be blocked or warned about is logged as "Would
block". Monitor still logs as Monitor.

**Apps** (the card under the others): programs and services the filter recognises, about 40 of them, grouped by
kind (file sharing, remote access, VPNs, games, messaging, video and social, work). Ticking one for a group stops:

- its **websites**, by site name (in DNS and in the HTTPS/QUIC handshake), and
- the **connections the program makes itself**, recognised by how it starts talking (its protocol greeting):
  BitTorrent, SSH, Remote Desktop, OpenVPN, WireGuard, TeamViewer, Minecraft. Not by port, so another program on the
  same port keeps working, and an app moved to an unusual port is still caught. Only connections to the internet
  count: to private and internal addresses (10.x, 172.16-31.x, 192.168.x, 100.64.x, IPv6 unique-local), such as
  another site over a site-to-site VPN or a server in the building, apps are not detected or blocked this way.

Each app says how it is recognised and what else may stop working when it is blocked. **What would this break?**
(also opened when you tick an app) shows what the filter saw from that group in the last 7 days: connections, which
devices, how they were recognised, and which protected apps the same devices use. **Undo** puts it back.

**Also by port (rough)** is off unless you turn it on for an app. It catches the app when nothing else does, but
also any other program on those ports; the panel shows a red warning and what the port alone matched this week.

**Protected apps** (Teams, Zoom, Webex, Microsoft 365, Google Workspace, Slack, system updates) are checked first:
no other app rule, port match or category stops them (their published address ranges and the addresses their names
resolve to). A group can still block a protected app by ticking it, after a confirmation. Change which apps are
protected with the switch in the panel (admins; /etc/wsa/apps.json).

**Often abused** apps: remote-control programs and tunnels that scammers talk people into installing, or that
attackers use to keep a way in (AnyDesk, ScreenConnect, UltraViewer, Quick Assist, NetSupport, VNC, ngrok...), plus
crypto-mining programs (recognised by the Stratum protocol, even without a site name). The red bar at the top of the
card blocks them for the group in one click; untick the ones your IT company uses. Better: keep them blocked and add
your IT company's server under **Except** in the app's panel (one site name or address per line, like
`ourmsp.screenconnect.com`): connections there are never stopped by that app's rules. Each app shows how many devices
used it this week.

Alert: **Remote-control program in use** (Alerts page, Security, default Serious) shows on the wall screen when a device
uses one of these, blocked or not: a scam may be going on right now. Marked as handled, it stays quiet for a day.

Your own IT company's tool (TeamViewer, say): tick **Our IT tool (no alert)** on its tile. The tick is for the whole
box (every group) and saved at once. The program then raises no remote-control alert (wall, email, phone, webhook)
while it is allowed or monitored; its use still shows on the device timeline and in Activity. A group that sets it to
Warn or Block (or would, in Audit only) still raises the alert. Nothing is ticked out of the box; the tick shows in
the Admin log and goes into backups (wall.json).

In **Audit only** app connections show as "Would block" in Activity. Set to **Warn**, an app's websites show the
warning page; a program's own connections have no page to show, so they are blocked. Try new app blocks in Audit
only first.

**Downloads** (Policy, a card per group): stop downloads of **programs** (.exe, .msi, installers, .apk, .dmg),
**scripts** (.js, .vbs, .ps1, .bat, .hta, .lnk), **disk images** (.iso, .img, .vhd) and **password-protected archives**
(encrypted .zip, which virus scanners cannot look inside). A file is recognised by the name the site gives it, the type
it declares and its first bytes, so a renamed program is still a program; a page's own scripts and pictures never
count. Only downloads the box can see are checked: HTTPS from groups with HTTPS inspection on, and plain HTTP through
the proxy. A blocked download shows the block page with the file name (also when set to Warn); in Audit only it shows as
"Would block" in Activity, with the file name. The wall shows them as "download" alerts (warning; change the level
under Wall screen settings).

**What happens** (the box on every content category, app and download type; only the four security categories do
not have it): one setting per item, for that group. **Block** (the block page; a ticked tile starts on Block),
**Warn** (warning page with Continue), **Monitor** (allowed, logged as "Monitored", in reports and wall alerts) or
**Off** (the same as unticking). Example: Staff blocks most things, warns on social networks and only watches games.
On an app it covers its websites and its own connections; a program's own connection and a download have no page to
continue from, so Warn blocks those (Monitor lets them through, logged). Security categories cannot be changed:
always blocked; if one is wrong, put that site on Always allow. "Why?" in Activity shows which setting was used.

**IoT devices** (Devices page, **Mark as IoT**; the box suggests likely ones: TVs, Chromecasts, printers, camera makers'
cards): things nobody signs in on go to the **IoT** policy group, made the first time you mark one. It has no content
categories, apps, warnings, schedules or limits, allows encrypted DNS and QUIC, and is never asked to sign in; malware,
phishing, crypto mining and security threats stay blocked and everything is logged. A device is followed by its network
card (MAC address), so it stays IoT when its address changes; it must be on the inside of the box. IoT comes before all
other groups, whoever is signed in. Its own Always allow and Always block lists still work. Because IoT devices have
their own group, blocking something for people never breaks a Chromecast. "Why?" for an IoT device says so.

**New devices wait** (top of the Devices page): turn it on and choose a policy group (Guests or Lockdown, say). A
device first heard after that goes to that group, whoever signs in at it, until you **Let it in** (on its page, or
**Let all in**) or choose its What it is. Devices known before are not affected. By MAC address, so only devices the
device detector hears (inside the box, same network); phones with a private Wi-Fi address can look new again after
forgetting the network. The New device alert says when one is waiting.

**What it is** (one setting per device: **Normal**, **IoT** or **Server (shared sign-ins)**): the same drop-down is on
the device's page and on each computer line in **Logged-on users**, and both change the same thing. IoT puts the
device in the IoT group (needs its MAC address). Server adds the device (by MAC, else address) to the Servers list on
the Users page, so people signing in there don't move it into their group. A device is one of these at a time.

**Add group** offers templates: a copy of the group you are on (everything it does: each category's and app's action,
Always allow and Always block, schedules, limits and switches; who it is for starts empty), **Guests** (guest Wi-Fi: security, adult, gambling,
dating, illegal downloads, VPNs and new sites blocked, SafeSearch on, 2 GB a day per device), **Lockdown** (allow list
only) and **Staff** (security categories only). Templates start with nobody in them: give them addresses, Active
Directory groups or device names before saving.

**Allow list only** (the Always allow card): lockdown for exams and kiosks. Every site not on the group's Always allow
list is blocked ("Not on the allow list"). Names on your own network keep working (computer names, reverse lookups,
.local, .lan, .internal, .corp, .home, .intranet); put a public-style domain name like corp.example.com on the list (the
Lockdown template does it from Settings, Directory). Protected apps (updates, Microsoft sign-in) keep working. People
can still ask for a site from the block page.

**Schedules** (the Schedules card, per group): change what a group blocks at times of day. A schedule has days, a
start and an end time, and either **Also block** (more categories while it is on: social networks during lessons) or
**Allow** (categories the group normally blocks: games at lunch). Outside its times the group's own categories apply.
Times are the box's clock (Settings, Time). A schedule that ends before it starts runs past midnight (22:00 to 06:00 on
Friday is Friday night into Saturday morning); 00:00 to 00:00 is the whole day; no days ticked is every day. When
schedules overlap, blocking wins. Security categories always stay blocked, and the Always allow and Always block lists
apply at all times. Each schedule shows "On now" or "Off now"; the "Why?" trace names the schedules that were on.

**Time and data limits** (per group): a daily allowance per device, in minutes, megabytes or both, for some categories
(games, social networks) or for all traffic. When a device has used one up, those sites are blocked for it until
midnight (box clock); the block page says "Daily limit used up". The card shows today's use per device. Time is
counted roughly: a minute counts when the device looked up or was connected to one of the sites in it; data is counted
from connections as they end. Limits go by device address, and the Always allow list still wins.

**Trusted download sites** (the button on the Downloads card; for all groups): the vendors' own download servers
(Microsoft's ISO and update servers, Ubuntu, Debian, Fedora, Apple, Google, Adobe, Dell, HP, Lenovo, NVIDIA...) are
never checked, however big the file. Add your own suppliers' download sites there, or take a built-in one off. Never add
sites where anyone can upload files (GitHub, OneDrive, SharePoint, Google Drive, Dropbox, Discord): scammers put their
files there because the names look safe, and the box asks twice before adding one. To let one site's downloads through
for one group only, put the site on that group's Always allow list.

**Virus scanning** (Intrusions page, "Virus scanning" card; for everyone; off by default): ClamAV, the free
open-source virus scanner, checks files as they are downloaded, where the box can see them (HTTPS from groups with
HTTPS inspection on, and plain HTTP through the proxy). Turning it on downloads the virus database (a few minutes);
it then updates itself every few hours. It needs about 2 GB of memory (the box asks first if it has less). Files up
to 25 MB are held until scanned and then delivered, or replaced by the block page naming the file and the virus;
bigger files and files from trusted download sites pass straight through, so a large Windows or Linux image never
waits. Pictures, pages and a page's own scripts are not scanned. It never stops traffic by failing: when the scanner
is down, busy or slow, files pass unscanned and the wall shows "Virus scanning is not running". In Audit only files
with a virus are delivered and reported. Files caught show on the card (last 7 days), in Activity and on the wall
(critical; change the level under What raises an alert). To test it, download the EICAR test file (a harmless file
every scanner reports) from a device that goes through the box.

Category lists are downloaded from their public sources daily (Status page, "Category lists"). Large lists (adult,
security threats, newly registered) need a few hundred MB of memory; the box refuses one when memory is short and
says why.

**Newly registered** (off by default): sites registered in the last 7-10 days, about 2.8 million names, lists by smet.cz
(https://smet.cz/nrd/, CC BY 4.0) and WhoisDS (free list, via https://github.com/cenk/nrd). Scams and malware often use brand-new sites, but so do some honest new shops and
services. Turn it on, add it to a group in Audit first, and look at Activity before blocking. Blocks from it raise a
"warning" wall alert (change the level under Wall screen settings).

## 5a. Settings (time, network, web interface, directory, language, proxy, HTTPS inspection)

**Settings** page (administrators change, help desk can look):

- **Time**: the time zone, and the time servers (NTP). Standard uses Debian's public pool; in a Windows domain,
  list your domain controllers (sign-in matching and Kerberos need clocks within 5 minutes). "In sync" shows the
  clock is kept right.
- **Network**: the management port's address - DHCP, or a fixed address with its network size, gateway and DNS
  servers (what the box itself uses) - and the host name. A new address is tried for 2 minutes: open the box at
  the new address and press **Keep** in the banner at the bottom. If you don't (or can't reach it), the box goes
  back to the old settings by itself. The block page moves with the address. The filtering bridge (WAN, LAN) has
  no address and is not changed here. Only a port set up by Debian's own network settings (ifupdown) can be
  changed; the page says so otherwise.
- **Network, How this box is connected**: **In line** (the bridge, the normal way, everything checked) or
  **DNS server**: one port, nothing rewired. Your DHCP server hands out the box's address as the DNS server; the box
  passes each question on to the DNS servers you list (your domain controllers on a Windows network, otherwise
  the router) and checks the answer for the device that asked, so categories, the block page, safe search and
  per-device logs work. It sees names only (no apps, intrusion detection or site names inside HTTPS), and a device
  set to another DNS server gets around it unless the firewall blocks DNS to the internet. Only devices on private
  networks may ask it. **Gateway on a stick**: one port too; the DHCP server hands out the box as the gateway and
  the DNS server. The box forwards for the devices, sends their traffic on to the router with its own address (so
  the answers come back through it), never sends ICMP redirects, and checks the traffic like on the bridge
  (names, site names in HTTPS, apps, intrusion detection; IPv4 only). If the box stops, the devices' internet
  stops. Not with a bridge set up. Change the DHCP server back before leaving this mode. **Watch only**: a managed
  switch mirrors (SPAN) the router's port, both directions, to a free port on the box (not the management port,
  not in a bridge). The box takes no address there and sends nothing on it; it checks the copies like traffic on
  the bridge and blocks nothing: what a policy would block or warn about is logged as Would block. Intrusion
  detection watches that port too (also in gateway mode, on the one port).
- **Web interface**: its port (8443 standard; a new port is tried for 2 minutes like a new address, Keep in the
  banner), who may open it (any address, or only listed networks; a list without your own address is refused, and the
  block page is never affected), when people are signed out (idle time and longest sign-in), and the box's
  certificate (moved here from the Status page).
  Locked out anyway? From a console: `rm /etc/wsa/web.json` opens it to every address again;
  `wsa-system web-revert` undoes a port change on trial.
- **VPN users**: remote users on the firewall's SSL-VPN get addresses from a pool, and their traffic reaches the
  filter from the firewall, so without this they all look like the firewall. List the **firewall addresses** that may
  send syslog and the **VPN address pools** (`192.0.2.100-192.0.2.200` or `192.0.2.0/24`; tunnel addresses already
  seen are offered with one click). The box listens on its management address only (UDP 5514 unless changed) and keeps
  packets only from the listed addresses; the card shows the address and port to give the firewall, and any address
  whose packets were dropped. On a FortiGate, add a second syslog server (`config log syslogd2 setting`) for the
  SSL-VPN tunnel-up and tunnel-down events (log IDs 0101039947 and 0101039948). The box never connects to the firewall
  or changes it, and nothing is added to the VPN or DNS path. Pool addresses are then named by the person who had the
  tunnel at the time of each event ("VPN: pat", or "VPN user" when nobody is known), never after the firewall, in
  Activity, alerts, reports, Usage for a person and the Intrusions page. The threat checks (first use of a VPN app,
  beaconing, big uploads, DNS tunnelling, look-alikes) and alert grouping count per person, not per address, and
  **Silence… on this device** for a tunnel address silences that person on any address they get. Tunnels are kept
  90 days, and the last 7 days are listed.
- **Elk DNS log** (administrators): when the domain controllers log every DNS question they receive to an
  Elasticsearch (Elk) node, alerts on a DC's lookup that would say "PC unknown" or only "likely: matched by address"
  name the PC from that log instead: the address that asked that DC for the name from 2 minutes before to 30 seconds
  after (questions another DC forwarded, tagged `forwarded`, are left out), shown "from DNS log", with "+N more" and the
  list when several asked. The DC's own questions do not count: when only the DC asked, the alert stays the DC's.
  Remote-control programs (which ask for many of their servers) are looked up by their whole domain. On the wall
  (alerts and Latest blocks), the Intrusions page and in emails and webhooks (fields `match: "dnslog"`, `dnslog`,
  `dnslog_total`). It never holds them up: the wall shows a name not looked up yet a refresh later, an
  email waits 2 seconds at most, and a slow or unreachable node leaves the wording as before. Give the Elasticsearch
  address, an API key that can only read the DNS log index (created with `POST /_security/api_key`, no cluster
  rights, `read` on `logs-dnsquery-*`; the key is never shown again), and the node's CA certificate if it uses its
  own (the connection is always verified). List **DNS relays that are not PCs** with a name: they show by that name,
  never as a PC. **Test** asks for the last 5 minutes and, with a name, who asked for it.
- **Directory**: your Active Directory (or another LDAP directory): the servers' full names, LDAPS or StartTLS
  (always encrypted, the certificate always checked; paste your own CA's certificate, exported as Base-64 from
  certlm.msc), the base DN (found by itself on AD) and a read-only service account. **Test connection** tries what
  is on the form against each server. Then:
  - **Sign in with directory accounts**: members of the administrators groups (or help desk groups; nested groups
    count) sign in with their usual name and password and show as `name@domain`. The box's own accounts keep working.
  - **Look up groups** of signed-in people when the domain controller script did not send them (older copies).
  - The Policy page's AD groups field gets **Find a group in the directory**.
  - **Check a person** shows someone's groups and what directory sign-in would give them.
  - **Sign-in page for other devices**: for phones, Macs, tablets and other devices that are not on the domain
    (so no logon event names their user). Turn on **Offer the sign-in page**; people then open
    `https://<this box>:<web port>/signin` (the block page and the staff status page link to it on devices nobody
    is signed in on) and sign in with their directory name and password. The device then counts as theirs, with
    their groups' policy, for the hours you choose (1 to 12, default 8), until they sign out, or until the device's
    hardware address changes. Domain PCs, servers and domain controllers are refused (their logon decides).
    Wrong passwords are limited (5 per account and 10 per device in 15 minutes). The card lists who is signed in
    where, with **Sign out**. Guest networks must be able to reach the box's web port for this.
    To have phones and laptops open the page by themselves when they join a guest or Wi-Fi network, turn on
    **Ask devices to sign in** on that network's group (Policy). Their "am I online?" checks (captive.apple.com,
    connectivitycheck.gstatic.com, www.msftconnecttest.com and a few others) then go to the block page, which sends
    a device nobody is signed in on to the sign-in page, so the phone shows its "Sign in to network" sheet. Once
    signed in, the checks get the usual answer. A device that does not sign in still browses with the group's policy.
- **Lansweeper**: look devices and people up in your Lansweeper Cloud inventory (Pro or Enterprise plan). Make a
  personal access token in Lansweeper Cloud (open your site, the gear at the top right, API client management, Create API
  client, Personal Access Token; tick the site), paste it, **Find my sites**, choose the site, **Save**, **Test
  connection**. Each device page then has an **In Lansweeper** card (found by network card, then address): make and
  model, serial number, OS, last user, location, warranty, and **Open in Lansweeper**. On the Users page, a person's
  details list the computers Lansweeper saw them last logged on to. Read only; answers are kept 5 minutes. The token
  stays on the box (never shown again) and the box needs HTTPS to api.lansweeper.com. A field Lansweeper does not know
  is left out and named on the tab.
- **Language**: what people on the network see (the block page, the warning page and the access request form) in
  each visitor's own browser language (the default, with English or another fallback when theirs is not built in),
  or in one of English, Español, Français, Deutsch, Nederlands, Português or Italiano for everyone. The browser
  extension's block page (laptops away from the office) follows the same setting. Texts you wrote on the Branding page are shown as written. **Dates and times**: each browser's
  own formats, or one region's (day/month order) and a 12- or 24-hour clock, for the web interface, the wall
  screen, the block page and the summary emails. The web interface itself stays in English.
- **Proxy**: proxy mode, for networks that set browsers to use a proxy (Group Policy, a setup file, WPAD) - where
  the box cannot sit in line, or as well as the bridge. Off by default. It uses the same policy as the bridge
  (groups, categories, lists, SafeSearch, Warn, Audit), by the device's address. Set the port (3128 usual) and the
  networks that may use it (your own only; 0.0.0.0/0 is refused). Browsers find it through the **browser setup file**
  (PAC) at `http://<box>:3128/proxy.pac`, also served as `http://wpad.<your domain>/wpad.dat` once a DNS name
  `wpad` points to the box (or DHCP option 252). The file sends plain names, `.local`, private addresses and the
  sites you list direct, and lets browsers go direct if the proxy is down (fail-open; can be turned off).
  HTTPS is not decrypted: the site name is checked in the request and again in the encrypted connection's own
  handshake. A blocked HTTPS site shows the browser's own "proxy refused" page; a blocked plain-HTTP site shows the
  block page. Proxy connections show on the timeline marked PROXY or HTTP. Group Policy: Edge and Chrome "proxy
  script URL" (PAC URL), or Windows "Use automatic configuration script".
- **HTTPS inspection** (off by default): for managed devices that trust the box's
  inspection CA, the proxy (and, with **On the bridge too**, the bridge) opens HTTPS so it can show the block page for HTTPS sites, apply page-address entries
  (`youtube.com/shorts` in a group's Always allow / Always block lists) and log the pages people open. First the
  **Inspection CA**: either **Make this box's own CA** (then import its certificate into Trusted Root Certification
  Authorities with Group Policy; Firefox needs the ImportEnterpriseRoots policy), or **Request one from your
  organisation's CA** (Active Directory Certificate Services, Subordinate Certification Authority template; paste
  the issued certificate back; domain computers trust it already). The private key is made on the box and never
  shown or downloaded; it only goes into passphrase-encrypted backups. Then choose the **groups inspected** (only
  groups of devices that trust the CA; others see certificate warnings, logged as "untrusted"). **Never inspected**:
  built-in exceptions (system updates, sign-in, calls, Microsoft 365 and its apps, apps that pin their certificates), banks (the Banking
  category list) and your own list (health, HR, legal sites). Sites with an invalid certificate are refused with the
  reason, never passed on. A site that hangs up on the filter's own encryption (it only offers an older kind the
  filter does not speak) is let through unopened for a day, still filtered by its name; the person is told to reload.
  **Block page for HTTPS**: blocked and warned names point to the box's own address, and the filter answers HTTPS
  there itself. Devices in inspected groups get the block page, or the warning page with a working Continue, inside a
  certificate for the site's own name from the inspection CA: no certificate error, even on sites browsers only open
  over HTTPS (HSTS). After Continue, a device that still has the box's address goes on to the real site. Other
  devices, exempt sites and banks get the block page's own self-signed certificate (a browser warning; on an HSTS
  site a warned page cannot be continued there). The HTTPS inspection card shows **HTTPS block pages**: when one was
  last shown with the inspection CA and how many in the last day.
  **Revocation check**: each certificate the box makes for a site says where to check whether it was revoked: a
  list the box signs with the inspection CA every day and the block page serves at
  `http://<block page address>/__inspect.crl` (nothing is ever revoked on it). Browsers do not need it, but programs
  that insist on a revocation check (Windows' own curl, some desktop apps and sign-in windows) refuse a certificate
  without one. Devices must reach the block page address over plain HTTP (port 80). With a CA from Certificate
  Services, its own revocation list (named in the box's CA certificate) must be reachable too, as for any certificate
  that CA issues.
  **Rejected certificate**: a device that refuses the box's certificate is counted only on real evidence. **Certain**:
  it sent an error (unknown CA, bad certificate, access denied) right after the box's certificate. **Likely**: it hung
  up right after the certificate, without an error (counted only when it happens 3 or more times). Sites that cannot
  be reached or close normally after the handshake are not counted. The **Rejected certificate** card on this page
  lists the sites and devices of the last 24 hours with the evidence; a site rejected by 3 or more devices shows
  "Suggested: don't inspect" and a **Don't inspect…** button (adds it to your own list, with a reason, in the change
  history). A device that rejects 3 or more sites is marked "May not have the CA"; its device page shows the same
  under **Inspection certificate**, and the wall shows one warning.
  **HTTP/2**: inspected connections use HTTP/2 when both the device and the site speak it (most browsers and big
  sites do), and HTTP/1.1 otherwise, on their own: nothing to set. HTTP/2 lets a browser send many requests at once
  over one connection, so pages load as fast as without inspection. If a site ever misbehaves only through
  inspection, HTTP/2 can be turned off for all devices as a test: add `"http2": false` to
  `/etc/wsa/inspect.json` and restart the filter (`systemctl restart wsa-dns`). The page keeps that setting when you
  save it; remove the line (and restart) to turn HTTP/2 back on.
  **On the bridge too**: devices that do not use the proxy are inspected as their HTTPS (IPv4) crosses the
  bridge - no proxy settings needed, only the CA. Their QUIC and IPv6 HTTPS are stopped so browsers use IPv4 HTTPS;
  a device's first connection after it is added waits about a second; the sites then see the box's management
  address. Turning it off, or the filter stopping, puts the bridge back as it was at once. Sites signed by your own
  CA (an intranet in the cloud): put that CA in `/etc/wsa/inspect-trust.pem` so they are checked against it.
  **Microsoft 365 tenant restriction** (off while empty): for the inspected groups, only the Microsoft 365 tenants
  you list can be signed in to; personal Microsoft accounts and other organisations' tenants are refused by
  Microsoft. Fill in the allowed tenants (domains or tenant IDs) and your directory (tenant) ID, and/or a tenant
  restrictions v2 policy (`TENANT-ID:POLICY-ID`, from Entra, Cross-tenant access settings). The box then inspects
  Microsoft's sign-in hosts (login.microsoftonline.com, login.microsoft.com, login.windows.net) and adds Microsoft's
  restriction headers, replacing any a device sent. Listing one of those hosts under your own exceptions turns it
  off for that host. Try it with one group first; Entra's sign-in logs show what was refused.

The same from a console: `wsa-system time --zone Europe/London --ntp "dc1 dc2"`, `wsa-system hostname NAME`,
`wsa-system net-apply --mode static --address 192.168.1.5/24 --gateway 192.168.1.1`, then `wsa-system net-keep`
(or `net-revert`).

- **Sites** (several sites, a box at each): the domain controller script sends Active Directory's Sites and
  Subnets about once an hour. Pick this box's site; every other site's subnets then pass through unfiltered (never
  blocked, changed or inspected, left out of reports and alerts), and their lookups are listed in Activity under
  *Show traffic passing through*, with who is signed in there. The Logged-on users page lists those people under *Show other
  sites*. **Don't filter these** adds single addresses or subnets the same way, each
  with a note (a location without its own box, a backup link). Install each box's script on every domain
  controller: each runs as its own task, so every box hears every sign-in, whichever domain controller handled it.
- **Servers** (Logged-on users page): the mail server, remote desktop servers, a firewall checking VPN passwords.
  People sign in *through* them, so the domain controller reports their sign-ins at the server's address. On this
  list a server never takes the last person's policy: their sign-ins are shown beside it, and it is filtered with the
  default policy (or a policy group by its device name). One per line: an address, a subnet or a name (`EXCH*`).

**Domain controllers** (Logged-on users page) show *Connected*, *Not reporting*, or *Late*: still reporting, but
its sign-ins arrive more than 10 minutes late, its clock is ahead of this box's, or it has had none for 4 hours while
another has (check its audit policy). The summary email lists those too.

The script is light on a domain controller: when it cannot reach the box it backs off (up to 10 minutes between
tries), reads at most the last 30 minutes of sign-ins, and writes one warning to the controller's Application log
(source **WebFilter**: 1001 can't reach the box, 1000 working again, 1002 stopped itself for using over 512 MB; the
task starts it again within 5 minutes). **If the box is reinstalled or gets a new key**, scripts downloaded before
cannot connect (a trust error with `-Test`): download the script again and run it with `-Install` on each domain
controller. `-Install` removes every other copy for the same box, under its name or its address, and stops it.

## 6. Watching

- **Dashboard**: today at a glance, and what needs attention.
- **Activity**: every lookup and connection, searchable.
- **Reports**: long-term history (365 days by default), export to CSV.
- **Devices**: every device seen, with names it learned or you gave. Each is tagged **LAN** (behind the filter) or
  **WAN** (outside it), from which side of the box the device detector heard it; the Side menu shows one side only.
  Normally only the router is on the WAN side: anything else there is plugged in outside the filter, and its traffic is
  not filtered or logged.
- **Users**: who is signed in where (with the domain controller script).
- **Why?**: the magnifier at the end of each Activity row, or "Check a site" on a device's page, shows every step
  the filter takes for that device and site: the policy group and why (signed-in user's AD group, device-name
  pattern, or address range), then Always allow, Always block, filter bypass (encrypted DNS) and the category lists,
  with the list entry that matched, its line in the list and where the list comes from. Hover the magnifier for a
  one-line summary. It uses today's settings and says when the result at the time was different.
- **What it needed**: a site that opens blank or half broken usually needs another name that is blocked (fonts,
  sign-in, a payment or video service, a bot check). The puzzle piece on an Activity row or a device's timeline (shown
  only when the site called another site), the bottom of the **Why?** panel and **Check a site** on the Policy page
  show what it called. *Last visit* (from a device) lists each name in order with Allowed or Blocked and what decides
  it today: the category list, an Always allow or Always block entry, or an Always allow that overrides a blocked
  category. *Asked for by its pages* means the filter saw a page of the site ask for it (Referer/Origin, in inspected
  HTTPS or the proxy; kept 7 days). *Blocked while it loaded* lists the last 7 days' blocked ones (ticked when its
  pages asked for them; unticked when only blocked within 10 seconds of opening it on the same device, which may be
  something else on the PC); *Let through* lists the allowed ones. Each has **Allow** (blocked ones) and **Don't
  inspect** (with a reason for the Admin log); **Allow the ticked…** allows several at once. On **Requests**, the
  blocked ones its pages asked for are offered as **Also allow** with the request.
- **Intrusions**: alerts from intrusion detection (off by default; needs about 540 MB of memory). It watches a copy
  of the traffic, so it never slows browsing; when the box is too busy it misses packets instead. **Keeping up**
  (Settings card) shows how many it missed in the last hour, and more than 5% raises a warning on the wall screen.
  **Silence…** on an alert stops a known false positive being raised: on this device, everywhere, or (reputation-list
  rules whose names end in "group" and a number: CINS, Dshield, Spamhaus DROP, Tor, Compromised) **All groups on this
  device**, for a public server the internet scans all day. Inbound and outbound stay separate families. Silenced
  alerts are still listed, marked, and the Silenced rules card has Undo.
  **All IP-reputation rules on this device** silences every group of CINS, DShield, Spamhaus DROP (inbound), Known
  Compromised and 3CORESec at once, for an exposed device such as a VPN endpoint (scan, exploit, malware, command-server
  and Tor rules are never included). A hit still alerts when it is more severe than the one you silenced from, when the
  device itself opened the connection, or when the listed address really connected: Suricata writes a record of each
  connection when it ends to a 32 MB memory-only area (/run/wsaflows, never disk) that the web UI reads and empties,
  and more than 2 packets back (UDP) or an accepted TCP connection with data counts. That last check comes when the
  connection ends: a connection that is still open (a working VPN tunnel) is checked when it closes. Suricata never
  waits for the web UI: if the area fills it drops records and detection carries on. **Connection checks** (Settings
  card) shows how many records were missed in the last hour, and more than 5% raises a warning on the wall screen.
  **Trusted vulnerability scanner** (device page, About this device, administrators): for a scanner such as Greenbone
  that attacks your own network on purpose. Alerts on connections it opens to addresses inside your own networks
  (HOME_NET), and the replies, raise nothing on the wall, by email, webhook or phone; the Intrusions page still lists
  them, marked **Trusted scanner**, with a switch to hide them and a line saying how many were quieted. What it sends to
  the internet still raises an alert, and so does anything other devices start to it. Optional time windows (any days
  and hours, for example Sat 20:00 to Mon 05:00, in the box's time) limit it to the scan times; with none it is always
  on. It follows the scanner's network card when known, else its address. Each change needs a reason and goes to the
  Admin log and the weekly what-changed email.
- **Wall screen**: a big read-only screen for the IT office (off by default; with a secret link, or open on the network).
- **Admin log**: who changed what, and every sign-in (administrators only). Each policy change has an **Undo** button: it puts back
  what that change did (for lists, only the entries it added or took off) and keeps anything changed since. A removed group
  comes back with its settings; the undo is logged too.

**Usage for a person** (Reports, top right): one signed-in person's use over 7, 30 or 90 days, for their manager:
the sites used most, by category and by day, what was blocked or warned about, and their devices. You must say why you
are looking; each view goes in the Admin log with your name, the person and the reason. Time is counted in hours with
some use (the history is kept by the hour). **Print or save as PDF** to hand it on.

## 7. Access requests

When a site is blocked, the block page offers a short form: the person says why they need it (not offered for
security categories). Requests appear on the **Requests** page (with a count in the menu), on the wall screen and in
alerts. **Allow** adds the site to the Always allow list of the person's group (or another you choose); **Decline**
just records it. The form can be turned off on the Requests page.

Several at once: tick the requests (or **Select all**), then **Allow selected** (each for its own group, for the time
chosen) or **Decline selected**. **Also the other waiting requests for these sites** takes in the rest for the same
sites. **Always decline new requests for these sites** declines future requests for them at once, and the block page
stops offering the form there; the **Always declined** card lists them, with Remove.

**What is blocked for me.** People can see their own status: open the filter's address in a browser (or the link
**What is blocked for me?** at the bottom of any block page). It shows their device's policy group, the categories it
blocks and warns about, its daily limits and SafeSearch, and that device's access requests of the last 30 days
(waiting, allowed, allowed until when, declined). Each device sees only its own requests; no names or reasons are shown.
It is updated within a minute of a change.

**Allowing without copy and paste.** The block page shows what matched (the entry on the list, like `casino.example`
for `www.casino.example`). Under the form, **Administrator: allow this site** opens the web interface on an Allow box:
pick the exact site, the entry that matched or the whole domain, and the groups; one click puts it on their Always
allow lists. The link goes to the address you last signed in to the web interface from, and only works after an admin
signs in, so it is safe for everyone to see. It is not shown for security categories.

In **Activity**, blocked, warned and would-block rows have a green tick next to "Why?": it opens the same Allow box.
The "Why?" panel has an **Allow…** button too. Security categories ask once more before allowing. Downloads and used-up
time limits are not allowed this way (use the trusted download sites or the limit itself).

**Allow for a while.** The Allow box and the Requests page ask **For how long**: for good, for 1 hour, until the end of
today or for 1 week. A timed allow comes off the Always allow list by itself when the time runs out. The Always allow
card on the Policy page lists them under **For a while**, with **Keep for good** and **End now**. A site already
allowed for good stays allowed for good.

**On your phone.** **Settings, Phone app** (administrators): each new request shows on your phone as a notification
with **Allow** and **Decline**; the app also lists them with **Allow 1 hour** and **Allow today**. It is the box's own
page installed as an app (Android, Chrome; nothing from a store):

1. **Add a phone** shows a QR code (it works once, for 10 minutes). On the office Wi-Fi or the VPN, scan it with the
   phone's camera, tap **Set up**, then **Turn on** notifications.
2. In Chrome's menu, **Add to Home screen** (or **Install app**).

**The Assistant on the phone.** Tick **Ask the Assistant from the phone** (Settings, Phone app; off unless ticked, and
the Assistant must be on). The app then has **Ask the Assistant**, for any question the Assistant page takes ("all
the intrusion attempts this month", "what has Pat been doing this week"), and **Ask about this** on each request and
alert, which starts the question with who, which device, the site and their reason, so you can look into it before
answering. Follow-up questions carry on from the answer. Questions are asked as the phone's administrator and go in the
Admin log marked with the phone's name. It works on the office Wi-Fi or the VPN only, never through the away port.

**Alerts on the phone.** The wall screen's alerts come to the phone too: critical ones unless you choose more under
**This phone** in the app (Off, Critical only, Critical and serious, Warnings too). Each has quick actions, on the
notification and in the app: **Quarantine** sends the device to the group new devices wait in (Devices page, New
devices wait; choose the group there, the switch can stay off) until you let it in; **Block site** adds the site to
every group's Always block list; **Handled** takes the alert off every screen. Only administrators' phones get them.

The phone gets its own key and answers as the administrator who made the code ("admin (phone)" in Requests and the
Admin log). **Remove** a lost phone in the same list: its key stops working at once. **Test** sends a notification.
The phone must trust the box's certificate for its office address (Status, Certificate).

The notification goes through the phone's push service (Google's, on Android), but the box sends it only an empty,
signed message: the site, the person and the reason are fetched from the box by the phone itself. So the phone must
reach the box: the office Wi-Fi, the VPN, or, when **Answer away from the office too** is ticked (off unless ticked),
the away port (Settings, Browser extension, Away address). Through the away port a phone with its own key can only
see the waiting requests and answer them; the rest of the web interface is never there, and with the tick off the port
refuses phones even when the firewall forwards it.

**Check a site.** At the top of the Policy page, type a site and press **Check**: every group shows Blocked, Warning
page, Allowed or Allowed (monitored), with the reason (the Always allow or Always block entry, or the category list and
line that matched) and an **Allow…** button where it is blocked. It uses the saved settings. Time limits and Continue
depend on the device; the **Why?** check on a device's page covers those.

**Review this list.** Under a group's Always allow list, **Review this list…** shows each entry with its lookups in the last
90 days. Entries nobody used in that time, and entries for sites that are now on a malware, phishing, crypto-mining or threat
list (Always allow beats those lists), come ticked. **Take the ticked off** removes them in one go; nothing is removed by itself.

## 7a. Searches

With HTTPS inspection on, the filter reads what people search for on Google, Bing, YouTube, DuckDuckGo, Yahoo,
Ecosia, Brave and Startpage (Settings, HTTPS inspection, **Log searches**; on by default, only for inspected devices).
Searches show on the device page and its timeline, and in **Reports** (Top searches, Worrying searches).

A search is *worrying* when it matches a topic: self-harm or suicide, violence or weapons, extremism, drugs, or your
own **watch words** (Reports, Worrying searches, Watch words). Matching is by whole words and phrases. Each topic raises
a wall-screen and email alert at the level set under Alerts (self-harm is Critical by default). The wall screen shows
that a worrying search happened and on which device, but never the words unless the viewer is signed in. A match is a
reason to look, not proof.

The browser extension (section 7c) adds searches from Chrome and Edge on the PCs that have it, also where HTTPS
inspection does not reach. They are marked *Browser*; a search seen both ways counts once.

## 7b. Threat detection

**Wall screen** page, "Threat detection" card, and the "Threat detection" levels under What raises an alert. Seven
checks over the last day of traffic; none of them blocks anything:

- **Data hidden in DNS**: a device makes 150+ long, random-looking lookups under one domain in a day (malware and
  data-theft tools hide data in DNS). Block-list and antivirus lookups that look like this are left out.
- **Regular check-ins**: a device contacts a server that at most two devices use, at a steady interval (1 minute to
  2 hours), for 6 hours or more. Malware calls home like this; so do some update and monitoring tools (add them under
  Ignore).
- **Look-alike site**: a name imitating one of **Your domains and brands** (examp1e.com, exarnple.com, example.co,
  example-login.com), or mixing alphabets (a Cyrillic letter in a Latin name; always on). List distinctive names: a
  brand that is an ordinary word matches many unrelated sites.
- **Big upload**: one device sends more than the limit (1 GB by default) to one site in a day; protected apps
  (OneDrive, Google Drive...) are left out.
- **First VPN use**: a device uses a VPN, proxy, Tor or tunnel app for the first time in 30 days.
- **A server is browsing** / **An IoT device is browsing**: a device whose What it is is Server or IoT looks up
  personal sites (social networks, games, dating, gambling, adult, illegal downloads, file hosting). Someone is using
  the server as a PC, or the device is not what it seems. Server: Warning by default; IoT: Info.

A handled detection stays quiet for a day. The checks run every few minutes.

**DNS servers that look up for others** (same card). PCs on a Windows network ask a domain controller, and the domain
controller asks the internet, so the filter sees the domain controller's lookups, not the PC's: Data hidden in DNS,
look-alike names, newly registered sites and the other lookup alerts would all name the domain controller. List the
domain controllers (and a NAS or other server that answers DNS for others) here; the card suggests the ones it can
tell (domain controllers that report, the box's own DNS servers, a device that asks many DNS servers itself). Each
lookup through one is then credited to the device that connected to that name within 30 seconds (2 seconds before
counts too), or to a parent or child of it, never above the registrable domain (example.co.uk, not co.uk;
someone.cloudns.net, not cloudns.net: the Public Suffix List). An alert row shows **via** the server and the
evidence: *matched by name* and the seconds after, or *likely: matched by address* (a connection to an address the
lookup answered; shared addresses make this less sure). Several devices connecting: each is credited (up to 5).
Nobody connecting (a name that does not exist, a lookup with nothing after it, data hidden in DNS with nothing else
sent): the server's own row, marked **via resolver, PC unknown**. Expect that often: a PC that already knows the
address does not ask again, and the domain controller answers a second PC from its own cache without asking out, so
only the first lookup is seen. Intrusion detection alerts on such a lookup (ET DNS rules: a .to or .top name, a
dynamic-DNS service) are credited the same way, with the name looked up shown in place of the outside DNS server;
the Intrusions page lists them on the device, via the server, with any other devices that connected ("also"). A
rule silenced for the server stays silent. Only the alerts change (not the Activity log or reports). Nothing is added to the DNS
path and nothing changes on the domain controllers.

## 7c. Browser extension

An extension for Chrome and Edge, built and signed by the box and put on the PCs by Group Policy (**Settings, Browser
extension**). It reports the pages people open, how they opened them, how long each was in front, the words they search
for, and (with two Group Policy preferences) the Windows user and computer names. It never sends what is on a page or
anything typed into one. Setup steps, every field it sends and what the box keeps: `webui/extension/README.md`.

**Away from the office**: set an away address (the box's public name, for example
`https://filter.example.com:8444`) and forward that port on the firewall to the box's port 8444, with source NAT
off. Only the extension is answered there. Laptops then report from anywhere, each with its own key (one can be
turned off in the list); reports from away are marked *Away* and kept under the laptop's office address. Choose
whether they report while away all the time, only in working hours, or never. When the box cannot be reached the
browser keeps up to about two weeks of reports and sends them later. **Block while away** (off unless ticked) makes
the extension block, away from the office, what the laptop's group blocks, with the box's block page, Warn and Request
access; off, away laptops only report, like Monitor. **What it blocks away** can be *Only security threats*
(malware, phishing, cryptojacking; the group's Always allow list still counts): home use is left alone, and the
laptop is still protected. Details: `webui/extension/README.md`.

## 7c2. Windows agent

The browser extension sees only the browser; the **Cairnstone Agent** sees which program is in front on each Windows
PC (Excel, the ERP, a CAD program), with idle and locked time and, unless turned off, window titles. It never sends
keystrokes, the clipboard, files, the camera or the microphone. Turn it on in **Settings, Agent**, download
`wsa-agent.exe` and the startup script into one folder on a share, and add the script as a Computer startup script
in a GPO. It installs itself as the *Cairnstone Agent* service and does nothing when already up to date. The PCs must
trust the box's certificate; the agent always checks it. Each PC shows in the list (Reporting, Agent silent, Off), and
each device's page gets a **Programs in front** card. Laptops keep reports for up to two weeks while away.
**App catalogue** (same page): the kind of each program (Office, Business, Games...), built in for common programs;
pick a kind for an Unknown one or change a built-in one. Each policy group marks the kinds as Work, Neutral or Not
work (Usage for a person, What counts as work), and programs then count in the work score next to the extension's
sites; idle and locked time are shown apart. **Screenshots** (same page) are off unless turned on for a policy group: one at a random moment in each period
(every 5 to 30 minutes) while the person is at the keyboard, kept 14 days (per group, and per person in Usage for a
person), seen only by administrators with a reason in the Admin log: in Usage for a person, or on the device's page
(a **Screenshots** card above the timeline when the device has some in the period chosen, with their number;
**Show screenshots** asks why). Password managers, excluded sites and categories
(personal email, health portals, banking), private browser windows and browser pages the extension did not report are
never kept. Tell staff first: several US states require written notice of electronic monitoring (for example New
York, Connecticut and Delaware); the agent shows the notice text at each sign-in, and checking it is yours. To test
capture on one PC: `wsa-agent.exe shot test.jpg`. **On a switch** (per group, off by default) adds one when the person
moves to another program or browser tab and stays there 15, 30 or 60 seconds: at most one per program or tab in 15
minutes and 6, 12 or 20 an hour; these are marked "on a switch" in the viewer and on The day. **What is on screen** (per group, each off by default): one when a program or site that counts
as Not work is in front for the first time that day, when one stays in front 10, 20 or 30 minutes (and again each time
as long), or when a window title holds a word from the Search terms list; the box asks the agent, which takes it only
while the same program is still in front. Remove it from a PC with `wsa-agent.exe uninstall` (add `--purge` to delete its queue too).

**Inspection CA on PCs**: the agent is sent the box's HTTPS inspection CA and checks whether the PC trusts it (Windows:
the computer's Trusted Root and Intermediate stores, Group Policy copies included; Mac: the System keychain and its
trust settings; revocation is not checked), when it starts, once a day and as soon as the CA changes. Each device page
shows **Inspection CA**: Installed, Not installed or Chain incomplete (a certificate between the box's CA and your root
is missing on the PC). Devices has an **Inspection CA** filter, the HTTPS inspection page a summary by policy group,
and the wall one warning for PCs in inspected groups without it.

**Agents** (in the menu): every PC with the agent at a glance, for today or the last 7, 14 or 30 days. Each PC's
time at the keyboard counts as Work, Neutral or Not work by the settings of its policy group (as in Usage for a person),
and the PCs are ranked by their share of work, most or least productive first (a PC needs an hour at the keyboard in
the period to be ranked). The page also shows the programs used most across all PCs, the not-work programs and sites
that take the most time, the busy hours, each PC's usual first and last activity, idle time, time kept awake while
idle, and agents that are silent, turned off, out of date or (Macs) without Screen Recording. The ranking is by PC: a
shared PC mixes people. Each view needs a reason and goes in the Admin log.

**The day** (Usage for a person, for one day at a time): every change of program, window or browser tab to the
second, as a strip coloured Work, Neutral or Not work (idle and locked apart) with the screenshots marked on it, and a
table of each stretch. A browser stretch counts by the page the browser extension saw in front. Idle starts when the
keyboard and mouse stopped, not two minutes later. PCs with an agent older than the timeline show the day from their
minute reports until they update. Each look goes in the Admin log with the reason. The agent also counts input, as
numbers only (key presses, clicks, wheel turns; never which keys), shown per stretch. **Kept awake**: time when only
mouse movement (10 minutes or more with no key, click or scroll) or input made by a program kept the PC looking used,
as a mouse jiggler does; it counts as idle and is marked in amber. While the PC is used through Remote Desktop, input
made by a program counts as the person's (through Remote Desktop their own typing can look made). **Summary** (when the Assistant is on, Settings,
Assistant): the Assistant writes a few lines on the day from its stretches and window titles, never the screenshots,
with names hidden from it when the Assistant hides them. Written to the Admin log with your reason; check it against
the day before acting on it.

**As an .msi** (instead of the startup script): **cairnstone-agent.msi** on the same page, built by the box with its
address and the enrolment token inside, and signed with your code-signing certificate when one is uploaded. Group
Policy: Computer Configuration, Policies, Software Settings, Software installation, New, Package, from a UNC path the
computers can read, **Assigned**; it installs at the next restart. Intune: Apps, Windows, Line-of-business app. It
installs the service exactly as the script does (never over a newer agent); removing the package (or *Remove* in the
GPO, *Immediately uninstall*) removes the agent and its data. Program updates still come from the box by themselves:
redeploy the package only after a new enrolment token. 64-bit Intel/AMD PCs; ARM PCs use the startup script.

## 7c3. Signing the agent, updates, antivirus and Remote Desktop servers

Trying it on a few PCs first: docs/AGENT-PILOT.md, step by step.

**Code signing** (Settings, Agent). Upload a code-signing certificate with its private key (.pfx) and its password.
From your own Active Directory Certificate Services: duplicate the **Code Signing** template, allow the private key
to be exported, publish it, request a certificate as an administrator (certmgr.msc, Personal, Request New
Certificate) and export it with the private key (AES256-SHA256). A bought code-signing certificate works the same way
if its key can be exported. The box then signs `wsa-agent.exe` for every download and every update. The private key
stays on the box, readable by root only, and is never in a backup: upload it again after moving to new hardware.
For an internal certificate authority, put the code-signing certificate in **Trusted Publishers** for the computers
by Group Policy (Computer Configuration, Policies, Windows Settings, Security Settings, Public Key Policies).

**Updates.** With a certificate and **Update PCs by themselves** on, a PC with an older agent fetches the new one from
the box, checks its size, checksum and signature (signed by the same publisher as the agent it runs), tries it, and
goes back to the old one if the new one does not start. The PCs list shows **Older** beside each PC still to update.
An agent that was installed unsigned never updates itself: put the signed program (downloaded after uploading the
certificate) on the share once, and the startup script replaces it; after that, updates come from the box. The
startup script never puts an older agent over a newer one, so an old copy on the share does no harm. To check a file
by hand: `wsa-agent.exe verify wsa-agent.exe` shows who signed it.

**Antivirus and application control.** A program that watches windows and can take screenshots is the kind some
security tools question. Allow it by **publisher** (the certificate above) where the tool can, so the rule keeps
working across updates; otherwise by path, `C:\Program Files\Cairnstone\Agent\wsa-agent.exe`. Its data folder
is `C:\ProgramData\Cairnstone\Agent\` (the update is staged there, in `update`). Microsoft Defender: an exclusion
for the program, and for Attack Surface Reduction rules an exclusion for the same path. AppLocker or WDAC: a publisher
rule for the certificate. Other antivirus products: an allow rule for the signer or the path.

**Remote Desktop servers.** Install the agent on the server as on a PC. It runs one helper in each signed-in session,
so each person's programs, idle and locked time are counted for that person, not for the server. A disconnected
session is not counted (nobody is at it). All sessions share the server's one address, so the device's page shows them all; Usage for
a person keeps them apart. Screenshots, when on, are taken per session, of that session only.

## 7d. Category corrections

The category lists are public and sometimes wrong (a magazine listed as Adult). **Status, Category corrections**: check
a site, pick the right category or *No category*, and **Correct**. It counts for the site and everything under it, in
every group, straight away, and stays through the nightly list downloads. The why-was-it-blocked steps say when a
correction decided a category, and offer administrators a *Wrong category?* link. To let one group in without changing
the category, use that group's Always allow list instead. Pages under the site that a security list names (malware,
phishing and the like) stay blocked: correcting a hosting site does not open the bad pages people put on it.

The filter also ships a short list of **built-in exceptions** (`dnsfilter/exceptions.txt`): ordinary services the
public lists catch, each taken out of one category only. Examples: Yahoo and AOL mail, Akamai's DNS names and Apple's
Safe Browsing out of Encrypted DNS; the Play Store, App Store, avatars and NVIDIA driver updates out of Games;
Microsoft sign-in and Office web apps out of File hosting; Yammer out of Social networks. Real encrypted-DNS services
(iCloud Private Relay, Google and Cloudflare DNS) stay caught. Your own corrections come after them.

**Status, Look inside the lists** searches every downloaded list for part of a name: which list names it, on which
line, with a *Wrong category?* link beside each.

## 7c4. Macs

Macs nobody manages (no MDM) get the agent with one Terminal command, once per Mac. Settings, Agent, **Macs** shows it,
with this box's address and the enrolment token filled in; **Copy** and paste it into Terminal on the Mac:

    curl -fsSL https://filter.example.com/api/agent/mac/install | sudo sh -s TOKEN

It asks for the Mac's administrator password, downloads the agent from this box (only with the token), checks its
checksum and installs it in /Library/Cairnstone/Agent: a LaunchDaemon that sends the reports, and a LaunchAgent in each
signed-in person's session that notes the app in front. The Mac shows in the PCs list with a **Mac** badge within two
minutes. One file runs on Apple silicon and Intel, macOS 13 or later. The Mac must trust this box's certificate (a
public one such as Let's Encrypt is trusted already).

- **What it sends**: the app in front (by its name, `microsoft excel.app`), time at the keyboard, idle and locked time,
  and the Mac's account. Time locked, or switched to another person (fast user switching), counts as locked. The App
  catalogue knows the common Mac apps.
- **Window titles and screenshots** need the Mac's **Screen Recording** permission. When titles are kept, or
  screenshots are on for the person's group, the Mac shows the notice and then asks the person once; they turn it on
  in System Settings, Privacy & Security, Screen Recording (wsa-agent), and can turn it off there. Until then the Mac
  sends the app without its title and takes no screenshots, and the PCs list shows **Screen Recording off**. Mac
  password managers are never taken.
- **Same person as**: a Mac's own account (`MAC-07\patsmith`) is not the person's domain name. Join the two in the
  Macs card so Usage for a person and the work score include the Mac's time. It applies to earlier reports too, and
  Undo takes it back. Names that differ only before the backslash (`MAC-07\pat` and `EXAMPLE\pat`) match already.
- **Check on the Mac**: `/Library/Cairnstone/Agent/wsa-agent now` (as the person) shows what the agent sees;
  the log is `/Library/Application Support/Cairnstone/Agent/agent.log` (readable with sudo).
- **Remove**: `sudo /Library/Cairnstone/Agent/wsa-agent uninstall --purge`, then Forget the Mac in the list.
- **Updates**: Macs take a newer agent from this box by themselves (Update PCs by themselves), only one signed with
  the same certificate as the agent they run, so macOS keeps the Screen Recording permission. The Macs card shows the
  program as *Signed* or *Not signed*; a Mac running a not-signed agent keeps working but needs the install command
  again for a newer one.

## 8. Alerts, reports and logs elsewhere

All on the **Alerts** page.

- **Email and webhook alerts**: new wall-screen alerts at the chosen level, by email (STARTTLS or TLS; the server's
  certificate is always checked) and/or to a chat through a webhook (Slack, Mattermost, Discord, or JSON). At most 12
  messages an hour. Box problems (a service stopped, filtering off, low memory) also say when they are fixed.
- **Summary report by email**: a daily or weekly digest (lookups, blocks, top categories, sites and devices, failed
  sign-ins, waiting requests, anything not running), and **What changed**: new devices, apps seen for the first time,
  and settings changed, by whom (from the Admin log). Uses the same mail server. **Preview** shows it now.
- **Monthly summary for managers**: one email a month in plain words about the month before, for owners and
  managers: visits checked and stopped, dangerous sites stopped and the devices that tried most, viruses and risky
  downloads caught, the most blocked kinds of site, staff requests and whether the filter is working.
- **Syslog / SIEM**: each event as it happens (blocked or all lookups and connections, intrusion alerts, the admin
  log), over UDP, TCP or TLS, in one of four formats: syslog with JSON, CEF (ArcSight, QRadar and most SIEMs),
  **ECS JSON** (Elastic Common Schema field names, for Elasticsearch, OpenSearch and Logstash), or **GELF**
  (Graylog). Each event names the person, their domain and the computer where the box knows them.
- **Elastic kit**: with ECS chosen, the card offers two downloads. `logstash.conf` listens on port 5514 and writes
  to the data stream `logs-cynthology_webfilter-default` (set `ES_HOSTS`, `ES_USER`, `ES_PASSWORD` and `ES_CA` for
  Logstash). `kibana-dashboard.ndjson` is imported in Kibana under Stack Management, Saved objects, Import; it adds
  a data view, a saved search for the admin log and the **Cairnstone Web Filter** dashboard (blocked
  lookups and connections, intrusion alerts, failed sign-ins, blocks over time, top categories, sites, people,
  devices, data used and apps).

## 8a. Branding

**Branding** page. The organisation's name and logo (PNG, JPEG, GIF or WebP, up to 256 KB) appear in the top bar, on
the sign-in page and on the block and warning pages. The block and warning page titles and messages can be changed;
they are plain text with placeholders filled in for each page: `{site}`, `{category}`, `{policy}`, `{device}`,
`{organisation}`, `{contact}`. The preview shows the changes before saving. For emails (alerts, the summary report):
the sender name, the tag at the start of each subject, and the footer. Branding is kept in backups.

## 9. Backups, updates and going back

**Backup** page.

- The box makes a backup of its settings every day and keeps the last 14.
- **Download** a copy to keep somewhere else; give a passphrase so it is encrypted (it holds the certificate key and
  other secrets).
- **Restore** from a downloaded file or a kept backup. The box first backs up its current settings. Things that
  belong to this box (bridge ports, the bypass hardware, Sites membership, its block address) are not restored, so
  a backup can be moved to a new box. Two-step sign-in is not in backups: set it up again on a new box.
- **Updates** (**Settings, Updates**): every 6 hours the box checks for a newer version whose tests passed. When
  one is ready, **Update ready** shows in the top bar (and one email or webhook message is sent, if set up on the
  Alerts page). The tab lists what changed; **Update now** installs it in the background. Before updating, the box
  keeps a copy of its programs and settings, and if the updated services do not start it goes back to that copy by
  itself. Nothing is installed without an administrator pressing Update now. Running the install command again on
  the box does the same. You can also go back to a kept version (Settings, Updates, Earlier versions), or on the box:

  ```bash
  sudo wsa-backup rollback
  ```

## 10. When something is wrong

| What you see | What to do |
|---|---|
| "Filtering is OFF" on the wall | The filter stepped aside. Status page shows which service; it normally recovers by itself. `sudo wsa-bridge status` on the box. |
| A service "is not running" | Status page; on the box `systemctl status wsa-dns` (or the service named) and `journalctl -u wsa-dns`. |
| Low on memory | Turn off a large category list (Status page) or intrusion detection, or add memory. |
| Category lists out of date | The box cannot reach the list sources: check its DNS and internet access. |
| Forgot the password | At the box: Enter, sign in as root, **Admin password** (or `sudo passwd NAME`). |
| Lost the two-step phone | Use a recovery code, ask another administrator to reset it (Admin accounts page), or at the box: **Admin password**, "Turn off two-step sign-in". |
| No address after fitting or moving a network card | A card in a slot ahead of the onboard port can rename it (`enp2s0` becomes `enp3s0`). Since this version each port's name is tied to its hardware address at install and update, so it cannot happen again. On a box installed before that: `ip -br link` shows the new name; put it in place of the old one in `/etc/network/interfaces`, then `ifup` it. |
| Cannot open the web interface | Look at the box's screen: the address and port it is on. Menu, **Test the network**; **Web interface** if "Who may open it" shuts you out. |
| No traffic in reports | Check the bridge ports and cables; `sudo wsa-bridge status`. |

**Asking for help.** The **Diagnostic report** (Status page, administrators; or `sudo wsa-report` on the box) puts
everything in one text to copy: version, what hardware this is, ports, bridge, services, filtering, memory and disk,
and warnings from the last 24 hours. It only reads. MAC addresses, passwords, keys and email addresses are blanked
(tick "Hide IP addresses" to blank those too); serial numbers are never read.

Files on the box: settings in `/etc/wsa/`, logs in `/var/log/wsa/` (`dns.jsonl`, `flows.jsonl`, `admin.jsonl`),
web interface data in `/var/lib/wsa/web/`, backups in `/var/lib/wsa/backups/`.

## Hardware bypass (appliances with a relay board)

On hardware we recognise as having a bypass relay board (the MSI H110 platform of second-hand 310 / 410 / 460
units), Status shows a **Hardware bypass** card. Other machines never see it, and nothing touches the relays until
you ask:

1. Set up the bridge first (during the test the network runs through the box).
2. **Test**: the relays put the network through the box for 20 seconds, then let go. Answer whether the network
   kept working (a drop of a few seconds while the relays switch is normal).
3. **Turn on hardware bypass** (only after a test that worked). The fail-open guard then keeps the box inline
   while the filter is healthy, by toggling a pin of the relay board's own watchdog. If the filter stops, the box
   hangs or the power goes, the relays join WAN and LAN directly within a few seconds.

The relay board itself cannot be detected (it has no ID), so the card goes by the motherboard and network chips,
and the test confirms the board is there and works. The parallel port must be on in the BIOS.

### Bypass network cards (Silicom)

Silicom bypass cards with Intel 82571, 82576 or i350 chips (copper and fiber, e.g. PEG2BPI6, PEG4BPIN) have the relays and the
watchdog on the card itself. On a machine without a relay board, Status shows **Look for a bypass card**. Pressing
it only asks each Silicom card its version: nothing is switched. A card that answers is offered as the hardware
bypass, and from there it works like the relay board: test, then turn on. Each pair of ports on the card has its own
relays, and the bridge's WAN and LAN must be the two ports of the same pair.

The guard talks to the card through its PCI registers, next to the normal network driver. Debian's kernel keeps a
card's registers for its driver alone, so a card found the first time says it **did not answer**. The card then
offers **Allow access to the card**: the box starts with the kernel setting `iomem=relaxed` (in
`/etc/default/grub.d/wsa-card-access.cfg`), which lets programs running as root reach hardware that drivers use.
After **Restart the box now** (the network keeps running through the card meanwhile), press Look for a bypass card
again. **Take it back** removes the setting before the restart. With Secure Boot on, the kernel's lockdown can block
access as well; turn Secure Boot off if the card still does not answer.

### Two pairs (4-port bypass cards)

A card with four bypass ports (two pairs) can filter two separate segments, for example the office network and a
second building. Set up the first pair as usual, then on the Ports card open **Add a second filtered pair**, pick
**WAN 2** (the cable to that segment's router) and **LAN 2** (the cable to its devices) and press **Set up the second
pair** (on the box: `sudo wsa-bridge add-pair WAN LAN`). The second pair gets a bridge of its own (`br1`), so the two
segments never join. Like the first pair, it undoes itself after 2 minutes unless you press **Keep the second pair**.
**Swap WAN 2 and LAN 2** (`sudo wsa-bridge swap 2`) and **Remove the second pair** (`sudo wsa-bridge remove-pair`) are
on the same card.

Both segments get the same filtering, with one exception: HTTPS inspection on the bridge covers the first pair only.
When the second pair runs over the card's other two ports, the bypass test and the guard switch both pairs together:
if either pair cannot be switched, or the second pair's bridge goes down, both go back to bypass. Set up and keep the
second pair before turning hardware bypass on; while hardware bypass drives it, Remove the second pair (and
`wsa-bridge remove-pair`) is refused until hardware bypass is turned off.
If you add it afterwards, the Hardware bypass card says **Second pair not covered**: turn hardware bypass off, test
again and turn it on.

## Ports and hardware health (Status page)

**Ports** shows the way WAN-LAN traffic takes right now (through the filter, around it on the bypass relays, or
through the box unfiltered) and every wired port: its job, link, speed and live traffic. **Hardware health** shows
temperatures, fans and the disks (space, and SMART: hours, wear, reallocated sectors). Overheating, a fan that
stopped, a failing or nearly full disk also show on the wall screen. All read-only; smartd's own background checks
stay off.

**WAN and LAN the wrong way round?** Which of the two bridge ports is WAN is a guess from the order the ports are found
in, and add-in cards can sit in either order. Unplug one cable for a moment and watch which port goes dark on the Ports
card. If the cable to your router is on the port shown as LAN, press **Swap WAN and LAN** (administrators; or on the
box: `sudo wsa-bridge swap`). The bridge stays up, so traffic keeps flowing; the filter then checks connections from
the other port. Swapping the two cables at the box does the same. The box also checks this itself: when the device
detector hears your router (the box's own gateway) on the LAN port, or nearly every device on the WAN side, the Ports
card and the wall screen say "WAN and LAN look the wrong way round".
