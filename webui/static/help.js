// Plain-language help behind the (i) icons. Each entry: short (the hover text) and body (paragraphs shown
// when the icon is clicked). Text only - it is escaped when shown.
'use strict';

const HELP = {
  lookups: {
    title: 'Lookups',
    short: 'How many times devices asked "where is this website?"',
    body: [
      'Before a device can open a website, it asks the network for the site\'s address. That question is a ' +
      'lookup (a DNS lookup). The filter sees every one of them, which is how it knows where each device is going.',
      'One web page can cause many lookups (pictures, ads and fonts often come from other sites), so this number ' +
      'is always much bigger than the number of pages people opened.',
    ],
  },
  data: {
    title: 'Data (HTTPS)',
    short: 'How much was downloaded and uploaded over secure connections',
    body: [
      'This adds up the size of every secure (HTTPS) connection that passed through the filter, in both directions.',
      'It is counted when a connection closes, so it can lag a minute or so behind. Video, updates and cloud ' +
      'backups are usually the biggest users.',
    ],
  },
  blocked: {
    title: 'Blocked',
    short: 'Attempts that the policy stopped',
    body: [
      'Each time a device tried to reach something the policy does not allow, the filter stopped it and counted it here.',
      'The same site is often tried several times in a row (browsers and apps retry), so a few clicks can add up to ' +
      'many blocks. Click a site or a device to see exactly what happened.',
    ],
  },
  activity: {
    title: 'Activity',
    short: 'Everything devices did, newest first',
    body: [
      'This is the full record: every lookup and every connection, with the device, the site, whether it was ' +
      'allowed, and how much data it used.',
      'Use the boxes at the top to narrow it down - for example type a site name to see who visited it, or pick ' +
      '"Blocked" to see only what the policy stopped.',
    ],
  },
  lansweeper: {
    title: 'Lansweeper',
    short: 'What your Lansweeper inventory knows about a device or a person',
    body: [
      'With a Lansweeper Cloud token (Settings, Lansweeper), each device page shows the matching Lansweeper asset: found by its ' +
      'network card first, then its address. You see the make and model, serial number, operating system, last user, location ' +
      'and warranty, and Open in Lansweeper takes you straight to it.',
      'On the Users page, a person\u2019s details list the computers Lansweeper saw them last logged on to.',
      'Read only: nothing is changed in Lansweeper. Answers are kept for 5 minutes, so a change in Lansweeper can take that long to show.',
      'Disconnect wipes the token and site from this box. To stop the token working everywhere, delete its API client in ' +
      'Lansweeper (open your site, Settings at the bottom left, Developer tools, API clients).',
    ],
  },
  needs: {
    title: 'What it needed',
    short: 'The other sites a site called while it loaded, and what decided each',
    body: [
      'A page is often built from other sites: fonts, sign-in, payments, a video player, a bot check. When one of those is ' +
      'blocked the page can open blank or half broken, and nothing says why. This shows what it called.',
      'Last visit (from a device): each name the site called, in order, the first time it came up: Allowed, Blocked, Warned or ' +
      'Would block, and what decides it today: the category list and entry, an Always allow or Always block entry, or an ' +
      'Always allow that overrides a blocked category. "Asked for by its pages" means a page of the site asked for it (its ' +
      'Referer or Origin, seen in inspected HTTPS and the proxy); the rest came up on the device within a few seconds.',
      'Blocked while it loaded: the last 7 days. Ticked ones its pages asked for; unticked ones were blocked within a few ' +
      'seconds of opening it on the same device, which can be something else on the PC. Let through: what it called that was allowed.',
      'Allow… or Allow the ticked… adds them to the Always allow list of the groups you choose. Don’t inspect adds a name to the ' +
      'HTTPS inspection exemptions (for a part that refuses the inspection certificate), with a reason for the Admin log.',
      'The button shows on Activity rows and the device timeline only when the site called another site. It is also in the ' +
      'Why? panel and Check a site, and on Requests the blocked ones are offered as Also allow.',
    ],
  },
  site_check: {
    title: 'Check a site',
    short: 'What every policy group does with a site, and why',
    body: [
      'Type a site (facebook.com, or a whole address) and press Check. Each group shows Blocked, Warning page, Allowed or ' +
      'Allowed (monitored), and the reason: the Always allow or Always block entry, or the category list and the line that matched.',
      'Blocked or warned in a group? Allow… adds it to that group’s Always allow list, after you confirm.',
      'It uses the saved settings, so save your changes first. Daily time limits and Continue on a warning page depend on ' +
      'the device: the device’s own page has a Why? check for that.',
    ],
  },
  undo_change: {
    title: 'Undo a policy change',
    short: 'Every policy change in the admin log has an Undo button',
    body: [
      'Undo puts the settings back the way they were before that change, and logs the undo as a change of its own (which can be undone too).',
      'Changes made since are kept. For lists (Always allow, Always block, subnets, groups...) only the entries that change added or took ' +
      'off are put back; anything added later stays. A setting changed again since is left alone, and you are told.',
      'A removed group comes back with its settings, in its old place. A group that was added is removed.',
    ],
  },
  allow_review: {
    title: 'Review the Always allow list',
    short: 'Entries nobody used for 90 days, and entries for sites that are now dangerous',
    body: [
      'Allow lists grow over the years and are rarely cleaned. The review flags two kinds of entry, ticked for you:',
      'Not used: no lookups of the site (its main domain) from any device in the last 90 days. Someone asked for it once; ' +
      'nobody needs it now.',
      'In a security category now: the site, or a domain it is under, is on the malware, phishing, crypto-mining or threat ' +
      'list today. Always allow beats those lists, so the entry lets the danger through.',
      'Nothing is removed until you press Take the ticked off. The change is in the admin log and can be added back.',
    ],
  },
  manager_report: {
    title: 'Monthly summary for managers',
    short: 'One plain-words email a month about the month before',
    body: [
      'For owners and managers rather than IT: how many website visits the filter checked and stopped, how many attempts ' +
      'to reach dangerous sites it stopped (and which devices tried most often), viruses and risky downloads caught, the ' +
      'most blocked kinds of site, how staff requests were answered, and whether the filter itself is working.',
      'Sent on the day and hour you choose, about the calendar month before, through the mail server set up for alerts. ' +
      'Leave To empty to send it to the alert recipients.',
      'Preview shows this month so far; Send last month’s now sends the real one, to check it arrives.',
    ],
  },
  new_wait: {
    title: 'New devices wait',
    short: 'A device first seen after you turn this on goes to a group you choose until you let it in',
    body: [
      'Turn it on and choose a policy group (Guests or Lockdown, say). From then on, a device the box has never heard ' +
      'before goes to that group, whoever signs in at it, until an administrator lets it in.',
      'Let it in from its page, or with Let all in on the Devices page. Choosing What it is (Normal, IoT or Server) lets it ' +
      'in too. Devices known before you turned it on are not affected.',
      'Devices are recognised by their network card (MAC address), so this needs the device detector to hear them: devices ' +
      'on the inside of the box, on the same network. The New device alert (Wall screen) tells you when one arrives.',
      'Phones and laptops that change their MAC address per network (private Wi-Fi address) look new each time they come back ' +
      'after forgetting the network.',
      'Quarantine (on the phone app\'s alerts) sends one device to the same group by hand, with this switch on or off: ' +
      'choose the group here first. Let it in the same way.',
    ],
  },
  allow_only: {
    title: 'Allow list only',
    short: 'Lockdown: every site not on the group’s Always allow list is blocked',
    body: [
      'For exams, kiosks and the like. Only the sites on the Always allow list (and their subdomains) work; everything ' +
      'else is blocked as "Not on the allow list". The security categories are still checked.',
      'Names that stay on your network keep working: computer names without a dot, reverse lookups and names ending in ' +
      '.local, .lan, .internal, .corp, .home or .intranet. If your domain has a public-style name (like corp.example.com), ' +
      'put it on the allow list; the Lockdown template does that for you when Settings, Directory is filled in.',
      'Windows and other protected apps (updates, Microsoft sign-in) keep working. Sites often need others to load ' +
      '(fonts, sign-in pages): try them on a device in the group and use Activity to allow what is missing.',
      'People can still ask for a site from the block page.',
    ],
  },
  templates: {
    title: 'Group templates',
    short: 'Start a new group from a copy of this one, or from Guests, Lockdown or Staff',
    body: [
      'Copy: everything the group you are looking at does: each category\'s and app\'s action (Block, Warn, Monitor), Always allow and ' +
      'Always block, schedules, limits and switches. Only who it is for starts empty (the whole network), and it is never the IoT group ' +
      'or a sign-in network.',
      'Guests: for guest Wi-Fi. Security categories, adult (if downloaded), gambling, dating, illegal downloads, VPNs and ' +
      'newly registered sites blocked; SafeSearch on; 2 GB of data a day per device.',
      'Lockdown: Allow list only. Nothing works but the sites you list (and your own network\'s names).',
      'Staff: only the security categories are blocked.',
      'Templates start with nobody in them: give the group addresses, Active Directory groups or device names, then Save.',
    ],
  },
  allow_for: {
    title: 'Allow for a while',
    short: 'For good, for 1 hour, until the end of today or for 1 week; a timed allow comes off by itself',
    body: [
      'Most unblock requests are for one job. Allow a site for 1 hour, until the end of today or for 1 week, and it comes ' +
      'off the Always allow list by itself when the time runs out (checked every minute), so the list does not keep growing.',
      'The Always allow card on the Policy page lists what is allowed for a while, with Keep for good and End now.',
      'If the site was already allowed for good, allowing it for a while leaves it allowed for good. Taking it off the list ' +
      'by hand before the time runs out is fine: nothing happens when the time is up. Each change is in the admin log.',
    ],
  },
  what_it_is: {
    title: 'What it is',
    short: 'Normal, IoT or Server: one setting per device, the same on Devices and Logged-on users',
    body: [
      'This is one setting per device. Choosing it on the Devices page or on the Logged-on users page is the same thing: ' +
      'both pages show and change the same setting, and it does the same everywhere.',
      'Normal: filtered by the policy group of whoever is signed in at it, or by its address.',
      'IoT (not filtered): TVs, Chromecasts, printers, cameras. It goes to the IoT policy group: no content filtering, never ' +
      'asked to sign in, no warnings or limits. Malware, phishing, crypto mining and security threats stay blocked and ' +
      'everything is logged. Needs the device\'s network card (MAC), so it is greyed out for devices the box has not seen ' +
      'on its inside.',
      'Server (shared sign-ins): a machine many people sign in through (mail, remote desktop, a VPN check). Their sign-ins ' +
      'are listed there, but none of them becomes the person at it, so it never takes their policy. It is still filtered. ' +
      'It is kept on the Servers list (Logged-on users page) by its network card, or its address when the card is not known.',
      'A device is one of these at a time.',
    ],
  },
  iot: {
    title: 'IoT devices',
    short: 'TVs, Chromecasts, printers and cameras: not filtered, still watched',
    body: [
      'Things nobody signs in on (smart TVs, Chromecasts, speakers, printers, cameras, thermostats) break easily under web ' +
      'filtering: they cannot show a block page or a warning, cannot sign in, and often call home over encrypted DNS. Mark ' +
      'them as IoT and they get their own policy group, made the first time you mark one.',
      'The IoT group: no content categories, no apps, warnings, schedules or limits, encrypted DNS and QUIC allowed, and ' +
      'never asked to sign in. Malware, phishing, crypto mining and security threats stay blocked, and everything is still ' +
      'logged, so nothing is invisible: you can still see what a camera talks to, and raise alerts on it.',
      'A device is marked by its network card (MAC address), so it stays marked when its address changes. The box must have ' +
      'seen that card, so the device has to be on the inside of the box.',
      'Suggestions: the Devices page says when a device looks like IoT (a TV, Chromecast, printer or a camera maker\'s card). ' +
      'It is only a suggestion; nothing is marked until you click Mark as IoT.',
      'Because IoT devices have their own group, blocking something for people (Google, say) never breaks a Chromecast. To ' +
      'stop one IoT device reaching a site, use the IoT group\'s Always block list. "Why?" for an IoT device says it is IoT.',
    ],
  },
  devices: {
    title: 'Devices',
    short: 'Every computer, phone and gadget the filter has seen',
    body: [
      'Each row is one device on your network. The filter recognises most devices by itself (see "Detected" names) ' +
      'and you can give any device a name of your own with the pencil button.',
      'Names you give are saved against the device\'s hardware address, so they stay with the device even when it ' +
      'gets a different IP address.',
    ],
  },
  detected: {
    title: 'Detected names',
    short: 'A name the device announced about itself',
    body: [
      'Most devices tell the network their name when they connect - a Windows PC gives its computer name, an iPhone ' +
      'says something like "Rob\'s iPhone", a printer gives its model.',
      'The filter only listens for these announcements; it never scans or contacts the device. If you give the ' +
      'device a name yourself, yours is shown instead.',
    ],
  },
  unnamed: {
    title: 'Unnamed devices',
    short: 'Nothing is wrong: the device just has not said its name',
    body: [
      'The filter learns names by listening to what devices announce when they connect. Some never announce one, ' +
      'and that is normal. The line under "Unnamed" gives the most likely reason (hover it for all of them).',
      'Common ones: network equipment - the router or gateway, the DHCP server, switches, access points, and in a ' +
      'virtual machine setup the virtualisation software\'s own gateway (VMware uses .2 and .254); printers and cameras ' +
      'that stay quiet; phones using a private (random) hardware address, which hide their name too.',
      'The maker in "What it is" (from the hardware address) usually tells you what it is. To ask devices their name, ' +
      'turn on Identify new devices; or click the pencil and name it yourself. An unnamed device is still filtered ' +
      'like any other.',
    ],
  },
  agent_ca: {
    title: 'Inspection CA on PCs',
    short: 'Whether each PC with the agent trusts the HTTPS inspection CA',
    body: [
      'The agent on each PC (Windows and Mac) is sent this box\u2019s inspection CA and checks whether the PC trusts it: on Windows ' +
      'against the computer\u2019s Trusted Root and Intermediate stores (copies from Group Policy included), on a Mac with the System ' +
      'keychain and its trust settings. Revocation is not checked: the PC may not reach the CA\u2019s list.',
      'Installed: the CA leads to a root the PC trusts. Not installed: the box\u2019s own CA, or your organisation\u2019s root above it, ' +
      'is not trusted (Group Policy not applied yet?). Chain incomplete: a certificate between the box\u2019s CA and the root is missing ' +
      'on the PC. Checked when the agent starts, once a day and as soon as the CA changes.',
      'PCs in inspected groups that do not trust it raise one warning on the wall; Devices can list them (Inspection CA filter).',
    ],
  },
  cert_rejected: {
    title: 'Rejected certificate',
    short: 'Devices and programs that turn down the inspection certificate',
    body: [
      'When a group is inspected, the box shows each device its own certificate for the sites it opens. A PC that does not ' +
      'have the inspection CA yet (Group Policy not applied), or a program with its own trust store or a pinned certificate ' +
      '(Java, Python, Git, Node, some updaters and licence checkers), turns it down and the connection fails.',
      'Only real rejections are counted: the device got our certificate and then said it does not trust it (a TLS alert such ' +
      'as unknown_ca, shown as the evidence), or hung up right after it (marked Likely, and only when it happens 3 times or more ' +
      'for that device and site, since browsers drop spare connections too). Sites that cannot be reached, connections closed ' +
      'after a finished handshake and sites that are not inspected are never counted.',
      'A site turned down by several devices is suggested for Don\u2019t inspect: the button adds it to your own Never inspected ' +
      'list, with your reason in the Admin log. Nothing is added by itself. A PC that turns it down on many sites probably lacks ' +
      'the CA: check its Group Policy.',
    ],
  },
  trusted_scanner: {
    title: 'Trusted vulnerability scanner',
    short: 'A scanner whose scans of your own network raise no intrusion alert',
    body: [
      'A vulnerability scanner (Greenbone/OpenVAS, Nessus, Qualys and the like) tries attacks on purpose, so the intrusion ' +
      'detector sees it as an attacker. Mark it here and its scans of inside addresses stop raising alerts on the wall, by ' +
      'email, webhook and the phone app. The Intrusions page still lists every one, marked Trusted scanner, with a switch to ' +
      'hide them.',
      'Only connections the scanner opens to an address inside your home networks (Settings, Intrusion detection), and the ' +
      'replies to them, are quieted. What it sends to the internet still raises an alert, so a scanner that is taken over is ' +
      'not hidden. Traffic other devices start to it, web filtering and the other checks are unchanged.',
      'Leave When empty to keep it on all the time, or add time windows for the scan times (for example Sat 20:00 to Mon ' +
      '05:00, in this box\u2019s time); outside them its alerts raise as usual. It follows the scanner\u2019s network card when ' +
      'the box knows it, else this address. Each change goes to the Admin log (and the weekly what-changed email) with your reason.',
    ],
  },
  about_device: {
    title: 'About this device',
    short: 'What the filter worked out about this device by listening',
    body: [
      'Devices announce a surprising amount about themselves when they join a network: their name, the maker, ' +
      'the model, the operating system, and services such as printing or screen casting.',
      'The device detector collects these announcements and remembers them per device. It only listens - it does ' +
      'not send anything to the device. A device that has not joined or renewed its address since the filter was ' +
      'installed may not be identified yet; this usually fills in within an hour or two.',
      '"Clues from its lookups" are guesses from the addresses it checks when it connects (for example, Windows ' +
      'checks msftconnecttest.com and Apple devices check captive.apple.com).',
      '"Group from" says which policy group the filter puts it in now, and why. The group follows the device, not the ' +
      'address: another device at this address never gets the name or person of the one before, and a device with a ' +
      'new address keeps its own. On a VPN address it follows the tunnel there now.',
    ],
  },
  reports: {
    title: 'Reports',
    short: 'Activity over weeks and months, by site, device, user and category',
    body: [
      'The box keeps a summary of all activity for a long time (a year unless you change it below the page): per ' +
      'hour, device and site, how many lookups, blocks, warnings and continues, how much data, and who was signed in.',
      'Click a site, device, user or category to narrow the report to it; click a filter to remove it. Export CSV ' +
      'gives every matching hourly row for a spreadsheet.',
    ],
  },
  thissite: {
    title: 'Sites',
    short: 'With a box at each site: which one this is, and what only passes through',
    body: [
      'With a box at each site joined by VPN, each box sees the other sites\' traffic cross it. That traffic passes ' +
      'through unfiltered: never blocked, changed or inspected, and left out of reports and alerts. Its lookups are still ' +
      'listed in Activity under Show traffic passing through (or Result: Passing through only), with who is signed in ' +
      'there; the Logged-on users page lists those people under Show other sites.',
      'The sites come from Active Directory\'s Sites and Subnets: the domain controller script sends them about once ' +
      'an hour. Pick this box\'s site once; a subnet added in AD later follows on its own.',
      'Install each box\'s script on every domain controller (each runs as its own task), so every box hears every ' +
      'sign-in whichever domain controller handled it, for example when a site\'s own one is down.',
    ],
  },
  other_sites: {
    title: 'Other sites',
    short: 'People signed in at your other sites',
    body: [
      'Your domain controllers report every sign-in in the domain, including those at your other sites. This box ' +
      'keeps them so the traffic passing through from those sites shows who it is (for example a phone or laptop ' +
      'you cannot place, but someone is signed in on it).',
      'It is mostly people signing in to a domain controller here across the VPN, or their traffic heading for ' +
      'servers at this site. It is never filtered or inspected here, never chooses a policy, and is left out of ' +
      'reports and alerts. That site\'s own box filters it.',
    ],
  },
  through: {
    title: "Don't filter these",
    short: 'Addresses or subnets that pass through unfiltered',
    body: [
      'Single addresses (192.0.2.7) or subnets (192.0.2.0/24), each with a note shown in Activity. Use it for a ' +
      'location without its own box, a backup link or a server. They are never filtered or inspected, and left ' +
      'out of reports and alerts; their lookups are listed in Activity under Show traffic passing through.',
    ],
  },
  users: {
    title: 'Logged-on users',
    short: 'Who is signed in at each device, from your domain controllers',
    body: [
      'A small script on each domain controller reads its own Security log (logon event 4624 and Kerberos event 4768) ' +
      'and tells this box which user signed in at which address. The name then shows next to the device in Devices, ' +
      'on the device page and in wall alerts.',
      'Nothing is installed on the PCs and no domain password is kept on this box. A sign-in counts as current for ' +
      '12 hours, or until someone else signs in at the same address. Computer accounts (names ending in $) and ' +
      'system accounts are left out; add service and admin accounts that sign in everywhere (LDAP binds, backups) to Service accounts: they are shown under the person at that device instead of replacing them.',
      'Each domain controller shows Connected, Not reporting (no report for 3 minutes), or Late: it reports, but its ' +
      'sign-ins arrive more than 10 minutes after they happen, its clock is ahead of this box\'s (those sign-ins are ' +
      'skipped), or it has had none for 4 hours while another one has (its audit policy may be off). Late soon means ' +
      'PCs lose their person and fall back to their network\'s policy. The summary email lists it too.',
      'This page only shows who is logged on where; nobody is added or removed here. To choose who can manage this box, ' +
      'see Admin accounts.',
    ],
  },
  review: {
    title: 'Review blocks',
    short: 'Allow the mistakes before switching to Block',
    body: [
      'Every site the policy blocked (in Audit only: would have blocked) in the chosen time, most first, with how many ' +
      'devices and who. Taken from the hourly history, so it covers days, not just today.',
      'Allow adds the site to that policy group\'s Always allow list, the same as on the Policy page. Keep blocked marks ' +
      'it as looked at, so the list shrinks to what is left to decide. Undo puts it back.',
      'Security categories (malware, phishing, crypto-mining) are marked: allowing one asks first. A site there is ' +
      'usually a sign of trouble on the device, not a mistake in the list.',
      'QUIC (HTTP/3) is not listed: the box always turns it off so browsers use HTTPS it can check, and nothing is lost.',
    ],
  },
  dnsvia: {
    title: 'DNS through a server',
    short: 'Why some devices show connections but no lookups',
    body: [
      'Before a computer opens a website it asks for the site\'s address (a DNS lookup). On a Windows domain, computers ' +
      'ask the domain controller, and the domain controller asks the internet.',
      'The box sits between your network and the internet, so it never sees the computer\'s question, only the domain ' +
      'controller\'s. That lookup is filtered under the domain controller\'s policy group, and Activity lists it under the ' +
      'domain controller.',
      'The computer\'s own connections still cross the box. HTTPS connections carry the site name, and the box checks each ' +
      'one under the computer\'s own group (and the signed-in person\'s). So per-person rules still work there.',
      'Best set-up: give the domain controller a group of its own that blocks only security categories. Then a rule meant ' +
      'for one group (say Games for Office) does not block the name for everyone who asks the domain controller.'
    ]
  },
  inbound: {
    title: 'Open to the internet',
    short: 'Devices here that people on the internet can connect to',
    body: [
      'Most connections start inside: a computer reaches out to a website. A few start outside: someone on the internet ' +
      'connects in to a device here, through a port forward (a VIP) on the firewall. That is how a mail server, a web ' +
      'site or a phone system is reached from outside.',
      'Each line is one device and port that took such connections, with how many, when, and a few of the addresses ' +
      'they came from. If the firewall changes those addresses to its own (NAT on the inbound policy), its address shows instead.',
      '"Worth a look" marks services that are rarely meant to face the internet: Remote Desktop, file sharing, ' +
      'databases, remote control, cameras. They are a favourite way in for attackers. If one is not needed, close ' +
      'the forward on the firewall. If it is, mark it Expected and it moves out of the way.',
      'Counted by the filter as connections cross the box; nothing is scanned and nothing is blocked.'
    ]
  },
  vpn_users: {
    title: 'VPN users',
    short: 'Remote users on the firewall\'s VPN, by name',
    body: [
      'Remote users on the firewall\'s SSL-VPN get addresses from a pool, and their traffic reaches the filter from the ' +
      'firewall, so without this every one of them looks like the firewall. The firewall can send its own "tunnel up" and ' +
      '"tunnel down" events to the box by syslog: who, which tunnel address, from when to when.',
      'With that, devices in the VPN pools are named by the person who had the tunnel at the time of each event ' +
      '("VPN: pat"), in Activity, alerts, reports and Usage for a person. A reused address is not mixed up with the person ' +
      'who had it before, and "first use" alerts follow the person, not the address. The address stays on every row.',
      'The box only listens, on its management address, and keeps packets only from the firewall addresses listed. It never ' +
      'connects to the firewall or changes anything on it, and nothing is added to the VPN or DNS path. Tunnels are kept 90 days.',
    ],
  },
  ids_silence: {
    title: 'Silenced rules',
    short: 'Known false positives, never raised as alerts',
    body: [
      'Some intrusion rules fire on ordinary traffic. A phone system can trip a rule written for a router bug, because ' +
      'both use the same phone-call protocol (SIP). Once you have checked an alert and know it is harmless, silence its rule.',
      'On this device: only that device\'s alerts for the rule go quiet, so the same rule still warns about any other ' +
      'device. Everywhere: the rule is never raised.',
      'All groups on this device: the reputation-list rules (CINS, Dshield, Spamhaus DROP, Tor, Compromised hosts) come ' +
      'in dozens of numbered groups. For a public server that the whole internet scans, this silences every group of ' +
      'that list on that server at once, new group numbers included. Inbound and outbound are kept apart, so the server ' +
      'connecting out to a listed address is still raised. If the device is your firewall, silencing it silences ' +
      'every machine behind it.',
      'Silenced alerts are still listed on this page (marked Silenced), so nothing is hidden for good. Undo puts the ' +
      'rule back.',
    ],
  },
  servers: {
    title: 'Servers',
    short: 'Why a mail or remote desktop server is listed here',
    body: [
      'Think of the mail server as a front desk. When someone checks their mail from their phone or from home, the ' +
      'mail server takes their password to the domain controller for them. The domain controller only sees who came ' +
      'to the front desk, so it reports "this person signed in at the mail server".',
      'Without this list, the box would think the last person who checked their mail is sitting at the mail server, and ' +
      'give the server that person\'s policy. A minute later it would be someone else\'s. The server\'s own traffic ' +
      '(updates, spam lists, its connections to Microsoft) would keep changing rules, which makes for odd blocks.',
      'Put a machine here and the box knows it is a front desk, not a person: everyone who signs in through it is ' +
      'still shown beside it (and in Activity), but none of them chooses its policy.',
      'It is still filtered: with the default policy, or a policy group chosen by its device name on the Policy page. ' +
      'Nothing is let through just because it is on this list. To let something through without filtering at all, ' +
      'use Don\'t filter these (Settings, Sites).',
      'Good candidates: the mail server (Exchange), remote desktop servers, the firewall or VPN that checks passwords, ' +
      'and monitoring tools that sign in to many machines.',
      'One per line: an address, a subnet, or a device name with * for any characters (EXCH*).',
    ],
  },
  ad_groups: {
    title: 'Who a group is for',
    short: 'People by Active Directory group, devices by name',
    body: [
      'Active Directory groups: when a member is signed in at a device (as reported by the domain controller script), ' +
      'that device gets this group. Nested groups count; names are matched without regard to case.',
      'Device names: devices whose name matches get this group - the name you gave it on the Devices page (when there is ' +
      'one, only that), else the computer\'s name in the domain while it is current: signed in within the last day, from ' +
      'the network card at the address now (a reused address does not keep the last PC\'s name). Names a device gives ' +
      'itself (DHCP, Bonjour) do not count: ' +
      'anyone could rename a laptop to get a kinder group. * is any characters and ? one character: KIOSK-* is every kiosk.',
      'A group with either is chosen by who or what the device is, wherever it is. Its addresses then only limit where ' +
      'it applies: leave them as the whole network, or list one site\'s subnets.',
      'A device that fits several such groups gets the first one from the left (use Move left to change the order). ' +
      'These groups come before groups chosen by address.',
    ],
  },
  ids: {
    title: 'Intrusion detection',
    short: 'Suricata watches the LAN traffic for attacks and infected devices',
    body: [
      'Suricata, a well-known open-source intrusion detection engine, watches a copy of the traffic on the LAN port and ' +
      'compares it with tens of thousands of rules from Emerging Threats Open (updated daily). An alert names the rule, the ' +
      'device on your network and the other side. High-severity alerts also show on the wall screen and the Dashboard ' +
      '(change this under Wall screen, Alerts).',
      'It only watches and never blocks: it is not in the traffic path, so filtering and the fail-open bypass do not depend ' +
      'on it. Rules named ET INFO or ET POLICY describe ordinary activity (an app checking for updates, a remote-control ' +
      'tool) and are hidden unless you ask for them. Encrypted traffic is only seen from the outside: names, certificates ' +
      'and patterns, not page contents.',
    ],
  },
  assistant: {
    title: 'Assistant',
    short: 'Questions about the network in plain language',
    body: [
      'Ask a question the way you would ask a colleague: which devices used the most data, what a device did last night, ' +
      'why a site is blocked for someone. A hosted model works out which lookups it needs (activity, devices, reports, ' +
      'signed-in users, policy, intrusion alerts, box status), this box runs them, and the model writes the answer from ' +
      'the results. Every lookup is listed under the answer with a link to the same view, so you can check it.',
      'What leaves the box: your question and the results of those lookups, sent over HTTPS to the vendor\'s API with your ' +
      'organisation\'s own API key. The logs themselves are never sent. With Hide names and addresses on (the default), ' +
      'user names, device names and local addresses are replaced with placeholders first, and put back in the answer ' +
      'here. Site names and public addresses are sent as they are. It can only read: it cannot change the policy or ' +
      'anything else. Each question is written to the admin log with the lookups it used.',
      'It costs per use, billed by the API to the key\'s account; each answer shows the tokens it used. Off by default.',
    ],
  },
  twostep: {
    title: 'Two-step sign-in',
    short: 'A code from your phone as well as the password',
    body: [
      'Each account sets it up for itself here. Once it is on, signing in takes the password and then the 6-digit code ' +
      'an authenticator app shows. The code changes every 30 seconds, and each code works only once.',
      'Any app that does standard "TOTP" codes works. Scan the QR code, or type the key by hand. Nothing leaves the box: ' +
      'the code is worked out on the phone and on the box from the same key, using the time.',
      'You also get 8 recovery codes, shown once. Each works once, instead of a code from the app, if the phone is lost. ' +
      'If both are lost, another administrator can reset it on this page.',
      'Failed sign-ins are limited: after 5 wrong tries from one address, that address waits 15 minutes.',
    ],
  },
  accounts: {
    title: 'Who can sign in',
    short: 'Administrators and help desk accounts',
    body: [
      'The web interface uses the box\'s own system accounts. Administrators (root, and members of sudo or wsa-admin) ' +
      'can change everything. Help desk accounts (members of wsa-viewer) can look at every page except secrets, and ' +
      'change nothing except their own two-step sign-in.',
      'Reset turns off two-step sign-in for someone who lost their phone. They sign in with the password alone, and ' +
      'should set it up again straight away.',
    ],
  },
  adminlog: {
    title: 'Admin log',
    short: 'Who changed what, and every sign-in',
    body: [
      'Every change made through the web interface is kept here with the account and the time: policy, settings, ' +
      'backups, answers to access requests, two-step sign-in. Sign-ins are listed too, failed ones with the address ' +
      'they came from.',
      'Policy changes have an Undo button: it puts back what that change did, keeping anything changed since.',
      'Only administrators can see it. Passwords and keys are never written to it. The file is ' +
      '/var/log/wsa/admin.jsonl on the box (one JSON line per entry), rotated with the other logs.',
    ],
  },
  m365_tenants: {
    title: 'Microsoft 365 tenant restriction',
    short: 'Only your organisation’s Microsoft 365 accounts',
    body: [
      'Stops people signing in to personal Microsoft accounts or other organisations’ Microsoft 365 from your devices, ' +
      'a common way data leaves an organisation. The box adds Microsoft’s tenant restriction headers to sign-in requests; ' +
      'Microsoft then refuses accounts from tenants that are not listed, with its own error page.',
      'It needs HTTPS inspection for the group (the devices must trust the CA): login.microsoftonline.com, ' +
      'login.microsoft.com and login.windows.net are then inspected even though sign-in is a built-in exception. ' +
      'Listing one of them under your own exceptions turns the restriction off for it.',
      'v1 needs the allowed tenants and your directory ID. v2 (optional) is the policy made in Entra, Cross-tenant ' +
      'access settings. Leave everything empty to turn it off. Try it with one group first.',
    ],
  },
  golive: {
    title: 'Ready to go live?',
    short: 'What to check before the box goes inline',
    body: [
      'One list read live from the box: the bridge, which way round WAN and LAN are, whether traffic goes through the ' +
      'filter, the services, the hardware bypass, the threat lists, the clock, a recent backup and the hardware. ' +
      'Nothing here changes anything.',
      'In Audit only or Warn, What blocking would stop lists the sites that would have been blocked in the last 24 hours, ' +
      'per policy group. Allow puts one on that group\u2019s Always allow list; malware and phishing are never offered.',
      'Red lines stop going live: fix them first. Amber lines are worth a look but do not stop it. Going live in ' +
      'Audit only is the safe start: nothing is blocked, and Reports show what would be. docs/GO-LIVE.md has the ' +
      'steps, a quick test and how to go back.',
    ],
  },
  setup: {
    title: 'Getting started',
    short: 'The steps to finish after installing',
    body: [
      'Administrators see this checklist when they sign in, until one of them presses Finish. Each step shows its ' +
      'state live from the box, so it is ticked however the step was done (here or on its own page).',
      'To see it again later, use the link at the bottom of the Status page.',
    ],
  },
  branding: {
    title: 'Branding',
    short: 'Your logo and name, and the texts people see',
    body: [
      'The name and logo appear in the top bar, on the sign-in page and at the top of the block and warning pages.',
      'Block and warning page texts are plain text (no HTML). Placeholders are filled in for each page: {site} the ' +
      'blocked site, {category} why it is blocked, {policy} the person\'s policy group, {device} their device\'s ' +
      'address, {organisation} the name above, {contact} how to reach IT. Leave a box empty to use the standard text.',
      'Emails: the sender name, the tag at the start of each subject (useful for mail rules) and the footer apply to ' +
      'alerts, the summary report and test messages.',
      'Branding is kept in backups and restored with them.',
    ],
  },
  report: {
    title: 'Diagnostic report',
    short: 'Everything about the box, to paste into a support conversation',
    body: [
      'One plain-text report: the version installed, what hardware this is, the network ports, the bridge and ' +
      'fail-open guard, services, filtering, memory and disk, and warnings from the last 24 hours.',
      'Hardware: a known appliance platform (with its model and revision once identified), a virtual machine, or a ' +
      'generic machine with notes on how well it suits the job. The fingerprint is the same for units built alike; ' +
      'send it with the model on the label to have a new revision added.',
      'It only reads: no hardware is probed. Serial numbers are never read; MAC addresses, passwords, keys and email ' +
      'addresses are blanked. Tick "Hide IP addresses" to blank those too. On the box: sudo wsa-report.',
    ],
  },
  summary: {
    title: 'Summary report by email',
    short: 'A daily or weekly digest, by email',
    body: [
      'At the chosen time the box emails a short plain-text report of the past day or week: lookups and blocks ' +
      '(with the change from the period before), the most blocked categories, sites and devices, and anything worth ' +
      'a look: failed sign-ins, waiting access requests, services that are not running.',
      'What changed: devices first seen in the period, apps seen for the first time (once the history reaches back ' +
      'before the period), and settings changed, by whom (from the Admin log; sign-ins and downloads left out).',
      'It goes through the mail server set up for alerts, to the alert recipients unless you give other addresses. ' +
      'Preview shows the report for the period up to now; Send one now emails it.',
    ],
  },
  siem: {
    title: 'Syslog / SIEM',
    short: 'Send the filter\'s events to a log server as they happen',
    body: [
      'Each event goes out as one syslog message: blocked (or all) lookups and connections, intrusion alerts and the ' +
      'admin log (changes and sign-ins). Facility local0; blocked events, intrusion alerts and failed sign-ins are ' +
      'warnings, admin changes notices, the rest info.',
      'Syslog (RFC 5424) carries the event as JSON, which Graylog, Wazuh, Splunk and Elastic read directly. CEF suits ' +
      'ArcSight, QRadar and others that expect it.',
      'UDP is the simplest but messages can be lost; TCP does not lose them; TLS also encrypts them and checks the ' +
      'server\'s certificate. Give a CA certificate to trust only that authority (for a server with its own CA).',
      'Sending starts with new events; after a restart it carries on where it stopped.',
    ],
  },
  requests: {
    title: 'Access requests',
    short: 'People ask for a blocked site from the block page',
    body: [
      'The block page has a short form: the person can give their name and must say why they need the site. The request ' +
      'arrives here with what the box knows (device, signed-in user, category, policy group), shows on the wall screen ' +
      'and goes out as an alert, at the level chosen on the Wall screen page.',
      'For administrators the block page also has a link, "Administrator: allow this site": it opens this web interface ' +
      '(the address you last signed in from) on an Allow box, so you can allow the site in one click after signing in, ' +
      'without copying anything. In Activity, the green tick on a blocked row and the Allow button in "Why?" do the same.',
      'Allow puts the site on the Always allow list of a policy group (the person\'s own, unless you pick another) and ' +
      'the site opens within a minute or two. Decline just records it. Either way it is in the admin log.',
      'Several at once: tick them (or Select all) and Allow selected (each for its own group) or Decline selected. You can ' +
      'take in the other waiting requests for the same sites, and when declining, always decline new requests for those ' +
      'sites: they are then declined at once and the block page offers no form for them (Always declined card, Remove).',
      'The form is not offered for malware, phishing and other security categories. A device can send at most 5 ' +
      'requests an hour, and one per site. People are not told the answer; they find out when they try the site again.',
    ],
  },
  alerts: {
    title: 'Alerts by email and webhook',
    short: 'Hear about trouble without watching the screen',
    body: [
      'The box checks every minute for alerts that were not there before: the same ones the wall screen shows, at the ' +
      'level chosen here. Several new ones arrive together in one message, by email, to a chat through a webhook, or ' +
      'both. Alerts that were already showing when you turned sending on are not sent.',
      'At most 12 messages an hour are sent; when that is reached, the next message says how many were held back.',
      'Email goes through your own mail server (with STARTTLS or TLS, the certificate checked; a sign-in is only ever ' +
      'sent encrypted). Webhooks are HTTPS only. The mail password is kept on the box, readable by root only, and is ' +
      'never shown again.',
    ],
  },
  backup: {
    title: 'Backup and restore',
    short: 'The settings in one file, and the daily copies kept on the box',
    body: [
      'A backup holds what you set up: policy groups, category lists, device names, users and sign-in reporting, the wall ' +
      'screen, intrusion detection, identify, the assistant and the web interface\'s certificate (with its Let\'s Encrypt ' +
      'setup). Activity logs and reports are not in it.',
      'It holds secrets too (the certificate\'s private key, API keys), so give a passphrase when the file leaves the box: ' +
      'it is then encrypted (AES-256 with a key made from the passphrase), and the passphrase is needed to restore it.',
      'Restoring is for this box or a replacement. What belongs to the hardware or its place on the network stays as it ' +
      'is: the bridge ports, the bypass and watchdog settings, Sites membership and the block page\'s address. The ' +
      'current settings are saved first, so a restore can be undone from Kept on the box.',
      'The box also makes a backup every night and keeps the last 14.',
    ],
  },
  extension: {
    title: 'Browser extension',
    short: 'Which pages people open, how, and for how long, from Chrome and Edge',
    body: [
      'The network sees site names, and a lot of traffic nobody asked for: ads, trackers, updates, pages loading their parts. ' +
      'The browser knows what a person actually did: this extension reports each page opened in a tab, its title, how it was ' +
      'opened (a clicked link, a typed address, a bookmark, a search from the address bar, back or forward, a reload), and how ' +
      'long it was in front while someone was at the keyboard (no keyboard or mouse for a minute counts as away).',
      'It also sends the words searched for on Google, Bing, DuckDuckGo, Yahoo, YouTube, Ecosia and Brave (you can turn that off). ' +
      'They join the searches HTTPS inspection sees, on the Searches page, the wall screen\'s alerts and each device\'s page, ' +
      'marked "Browser"; one seen both ways counts once.',
      'With two Group Policy preferences (step 3) it also says which Windows user and computer it is. Those names are shown ' +
      'on the pages; policy groups still come from the domain controller, because a PC could claim any name.',
      'It never sends what is on a page, anything typed into one, passwords or cookies. The rest of an address after "?" ' +
      '(ids, form values) only when you turn that on.',
      'The policy file can also turn off the browsers\' own DNS over HTTPS and Encrypted Client Hello, which hide sites from ' +
      'this box, and private windows, where the extension does not run.',
      'Away from the office it reports to the away address (see Away from the office) when you set one. When it cannot reach ' +
      'this box at all, it keeps its reports and sends them as soon as it can again, in the office or away.',
      'How far back: the browser keeps up to 20,000 reports while it cannot reach the box (about two weeks of a busy day\'s ' +
      'browsing; the oldest go first after that). The box takes reports up to 14 days old, and keeps them 30 days ' +
      '(fewer if one day\'s reports pass 200 MB).',
      'The box builds and signs the extension itself, with its own key, and offers it at its own address. Group Policy puts ' +
      'it on the PCs (force-installed, so people cannot remove it) and gives it the key for its reports. Browsers only fetch it ' +
      'from a box whose certificate the PCs trust: Let\'s Encrypt, or a certificate from your own certificate authority.',
      'People should know: tell staff in writing that browsing on work computers is recorded (in many places the law requires it).',
    ],
  },
  wall_keep: {
    title: 'How long alerts stay up',
    short: 'An alert goes by itself when it has not happened again for this long',
    body: [
      'Each alert counts every time it happens. When it has not happened again for the time chosen here, it leaves the wall ' +
      'by itself; if it keeps happening it stays, with its count. Shorter keeps the wall to what is going on now; 24 hours ' +
      'shows the whole day.',
      'Marking an alert handled hides it at once; it only comes back if it happens again. Mark all handled clears the list.',
      'Email and webhook alerts follow the same list: an alert that went and comes back later is sent again.',
      'Problems with the box itself (a service down, lists out of date) stay up until they are fixed, whatever is chosen here.',
    ],
  },
  signin_page: {
    title: 'Sign-in page for other devices',
    short: 'Phones, guest and personal laptops get their person\'s policy group after signing in',
    body: [
      'PCs in the domain tell the box who is signed in (the domain controllers\' logon events). Phones, guest laptops and ' +
      'personal devices do not, so they get the policy of their network (by address). With the sign-in page on, a person ' +
      'opens the address shown and signs in with their directory account: that device then gets their policy group.',
      'The block page offers the link on devices with nobody signed in, and so does What is blocked for me.',
      'The password goes to the box over HTTPS, is checked by the directory server (Settings, Directory) and is never kept. ' +
      'It holds for the hours chosen here, Sign out, or until the domain reports someone signing in at that address. It is ' +
      'tied to the device\'s network card when the device detector knows it, so the next device to get that address is not ' +
      'taken for them.',
      'Five wrong passwords for one account, or ten from one device, in 15 minutes: that account or device waits 15 minutes. ' +
      'So the page cannot be used to lock accounts in the domain (lockout is usually after more tries).',
      'Not offered to a PC signed in to the domain (it has its person already), to servers, or to the box itself. Each ' +
      'sign-in and sign-out is in the Admin log under the person\'s name.',
      'Guest networks: the page is on this web interface\'s address and port, so they must be able to reach it (it is open ' +
      'from every network even when Settings, Web interface lets only some open the rest).',
      'To have devices open the page by themselves, turn on Ask devices to sign in on the guest network\'s group (Policy).',
    ],
  },
  person: {
    title: 'Usage for a person',
    short: 'One person\'s web use over 7, 30 or 90 days, for their manager; each view needs a reason',
    body: [
      'Pick a signed-in person (from the domain controllers\' logons or the sign-in page), a period, and say why you are ' +
      'looking. The page shows the sites they used most, by category and by day, what was blocked or warned about (and ' +
      'whether they went on), and the devices they used. Print or save as PDF to hand it on.',
      'Time is counted in hours with some use: the history is kept by the hour, so "3 h" means use in three different ' +
      'hours, not three hours of use. Only devices where they were signed in count.',
      'Each view goes in the Admin log with who looked, at whom, for how long and why. Looking at one person is not ' +
      'routine: follow your organisation\'s policy on monitoring staff.',
    ],
  },
  day: {
    title: 'The day',
    short: 'One day of one person to the second: what was in front, how it counts, and the screenshots on it',
    body: [
      'The agent notes each change of program, window or browser tab (and when the person stops using the keyboard and ' +
      'mouse, or locks the screen) to the second. The strip shows the day coloured by how each stretch counts: Work, ' +
      'Neutral or Not work by the settings of the group chosen in Work time, idle and locked apart. A browser stretch ' +
      'counts by the page the browser extension saw in front at that time.',
      'Idle starts when the input stopped, not two minutes later when the agent counts it as idle.',
      'Points above the strip are screenshots: click one to see it. Hover over the strip for each stretch; the table ' +
      'below lists them all, newest first.',
      'A PC with an older agent sends only a minute-by-minute report: the day is then drawn from that, and the card says ' +
      'so. Looking at a day is written to the Admin log with your reason.',
      'Input: per stretch, how many keys were pressed, clicks and wheel turns (counts only: which keys is never recorded). ' +
      'Kept awake (amber stripes): only mouse movement, 10 minutes or more with no key, click or scroll, or input made by a ' +
      'program kept the PC looking used, as a mouse jiggler does. It counts as idle.',
      'Summary (when the Assistant is on): the Assistant writes a few lines on the day from the stretches and window ' +
      'titles, never the screenshots. Its model and whether names are hidden from it are the Assistant\'s settings. ' +
      'Written to the Admin log with your reason.',
    ],
  },
  agent: {
    title: 'Cairnstone Agent',
    short: 'Which programs are in front on each Windows PC, with idle and locked time',
    body: [
      'A small Windows service that notes, once a second, which program is in front and whether someone is at the ' +
      'keyboard, and reports here once a minute. It runs a helper in each signed-in session (as that user) and asks ' +
      'Windows who is signed in. Laptops keep their reports for up to 14 days while they are away.',
      'It never records keystrokes, the clipboard, files, the camera or the microphone. Window titles can be turned off.',
      'Each PC joins with the enrolment token and gets its own key; one PC can be turned off or forgotten by itself. ' +
      'Agent silent: a PC that has not reported for the set number of days (removed, broken, or off the network).',
      'Install: a Group Policy computer startup script runs wsa-agent.exe install --box ... --token ... (the script ' +
      'is made for you). The PCs must trust this box\'s certificate; the agent always checks it.',
      'Updates: with a code-signing certificate (Code signing, below) and "Update PCs by themselves" on, each PC fetches ' +
      'a newer agent from this box, checks its size, checksum and signature (the same publisher as the running agent), ' +
      'tries it, and goes back to the old one if the new one does not start. The install never puts an older agent ' +
      'over a newer one. Remote Desktop servers: one helper runs in each session, so each person is counted on their ' +
      'own; a disconnected session is not counted.',
    ],
  },
  agentmac: {
    title: 'Macs',
    short: 'The agent on Macs nobody manages: one Terminal command each, and Same person as',
    body: [
      'Copy the command and run it in Terminal on the Mac, as an administrator. It downloads the agent from this box ' +
      '(only with the enrolment token), checks its checksum, puts it in /Library/Cairnstone/Agent and starts it: a ' +
      'background service for sending, and a small helper in each signed-in person\'s session that notes the app in front.',
      'The box\'s certificate must be one the Mac trusts (a public one, such as Let\'s Encrypt, is). The agent always ' +
      'checks it.',
      'A Mac counts the time locked or switched to another person (fast user switching) as locked. Window titles and ' +
      'screenshots need the Mac\'s Screen Recording permission. When titles are kept or screenshots are on for the ' +
      'person\'s group, the Mac asks them once (after the notice); they can turn it on or off in System Settings, Privacy ' +
      '& Security, Screen Recording (wsa-agent). Without it the Mac sends the app without its title and takes no screenshots; ' +
      'the PCs list shows Screen Recording off.',
      'Updates: Macs take a newer agent from this box by themselves, only one signed with the same certificate as the one ' +
      'they run (so macOS keeps the permission). A program shown as Not signed was built without that certificate: Macs ' +
      'running it keep working but do not update themselves.',
      'Same person as: a Mac\'s own account (MAC-07\\patsmith) is not the person\'s domain name. Join the two so Usage ' +
      'for a person and the work score include the Mac. It applies to past reports too, and Undo takes it back.',
    ],
  },
  agentsign: {
    title: 'Code signing',
    short: 'Sign the agent with your organisation\'s certificate: trusted by name, and PCs update by themselves',
    body: [
      'Upload a code-signing certificate with its private key (.pfx), for example from Active Directory Certificate ' +
      'Services (the Code Signing template) or a public certificate authority. The box signs wsa-agent.exe with it ' +
      'for every download and for updates.',
      'Signed, the agent can be allowed by publisher in antivirus, AppLocker or WDAC rules instead of by path or hash, ' +
      'which keeps working across updates. Put the certificate in Trusted Publishers by Group Policy for an internal CA.',
      'A PC updates only to a program signed by the same publisher (name and issuer) as the agent it runs, so the first ' +
      'signed agent goes on by the share; after that, updates come from this box.',
      'The private key stays on this box, readable by root only, and is never in a backup: after a restore to new ' +
      'hardware, upload the .pfx again. The timestamp server keeps signatures good after the certificate expires.',
    ],
  },
  shots: {
    title: 'Screenshots',
    short: 'Occasional screenshots from the Windows agent: off unless turned on per policy group',
    body: [
      'Off unless turned on for a policy group (Settings, Agent). When on, the agent takes one screenshot at a random ' +
      'moment in each period (every 5, 10, 15 or 30 minutes), only while the person is at the keyboard: never idle, ' +
      'locked or with an excluded program in front. Every screen of the PC is in one picture, scaled down.',
      'On a switch (per group, off unless ticked) adds one when the person moves to another program or browser tab ' +
      'and stays on it for the wait (15, 30 or 60 seconds): at most one per program or tab in 15 minutes and at most ' +
      'the hourly limit (6, 12 or 20). These are marked "on a switch" in the viewer and on The day.',
      'What is on screen (per group, each off unless turned on): one when a program or site that counts as Not work for the ' +
      'group is in front for the first time that day, when one stays in front for the minutes chosen (and again each time ' +
      'as long), or when a window title holds a word from the Search terms list. The box asks the agent within a minute or ' +
      'two; it is taken only if the same program is still in front. The viewer says why each one was taken.',
      'This box keeps a screenshot only when the program in front is not excluded and, with a browser in front, the ' +
      'browser extension reported the page, the page is not on the excluded sites or in an excluded category (banking ' +
      'and dating out of the box), and it is not a private window. With no page known, nothing is kept. What is not ' +
      'kept is never written to disk.',
      'They are deleted by themselves after the group\'s number of days, or a person\'s own number (Usage for a ' +
      'person). Only administrators see them, in Usage for a person, with a reason written to the Admin log; ' +
      'deleting one is logged too. A disk cap deletes the oldest first.',
      'Tell staff first: the agent shows the notice text once at each sign-in (per group). Several US states require ' +
      'written notice of electronic monitoring; checking the notice is yours.',
    ],
  },
  appcat: {
    title: 'App catalogue',
    short: 'Which kind of program each one is, for the work score',
    body: [
      'Every program the agents report is looked up here by its file name (excel.exe, erp.exe). The kind (Office, ' +
      'Business, Games...) is then marked Work, Neutral or Not work by each policy group (Usage for a person, What ' +
      'counts as work).',
      'Common programs are built in. Pick a kind for a program marked Unknown, or change a built-in one: your entry ' +
      'wins, and Built-in kind puts it back. The list shows the programs reported in the last 14 days.',
    ],
  },
  elkdns: {
    title: 'Elk DNS log',
    short: 'Name the PC behind a domain controller\'s lookup from the DNS questions the DCs log to Elasticsearch',
    body: [
      'PCs ask the domain controller for names, so the filter sees the DC\'s lookup, not the PC\'s. It matches most of them to the ' +
      'connection that followed; the rest show "via resolver, PC unknown". When the DCs log every DNS question they receive to ' +
      'an Elasticsearch (Elk) node, the box asks it which addresses asked that DC for the name from 2 minutes before the alert to ' +
      '30 seconds after (questions another DC forwarded are left out) and names the PC that asked most: "from DNS log", the others counted. ' +
      'The DC\'s own questions do not count: when only the DC asked, the alert stays the DC\'s. Remote-control programs, which ask for ' +
      'many of their servers, are looked up by their whole domain.',
      'This is used for alerts that would otherwise say "PC unknown" or only "likely: matched by address", on the wall (and its Latest blocks), the ' +
      'Intrusions page and in emails and webhooks. It never holds them up: a name not looked up yet shows a refresh later, and ' +
      'an email waits 2 seconds at most. If the node is slow or unreachable, alerts read as before.',
      'The box needs an API key that can only read the DNS log index (no other rights). The connection is always verified; ' +
      'paste the node\'s CA certificate if it uses its own. DNS relays that are not PCs (a router asking for the devices ' +
      'behind it) are listed with a name, so they are never shown as a PC.',
    ],
  },
  agentdash: {
    title: 'Agents',
    short: 'Every PC with the agent at a glance: work share, programs, busy hours, agent health; each view needs a reason',
    body: [
      'One page for all PCs with the Windows or Mac agent. Each PC\'s time at the keyboard is counted as Work, Neutral or Not ' +
      'work by the settings of the policy group the PC is in (the same rules as Usage for a person), and the PCs are ranked by ' +
      'their share of work: most productive first, or least. A PC needs an hour at the keyboard in the period to be ranked.',
      'The ranking is by PC, not by person: a shared PC mixes the people who use it. Click the main user for Usage for a ' +
      'person, or the PC for its Devices page. A low share can simply mean the work programs are not marked as work yet: ' +
      'mark them in Usage for a person (What counts as work) or the app catalogue (Settings, Agent).',
      'Also shown: the programs used most across all PCs, the not-work programs and sites that take the most time, the busy ' +
      'hours, each PC\'s usual first and last activity, idle time, time kept looking used while nobody was there (a mouse ' +
      'jiggler), and agents that are silent, turned off, out of date or (on a Mac) without Screen Recording.',
      'Each view goes in the Admin log with who looked and why. Comparing staff is not routine: follow your ' +
      'organisation\'s policy on monitoring staff.',
    ],
  },
  worktime: {
    title: 'Work time',
    short: 'How much of the time in front went on work, neutral or not-work sites and programs',
    body: [
      'The browser extension reports how long each page is in front while someone is at the keyboard. Each site then ' +
      'counts as Work, Neutral or Not work by the settings of a policy group (the group the person\'s device was ' +
      'filtered with; pick another at the top of the card).',
      'A site on the group\'s Work sites or Not-work sites list wins; otherwise its category decides (games, social ' +
      'networks, gambling, dating, adult and warez are Not work out of the box). Most work sites are in no category, ' +
      'so the Work sites list starts with common work tools; use Count as work on a person\'s sites to add more.',
      'With the Windows agent, programs count too: a program on the group\'s Work programs or Not-work programs list ' +
      'wins; otherwise its kind in the app catalogue (Settings, Agent) decides (Office, Business, Development, Design, ' +
      'Engineering and Communication are Work, Games, Music and video and Social are Not work out of the box). Browser ' +
      'time counts by the pages the extension reported; browser time with no page reported is Neutral. Idle and ' +
      'locked time are shown apart and never count.',
      'A percentage is a hint for a talk, not a ' +
      'verdict: reading a manual on a site marked Neutral is still work.',
    ],
  },
  captive: {
    title: 'Ask devices to sign in',
    short: 'A sign-in network: phones and laptops open the sign-in page by themselves when they join',
    body: [
      'When a phone, tablet or computer joins a network it fetches a known page (captive.apple.com, ' +
      'connectivitycheck.gstatic.com, www.msftconnecttest.com and a few others) to see whether the network wants a sign-in first.',
      'On a group with this on, those checks come to the box. A device nobody is signed in on is sent to the sign-in page, ' +
      'so the phone opens its "Sign in to network" sheet (a laptop opens the browser or shows a notice). Once the person has ' +
      'signed in, the checks get the usual answer and the sheet closes; the device has their policy group from then on.',
      'Nothing else is stopped: a device that does not sign in still browses with this group\'s policy. The sign-in page ' +
      'must be on (Settings, Directory). Use it for guest and Wi-Fi networks, not for domain PCs (their logon already names ' +
      'their person, so their checks get the usual answer).',
      'Audit only does not change it: the checks are not blocks.',
    ],
  },
  phone: {
    title: 'Phone app',
    short: 'A notification on an administrator\'s phone for each new access request, answered there',
    body: [
      'Add a phone shows a QR code. Scan it with the phone (Android, Chrome) while on the office Wi-Fi or the VPN, tap Set up, ' +
      'then Turn on notifications, and add it to the home screen. The code works once, for 10 minutes; the phone gets its own key ' +
      'and answers requests as the administrator who made the code. Remove a lost phone here: its key stops working at once.',
      'The notification has Allow (for good) and Decline; the app also has Allow for an hour and for today. Answers show in ' +
      'Requests and the Admin log as the administrator, "(phone)".',
      'Assistant (off unless ticked): the app gets Ask the Assistant, for any question the Assistant page takes, and Ask about ' +
      'this on each request and alert, which starts the question with who, the device, the site and their reason. Asked as the ' +
      'phone\'s administrator, in the Admin log with the phone\'s name; on the office Wi-Fi or the VPN only, never the away port.',
      'Alerts: the wall screen\'s alerts come to the phone too, critical ones unless it asks for more (This phone, on the app). ' +
      'Quarantine sends the device to the group new devices wait in (Devices page; it works with New devices wait off too) ' +
      'until you let it in; Block site puts the site on every group\'s Always block list; Handled takes the alert off every ' +
      'screen. Only administrators\' phones get these buttons.',
      'The box sends the phone\'s push service (Google\'s, on Android) an empty, signed message: the site, the name and the ' +
      'reason are never in it. The phone then asks the box what is new, so it must reach the box: the office Wi-Fi, the VPN, ' +
      'or, when ticked, the away port.',
      'Answer away from the office (off unless ticked): phones may then also fetch the waiting requests and answer them through ' +
      'the away port (Settings, Browser extension, Away address). Only the phone\'s own key opens that door, and only to the ' +
      'requests list; the rest of this web interface is never there. Answers sent that way are carried out within a few seconds.',
      'The phone opens the box at its office address (Settings, Browser extension, box address), so the phone must trust the box\'s ' +
      'certificate for that name (Status, Certificate): browsers only run such apps over HTTPS.',
    ],
  },
  away: {
    title: 'Away from the office',
    short: 'Laptops report to the box from anywhere, through one port on the firewall',
    body: [
      'Give the box\'s full name with the port people reach it on from outside, for example https://filter.example.com:8444. ' +
      'Inside, that name should lead to the box; outside, to the firewall, which forwards the port to this box\'s port 8444. ' +
      'Only the extension\'s reports, keys, settings and updates answer there: never this web interface or its sign-in.',
      'The certificate must be one browsers trust for that name (Let\'s Encrypt on the Status page). Turn off source NAT on ' +
      'the port forward, so the box sees the laptop\'s own public address: that is how it knows the laptop is away.',
      'Each browser first asks for its own key (with the key from Group Policy) and reports with it. Away, only those keys are ' +
      'taken, and you can turn off one laptop\'s key in the list below without touching the others.',
      'Reports from away are marked Away and kept under the laptop\'s last office address; where it is (its home address) ' +
      'is not stored. Reporting while away: always, only in working hours (the box\'s time zone), or never.',
      'When neither address answers, the browser keeps its reports (up to 20,000, about two weeks) and sends them when it can. ' +
      'The box takes reports up to 14 days old and keeps them 30 days.',
      'Block while away (off unless ticked): when the office address does not answer, the extension blocks what the ' +
      'laptop\'s policy group blocks (its group when last seen in the office), with this box\'s block page, Warn, and ' +
      'Request access. It works without an away address too, from the rules it got in the office. The box makes a compact ' +
      'copy of the category lists for it (about 2.5 bytes a site: a few MB, about 11 MB with the adult list), only when ' +
      'the lists change; laptops fetch it only then. Off: away laptops only report, like Monitor.',
      'What it blocks away: everything the laptop\'s group blocks, or Only security threats (malware, phishing, ' +
      'cryptojacking, with the group\'s Always allow list): home use is left alone and the laptop is still protected.',
      'Covers Edge and Chrome with the extension, not other apps. About once in 2,000 unknown sites the copy matches by ' +
      'chance: the block page then asks the box and opens the site if the box says so.',
    ],
  },
  terminal: {
    title: 'Web terminal',
    short: 'A root shell on the box, in the browser, guarded',
    body: [
      'For the odd job without SSH: check a service, read a log, run the diagnostic report. Anything typed runs as root, ' +
      'with full access to the box, so it is off until an administrator turns it on (with their password).',
      'Each time a terminal opens, the administrator types their password again, and the code from their phone when the ' +
      'account has two-step sign-in. It closes after 15 minutes with nothing typed (a notice comes a minute before), after ' +
      '8 hours in any case, and when the page is closed. At most 3 are open at once; any administrator can close one.',
      'Turning it on and off, every terminal opened and closed (how long, and why), and refused attempts go in the Admin log. ' +
      'Turn it off again when you are done; that closes open terminals too.',
    ],
  },
  updates: {
    title: 'Updates',
    short: 'A newer tested version: told, then installed with one click or by itself at night',
    body: [
      'Every 6 hours the box asks GitHub for the newest version whose checks passed. When one is ready, Update ready shows ' +
      'in the top bar for administrators, and one message goes out by email or webhook if those are set up on the Alerts page. ' +
      'A version still being tested is not offered.',
      'Update now runs the same installer as the install command, in the background. Before it changes anything it keeps ' +
      'a copy of the installed version (programs and settings). If the new version does not start, or the web interface ' +
      'does not answer, it puts that copy back by itself and says so. Filtering pauses for a few seconds while the ' +
      'services restart (traffic passes unfiltered meanwhile).',
      'Install updates automatically (off by default): a tested version is installed by itself during the night, between ' +
      '01:00 and 05:00 box time, the same way as Update now, and written in the Admin log as automatic. Each version is ' +
      'tried once. If it does not start, the box goes back and waits for an administrator before trying it again.',
      'With automatic updates off, nothing is installed unattended: only when an administrator presses Update now.',
    ],
  },
  rollback: {
    title: 'Earlier versions',
    short: 'Each update keeps the version it replaces',
    body: [
      'The last three versions are kept. Going back to one also puts back the settings as they were then, and restarts ' +
      'the services: filtering pauses for a few seconds (traffic passes unfiltered meanwhile) and the web interface reloads. ' +
      'On the box: wsa-backup rollback.',
    ],
  },
  sites: {
    title: 'Sites: one policy on several boxes',
    short: 'Boxes at different sites share one policy, box to box',
    body: [
      'Make a join code on one box and paste it on another. They then trust each other by their certificates\' keys and ' +
      'share the policy groups: categories, protection switches, Always allow, Always block and Active Directory groups. ' +
      'A change on any box is sent to the others at once. A box that was offline or cut off gets the latest policy as ' +
      'soon as it can be reached again: the others keep trying every 10 seconds, and it checks as soon as it starts. ' +
      'The list shows which boxes are up to date. If two boxes changed the policy, the later change wins.',
      'Device names are shared too, for devices the box knows by hardware (MAC) address: a laptop named at one site has ' +
      'that name at every site, whatever address it gets there. A name given to an address only (when the box does not ' +
      'know the device\'s hardware address) stays at that site, because the same address can be a different device ' +
      'elsewhere.',
      'Each site keeps its own addresses (subnets) for each group, so a group added at another site applies to nobody ' +
      'here until you give it addresses (or it uses AD groups). The mode, the certificate, devices and logs stay local, ' +
      'and every box keeps filtering on its own if the others cannot be reached. A group renamed at one site is a new ' +
      'group for the others.',
    ],
  },
  cert: {
    title: 'Box certificate',
    short: 'The certificate this web interface uses for HTTPS',
    body: [
      'Out of the box the web interface uses a self-signed certificate, so browsers warn. Give the box a name in your ' +
      'domain (like filter.example.com) and get a free Let\'s Encrypt certificate for it: the box proves the name is yours ' +
      'by adding a short-lived DNS record through your DNS provider (DNS-01), so it does not have to be reachable from the ' +
      'internet. It renews itself, keeping the same key.',
      'Or upload a certificate from your own certificate authority. The domain controller script trusts this box by the ' +
      'certificate\'s key: when the key changes (first Let\'s Encrypt certificate, an upload, going back to built-in), ' +
      'download the script again from the Logged-on users page.',
    ],
  },
  users_dc: {
    title: 'Connecting domain controllers',
    short: 'Install the reporter script once on each domain controller',
    body: [
      'The script runs as a scheduled task (as SYSTEM, at startup) and checks the Security log every 10 seconds. It ' +
      'talks to this box over HTTPS and only trusts this box\'s own certificate, by its fingerprint, which is written ' +
      'into the script. The token in the script lets it report; making a new token stops old copies.',
      'Logon events must be audited (they are by default on domain controllers: "Audit Logon" and "Audit Kerberos ' +
      'Authentication Service"). Install it on every domain controller, since each one only sees the sign-ins it handled.',
    ],
  },
  identify: {
    title: 'Identify new devices',
    short: 'Ask each new device once who it is (off unless you turn it on)',
    body: [
      'Normally the filter only listens. With this on, the first time a device shows up the box also asks it a few ' +
      'ordinary questions, once: its name in the company DNS, its Windows (NetBIOS) name and domain, its model ' +
      '(UPnP and mDNS, which printers, TVs and Macs answer), SNMP (switches, printers, UPS units) and an SMB hello, ' +
      'which tells the Windows version and domain without any password.',
      'There are no port scans and nothing is sent to addresses outside your network. A device that answers nothing ' +
      'is asked again after a day, at most three times.',
      'The Identify button on a device\'s page asks that one device right away, even with this switch off.',
      'The box needs to be able to reach the devices from its own address (its management port on the same network, ' +
      'or a route to it).',
    ],
  },
  private_mac: {
    title: 'Private address',
    short: 'The device uses a made-up hardware address for privacy',
    body: [
      'Modern phones and laptops (iPhone, Android, Windows) can make up a random hardware address for each Wi-Fi ' +
      'network, so they are harder to track. That is why the maker shows as hidden.',
      'The address stays the same on your network, so names and history still work. On company devices it can be ' +
      'turned off in the Wi-Fi settings ("Private Wi-Fi address" or "Random hardware address").',
    ],
  },
  settings: {
    title: 'Settings',
    short: 'The box itself: its clock and its management address',
    body: [
      'Time: the time zone and the time servers the box keeps its clock with. Network: the management port\'s ' +
      'address (from DHCP, or fixed), its gateway and DNS servers, and the box\'s host name.',
      'The filtering bridge (WAN and LAN ports) has no address and is not changed here.',
    ],
  },
  clock: {
    title: 'Clock',
    short: 'The box\'s time and time zone',
    body: [
      'Reports, the Activity times and scheduled emails use this time zone. The clock is kept right by the time ' +
      'servers next to it; "In sync" means it is.',
    ],
  },
  ntp: {
    title: 'Time servers (NTP)',
    short: 'Where the box gets the right time from',
    body: [
      'Standard uses Debian\'s public pool on the internet. In a Windows domain, list your domain controllers instead: ' +
      'they are the time source for every computer in the domain, and matching sign-ins to devices (Logged-on users page) works ' +
      'best when all clocks agree. Kerberos refuses clocks more than 5 minutes apart.',
    ],
  },
  connection: {
    title: 'How this box is connected',
    short: 'Where the box sits in your network, and what it can see',
    body: [
      'In line is the normal way: the box sits between your router and your network and sees everything. Use it when the ' +
      'box has two or more network ports.',
      'DNS server needs only one port and nothing rewired: your DHCP server tells devices to use the box for DNS, the box ' +
      'asks your own DNS servers and checks each answer for the device that asked. It sees names only, so apps, intrusion ' +
      'detection and site names inside HTTPS need in line. Only devices on private networks may ask it.',
      'Gateway on a stick also needs only one port: your DHCP server hands out the box as the devices\' gateway (and DNS ' +
      'server), the box forwards their traffic to your router under its own address and checks it like on the bridge. If ' +
      'the box stops, their internet stops, and the one port carries everything twice. HTTPS inspection works through the ' +
      'proxy in this mode. Try it on one device first by setting its gateway and DNS by hand.',
      'Watch only: on a managed switch, mirror (SPAN) the port your router or firewall is plugged into, both directions, to a ' +
      'free port on the box, and choose that port here. The box reads the copies and checks them like traffic on the bridge, ' +
      'but blocks nothing: what a policy would block or warn about is logged as Would block. Intrusion detection watches that ' +
      'port too. Good for a trial, or to see what is happening before going in line.',
    ],
  },
  mgmt_port: {
    title: 'Management port',
    short: 'The address you reach this web interface on',
    body: [
      'The management port is the box\'s own connection to your network: this web interface, the block page and ' +
      'its downloads use it. DHCP takes an address from your DHCP server; a fixed address never changes (best for a ' +
      'filter, so the block page address stays put - or reserve its address in DHCP).',
      'A change is tried for 2 minutes. Open the box at its new address and press Keep; otherwise it goes back to ' +
      'the old settings by itself, so a typo cannot lock you out. The block page moves with the address.',
    ],
  },
  web_port: {
    title: 'Web interface port',
    short: 'The port you open this web interface on',
    body: [
      '8443 is the standard. 80 and 443 belong to the block page, 53 to the filter and 22 to SSH, so they are refused.',
      'A new port is tried for 2 minutes. Open the box on the new port and press Keep; otherwise it goes back to the ' +
      'old port by itself. From a console, wsa-system web-revert goes back at once.',
    ],
  },
  web_access: {
    title: 'Who can open the web interface',
    short: 'Limit the web interface to the networks your IT staff use',
    body: [
      'Other addresses get a short refusal before any sign-in page. The block page is not affected: everyone still sees it. ' +
      'The wall screen and other sites\' boxes (Sites page) use the web interface too, so list their addresses as well.',
      'You cannot save a list that leaves out the address you are using. If you lock yourself out anyway (for example after ' +
      'moving desks), delete /etc/wsa/web.json from a console: everyone may open it again at once.',
    ],
  },
  web_session: {
    title: 'Sign-in',
    short: 'When people are signed out',
    body: [
      'Idle: nobody used the web interface for this long (a page that refreshes itself, like the Dashboard on a wall ' +
      'screen, counts as use). At most: signed out this long after signing in, whatever happens. Use the wall screen ' +
      'link for an always-on display instead of a signed-in browser.',
    ],
  },
  directory: {
    title: 'Directory',
    short: 'Your Active Directory (or other LDAP directory)',
    body: [
      'The box reads users and groups from it: to let IT staff sign in with their own accounts, to find people\'s groups ' +
      'for policy groups by AD group, and to search group names on the Policy page. It never changes anything in the directory.',
      'The service account only needs to read: an ordinary domain user with a long password that does not expire is ' +
      'enough. Do not use an administrator account. Its password is kept on this box only (readable by root) and is ' +
      'never shown again.',
      'The connection is always encrypted (LDAPS or StartTLS) and the server\'s certificate is always checked, so use ' +
      'the servers\' full names as on their certificates. Plain LDAP (unencrypted) is not offered.',
    ],
  },
  directory_signin: {
    title: 'Domain accounts',
    short: 'Sign in with domain accounts, by Active Directory group',
    body: [
      'With the directory connected (Settings, Directory), people sign in here with their usual domain name and password. ' +
      'Nothing is created on this box. Who may sign in, and as what, comes from their Active Directory groups, checked at ' +
      'every sign-in: one or more groups for administrators, and optionally groups for the help desk (look at everything, ' +
      'change nothing).',
      'Taking someone out of the group in AD takes their access away here at their next sign-in. Two-step sign-in works for ' +
      'domain accounts too. The box\'s own accounts (root, members of sudo or wsa-admin) keep working if the directory is ' +
      'unreachable.',
    ],
  },
  directory_ca: {
    title: 'Certificate authority',
    short: 'So the box can trust your domain controllers',
    body: [
      'Domain controllers usually get their certificates from your organisation\'s own CA (Active Directory Certificate ' +
      'Services), which no Debian box knows. Paste that CA\'s certificate here.',
      'To get it: on a domain computer, open certlm.msc, then Trusted Root Certification Authorities, Certificates; find ' +
      'your CA (often named after the domain), right-click, All Tasks, Export, choose Base-64 encoded X.509 (.CER). ' +
      'Open the file here, or paste its text.',
      'The test says when a certificate is not trusted or is for another name.',
    ],
  },
  directory_use: {
    title: 'Directory sign-in',
    short: 'Who may sign in to this web interface with a directory account',
    body: [
      'Members of the administrators groups can change everything; members of the help desk groups can look but not ' +
      'change. Groups inside these groups count too. Anyone else is refused, with the same message as a wrong password.',
      'They sign in with their usual name (name, DOMAIN\\name or name@domain) and password; the directory checks the ' +
      'password. Each sign-in reads their groups again, so taking someone out of the group takes effect at their next ' +
      'sign-in. Two-step sign-in works for them as for everyone.',
      'The box\'s own accounts (root, wsa-admin) always keep working, so a directory or network problem never locks you out.',
    ],
  },
  directory_check: {
    title: 'Check a person',
    short: 'Their groups, and what directory sign-in gives them',
    body: ['Uses the saved settings. Handy before turning sign-in on, and to see why a policy group by AD group does or does not apply.'],
  },
  language_people: {
    title: 'What people on the network see',
    short: 'The language of the block page, the warning page and the request form',
    body: [
      'Built in: English, Español, Français, Deutsch, Nederlands, Português and Italiano. "Each visitor\'s own" follows ' +
      'the language set in each person\'s browser, so a mixed school or office gets the right one for everyone. It is the ' +
      'default, and the browser extension\'s block page (laptops away from the office) follows it too.',
      'Texts you wrote yourself on the Branding page are shown as written, whatever the language: to use the translated ' +
      'standard texts, leave those boxes empty there. Categories, buttons and messages are always translated.',
      'The translations are short and plain; tell us if one reads oddly in your language.',
    ],
  },
  language_formats: {
    title: 'Dates and times',
    short: 'Day and month order, and a 12- or 24-hour clock',
    body: [
      '"Each browser\'s own" shows dates the way each computer is set up. Choosing a format makes every screen agree: ' +
      'this web interface, the wall screen, the time on the block page and the dates in the summary emails.',
      'The web interface itself is in English.',
    ],
  },
  proxy_mode: {
    title: 'Proxy mode',
    short: 'Filter browsers that are set to use a proxy',
    body: [
      'For networks that set browsers to use a proxy (Group Policy, a setup file or WPAD), for example where the box cannot ' +
      'sit in line, or for a second building. The proxy is part of the filter and uses the same policy: groups, categories, ' +
      'lists, SafeSearch, Warn and Audit only. Bridge filtering carries on as before, and the two can be used together.',
      'HTTPS is not decrypted: the proxy checks the site name the browser asks for, and the name in the encrypted ' +
      'connection\'s handshake, so a connection opened for an allowed name cannot carry a blocked site.',
      'The filter picks up a change within a few seconds. Off is the default.',
    ],
  },
  proxy_access: {
    title: 'Who may use the proxy',
    short: 'Only your own networks',
    body: [
      'An open proxy would let anyone use your internet connection, so only the networks listed here may use it; others get ' +
      'a refusal. 0.0.0.0/0 is refused for that reason. The proxy never connects to this box itself.',
    ],
  },
  proxy_pac: {
    title: 'Browser setup file',
    short: 'The PAC file browsers fetch to find the proxy',
    body: [
      'The proxy serves it at /proxy.pac on its own port, and the block page serves the same file at /wpad.dat on port 80 for ' +
      'automatic detection (WPAD).',
      '"Go direct if the proxy is down" lets browsers carry on unfiltered when the filter is stopped, like the bridge does ' +
      '(fail-open). Turn it off to stop browsing instead.',
    ],
  },
  proxy_setup: {
    title: 'Pointing browsers at the proxy',
    short: 'Group Policy, WPAD, or by hand',
    body: [
      'Group Policy is the usual way: Edge and Chrome have a "proxy script URL" (PAC URL) policy; Windows Internet settings have ' +
      '"Use automatic configuration script". Firefox follows the Windows settings, or its own policies.',
      'Signing in to the proxy (proxy authentication) is not asked for: people are told apart by their device, as on the bridge, ' +
      'and by the domain controller\'s sign-in events.',
    ],
  },
  inspect_on: {
    title: 'HTTPS inspection',
    short: 'Look inside HTTPS for chosen groups, through the proxy or on the bridge',
    body: [
      'Off by default. For the groups you choose, HTTPS through the proxy is opened with a certificate made for each site ' +
      'by the inspection CA, so the filter sees whole addresses, not only site names. Those devices must use the proxy and ' +
      'trust the CA; others would see certificate warnings, so choose groups of managed computers only.',
      'The real site is always reached over a second encrypted connection whose certificate is fully checked. A site ' +
      'with an invalid certificate is refused with the reason.',
      'Through the proxy: devices set to use it (Settings, Proxy). On the bridge too: the HTTPS (IPv4) of devices in the ' +
      'chosen groups is taken off the bridge as it passes and inspected the same way, with no proxy settings on the ' +
      'devices. Their QUIC and IPv6 HTTPS are stopped so browsers use IPv4 HTTPS. A device\'s first connection after it ' +
      'is added waits a second. The sites are then reached from this box\'s own address.',
      'Turning it off, or the filter stopping, puts everything back as it was at once (nothing is held back).',
      'Log searches: the words people search for (Google, Bing, YouTube and others) go on the device page and in ' +
      'Reports, and worrying ones raise alerts. Off: no search words are kept.',
      'Old, unsafe settings are not offered: SSL 2 and 3 and TLS 1.0 and 1.1 are never used, and certificates and ' +
      'site names are always checked.',
    ],
  },
  inspect_ca: {
    title: 'Inspection CA',
    short: 'The certificate authority devices trust for inspected sites',
    body: [
      'Either the box makes its own CA (you then put its certificate on the devices, usually by Group Policy), or the box ' +
      'makes a request that your Active Directory Certificate Services signs as a subordinate CA (domain computers then ' +
      'trust it already).',
      'The private key is made on this box and never shown or downloaded. A backup includes it only when the backup has a ' +
      'passphrase. Removing the CA turns inspection off.',
    ],
  },
  inspect_exempt: {
    title: 'Never inspected',
    short: 'Sites that stay encrypted end to end',
    body: [
      'Built in: system updates, Microsoft and Apple sign-in, calls and messaging apps, and Microsoft 365 mail (they refuse ' +
      'or should not get a substituted certificate). Banks come from the Banking category list (Lists page), downloaded ' +
      'daily. Add health, HR or legal sites of your own.',
      'Sites that are never inspected are still filtered by name, as without inspection.',
    ],
  },
  why: {
    title: 'Why?',
    short: 'Every step the filter takes for a device and a site',
    body: [
      'The filter answers itself, with the same code that decides, so this is exactly what it does: the policy group ' +
      'and why (who is signed in, which device-name pattern matched, or which address range), then each check in order - ' +
      'Always allow, Always block, filter bypass (encrypted DNS), then the security and content category lists - and ' +
      'where it stopped.',
      'For a list match it names the entry that matched (often a parent domain: facebook.com covers m.facebook.com), its ' +
      'line in the downloaded list, and where that list comes from. For your own lists, the line on the Policy page.',
      'It uses today\'s settings. From the Activity page (the magnifier at the end of each row) it also says when the ' +
      'result at the time was different.',
    ],
  },
  timeline: {
    title: 'Timeline',
    short: 'What this device did, visit by visit',
    body: [
      'Each line is a visit: everything the device did with one website, joined together while the gaps stay under ' +
      '10 minutes. The time shows when it started and ended, with how long it lasted and how much data it used.',
      'Red lines were blocked. The smaller grey names are other parts of the same site (for example images or ' +
      'videos served from another address of the same company).',
      'Some lines are the device working on its own - updates, sync, telemetry - not a person clicking.',
      'With HTTPS inspection, searches show on the line as small labels. Worrying ones are red.',
    ],
  },
  searches: {
    title: 'Searches',
    short: 'What people searched for',
    body: [
      'The words typed into Google, Bing, YouTube, DuckDuckGo, Yahoo, Ecosia, Brave and Startpage. They can only be ' +
      'read with HTTPS inspection on (Settings, HTTPS inspection, Log searches), for the devices that are inspected.',
      'Red ones match a worrying topic: self-harm or suicide, violence or weapons, extremism, drugs, or your own watch ' +
      'words. A match is a reason to look, not proof: a pupil writing an essay on drugs searches for drugs too.',
      'Only signed-in staff see the words. The wall screen shows that a worrying search happened and on which device, ' +
      'not what was searched.',
    ],
  },
  search_watch: {
    title: 'Worrying searches',
    short: 'Searches that raise alerts',
    body: [
      'The newest searches that matched a worrying topic, with who searched and when. The same searches raise an ' +
      'alert on the wall screen and by email (Alerts sets how serious each topic is).',
      'Watch words: add your own words and phrases (names of local people or places, new slang). Each matches as a ' +
      'whole word or phrase, so \u201cskill\u201d never matches \u201ckill\u201d. Each built-in topic can be turned off.',
    ],
  },
  activity_chart: {
    title: 'Activity chart',
    short: 'How busy the device was over time',
    body: [
      'Each bar is one hour (or 6 hours, or a day for longer ranges). Its height is the number of lookups; the red ' +
      'part is how many of them were blocked. Hover over a bar to see the numbers.',
      'Busy bars at night are usually updates or apps working in the background.',
    ],
  },
  categories: {
    title: 'Blocked categories',
    short: 'Kinds of websites this group cannot open',
    body: [
      'Each category is a list of websites of one kind (gambling, adult, games...), downloaded every day from ' +
      'public, well-maintained sources. Tick a category to block every site on its list for this group.',
      'The Security ones (malware, phishing, crypto mining) protect against attacks and should stay on for everyone.',
      'Greyed-out categories have not been downloaded. Turn their download on under Status, Category lists.',
      'A ticked category is blocked. The choice under its name can make it Warn or Monitor instead, or Off (the same ' +
      'as unticking it). That way one group can block most things and only warn on, or just watch, a few. See the ' +
      'help next to that choice.',
    ],
  },
  cat_actions: {
    title: 'What happens: Block, Warn, Monitor or Off',
    short: 'One setting per category, app and download type, for this group',
    body: [
      'This choice is on every category (Newly registered, VPN, File hosting and Piracy included), every app and ' +
      'every download type. Only the four security categories do not have it: they are always blocked.',
      'Block: blocked with the block page. Ticking a tile starts it on Block.',
      'Warn: the warning page with Continue. Continuing is logged and opens that site on that device for a while. ' +
      'For things people sometimes need for work (social networks, file sharing).',
      'Monitor (allow, log): not blocked at all, but every visit is logged as "Monitored" in Activity, counted in ' +
      'reports, and raises a wall alert at the level set under What raises an alert. For things you want to know ' +
      'about without stopping them yet.',
      'Off: not blocked and not singled out (the same as leaving the tile unticked).',
      'It is for this group only. Other groups are not affected.',
      'Audit only (the switch at the top of the page for the whole box, or the one under Protection for this group): ' +
      'Block and Warn are only logged, as "Would block", and nothing is stopped. Monitor still logs as Monitor. Switch ' +
      'Audit only off and everything works as set here.',
      'Apps: the choice covers the app\'s websites and its own connections (and its port match, if on). Warn shows ' +
      'the warning page on its websites; a program\'s own connection (BitTorrent, a game, a VPN client) has no page ' +
      'to show, so Warn blocks that part. Monitor lets all of it through and logs it.',
      'Download types: a download has no page to continue from, so Warn blocks it like Block (the block page ' +
      'says whom to ask). Monitor lets the file through and logs it with its name.',
      'HTTPS sites (nearly all of them): the warning page and the block page can only show for devices in groups with ' +
      'HTTPS inspection on. Everywhere else the browser shows its own connection error, with no Continue button, so ' +
      'Warn works like Block on those sites.',
      'If a security category blocks something it should not, put that one site on Always allow.',
      'What wins, in order: Always allow, Always block, encrypted DNS, apps, then the category with its setting. ' +
      'Schedules decide whether a category is ticked at this time of day; its setting then applies. "Why?" next to ' +
      'any line in Activity shows the setting that was used.',
    ],
  },
  detect: {
    title: 'Threat detection',
    short: 'Signs of trouble in the traffic, as alerts',
    body: [
      'Five checks over the last day of traffic. None of them blocks anything; each raises an alert (set how loud ' +
      'under What raises an alert, or turn it off).',
      'Data hidden in DNS: one device makes many long, random-looking lookups under one domain. Malware and data-theft ' +
      'tools can smuggle data out this way, because DNS is rarely blocked.',
      'Regular check-ins: one device contacts a server that hardly any other device uses, at a steady interval, for ' +
      'hours. Malware often calls home like this. Some update or monitoring tools do too: add them under Ignore.',
      'Look-alike site: a site name that imitates one of your domains or brands (examp1e.com, example-login.com), or ' +
      'mixes alphabets (a Cyrillic letter in a Latin name). Usually a phishing link.',
      'Big upload: one device sends more than the limit to one site in a day. Protected apps (OneDrive, Google ' +
      'Drive...) are left out.',
      'First VPN use: a device uses a VPN, proxy, Tor or tunnel for the first time in 30 days.',
      'DNS servers that look up for others: list your domain controllers here. PCs ask them and they ask the internet, ' +
      'so their lookups would name the domain controller. Each one is credited to the device that connected to that ' +
      'name within 30 seconds, shown "via" the server with how it was matched (by name; or likely, by address). ' +
      'Nobody matched: "via resolver, PC unknown" (often: PCs and the domain controller keep answers for a while).',
    ],
  },
  apps: {
    title: 'Apps',
    short: 'Programs and services this group cannot use',
    body: [
      'Blocking an app stops its websites (by site name, in DNS and in the HTTPS handshake) and the connections the ' +
      'program makes itself, recognised by the first bytes it sends (its protocol greeting): BitTorrent, SSH, remote ' +
      'desktop, OpenVPN, WireGuard and others. Not by port, so other programs on the same port keep working.',
      'Also by port (rough): for apps that hide their greeting, you can add a match by port. It catches the app when ' +
      'nothing else does, but also any other program using those ports. Turn it on only after checking ' +
      '"What would this break?".',
      'Each blocked app has a "What happens" choice under it: Block, Warn or Monitor (allow and log). See the help ' +
      'next to that choice.',
      'Protected apps (Teams, Zoom, Microsoft 365, Google Workspace, updates...) are checked first: no other app rule, ' +
      'port match or category stops them. You can protect more apps from "What would this break?".',
      'In Audit only, app connections show as "Would block". Set to Warn, the app\'s websites show the warning page; a ' +
      'program\'s own connections have no page to show, so they are blocked. Set to Block, both are stopped.',
      '"What would this break?" shows what the filter saw from this group in the last 7 days: how many connections and ' +
      'devices, how they were recognised, and which protected apps those devices also use.',
    ],
  },
  device_side: {
    title: 'Which side',
    short: 'Where the device detector heard a device',
    body: [
      'The device detector listens on both bridge ports and notes which one a device\'s announcements come in on: the LAN ' +
      'port (behind the filter) or the WAN port (outside it). On the WAN port it only lists devices with private addresses, ' +
      'so a modem\'s or provider\'s network does not fill the list.',
      'Normally only your router is on the WAN side. Anything else there is plugged in outside the filter (next to the ' +
      'router, or on a switch between the router and this box): its traffic is not filtered or logged. A device that ' +
      'moves is shown on the side it was last heard on. If the whole house shows as LAN and your test device as WAN, the ' +
      'two cables are the other way round: swap them at the box.',
    ],
  },
  schedules: {
    title: 'Schedules',
    short: 'Rules by time of day for this group',
    body: [
      'A schedule changes this group\'s categories for part of the day or week: block more (social media during ' +
      'lessons) or allow something that is normally blocked (games at lunch). Outside its times the group\'s own ' +
      'categories apply as usual.',
      'Times are the box\'s own clock (Settings, Time). A schedule that ends before it starts runs past midnight: ' +
      '22:00 to 06:00 on Friday is Friday night into Saturday morning. 00:00 to 00:00 is the whole day. No days ticked ' +
      'means every day.',
      'When schedules overlap, blocking wins over allowing. Security categories (malware, phishing, crypto mining, ' +
      'threats) are always blocked; a schedule cannot allow them. The Always allow and Always block lists apply at ' +
      'all times.',
    ],
  },
  limits: {
    title: 'Time and data limits',
    short: 'A daily allowance per device',
    body: [
      'A limit gives each device in this group so many minutes, or so many megabytes, a day: for some categories ' +
      '(games, social networks) or, with no category picked, for all traffic. A limit can have both.',
      'When a device has used it up, those sites are blocked for it until midnight on the box\'s clock. The block ' +
      'page says the daily limit is used up. The Always allow list still wins.',
      'Time is counted roughly: a minute counts when the device looked up or was connected to one of the sites in ' +
      'it. A video left playing counts; a long article read after the page loaded may not. Data is counted from ' +
      'connections as they end, so a long download shows when it finishes.',
      'Limits are per device (address). A person on two computers gets the allowance on each.',
    ],
  },
  downloads: {
    title: 'Downloads',
    short: 'Files this group cannot download',
    body: [
      'Programs, scripts, disk images and password-protected archives are how most scams and malware get onto a ' +
      'computer. A download is recognised by what the file is: the name the site gives it, the type it declares and its ' +
      'first bytes (a Windows program starts with "MZ"). Pictures, pages and a page\'s own scripts are never counted.',
      'Only downloads the box can see are checked: HTTPS from groups with HTTPS inspection on, and plain HTTP through the ' +
      'proxy. Without inspection a download is hidden inside the encrypted connection.',
      'Trusted download sites (the vendors\' own download servers: Microsoft, Ubuntu, Debian, Apple, Google and others) ' +
      'are never checked, however big the file. Add your own suppliers there; never sites where anyone can upload files.',
      'Each type has a "What happens" choice: Monitor lets those files through and logs each one with its name (to ' +
      'see what people download before you block it); Warn and Block both block, since a download has no ' +
      'page to continue from.',
      'To let one site\'s downloads through for a group, put the site on its Always allow list. A blocked download ' +
      'shows the block page with the file name, also when set to Warn. In Audit only it shows as "Would block" in Activity.',
    ],
  },
  scan: {
    title: 'Virus scanning',
    short: 'Files checked for viruses before they are delivered',
    body: [
      'ClamAV, the free open-source virus scanner, checks files as people download them. Its virus database downloads ' +
      'when you turn it on (a few minutes) and updates itself every few hours.',
      'Only files the box can see are scanned: HTTPS from groups with HTTPS inspection on, and plain HTTP through the ' +
      'proxy. Pictures, pages and a page\'s own scripts are not scanned.',
      'Files up to 25 MB are held until scanned, then delivered or blocked. Bigger files pass straight through, and so ' +
      'do files from trusted download sites (Policy, Downloads), so a big Windows or Linux image never waits.',
      'It never stops traffic by failing: if the scanner is down, busy or slow, files pass unscanned, and the wall ' +
      'screen shows that it is not running. In Audit only files with a virus are delivered and reported.',
      'Test it with the EICAR test file (a harmless file every virus scanner reports) from a device that goes through ' +
      'the box.',
    ],
  },
  enforce: {
    title: 'Audit only or Live',
    short: 'Try the policy without stopping anything',
    body: [
      'Live (Audit only off): every category, app and download type does what it is set to: Block, Warn or Monitor. ' +
      'Always block, SafeSearch and encrypted DNS blocking work too.',
      'Audit only: nothing is blocked, no warning page is shown and SafeSearch is not forced, but everything is ' +
      'logged. What would be blocked or warned about shows as "Would block" in Activity and on the devices, and raises ' +
      'the same wall alerts. Monitor still logs as Monitor. Use it to try the box, or a new group, on a live network first.',
      'The switch at the top of the Policy page is for the whole box. Each group also has its own switch, under ' +
      'Protection: turn it on to try one group\'s settings while the others are live. A group with its switch on shows ' +
      'an Audit badge on its tab.',
      'Still on in Audit only, because they only keep sites visible: removing the ECH key, asking browsers to use ' +
      'HTTPS instead of QUIC, and the "this network filters DNS" answers.',
    ],
  },
  protection: {
    title: 'Protection',
    short: 'Stops the usual tricks for getting around the filter',
    body: [
      'Browsers and apps have several ways to hide where they are going. These switches close those gaps so the ' +
      'filter can see and apply the policy. The defaults suit almost everyone.',
    ],
  },
  block_doh: {
    title: 'Block encrypted DNS',
    short: 'Keeps devices from hiding their lookups',
    body: [
      'Some browsers can send their "where is this website?" questions in an encrypted tunnel to Google, Cloudflare ' +
      'and others, straight past the filter. With this on, those services are blocked, so devices fall back to the ' +
      'normal way and the filter sees every lookup.',
      'Nothing breaks: browsers switch back automatically.',
    ],
  },
  quic: {
    title: 'Block QUIC (HTTP/3)',
    short: 'Makes browsers use the connection type the filter can check',
    body: [
      'QUIC is a newer, faster way to connect to websites (HTTP/3). With this on, browsers quietly fall back to ' +
      'normal HTTPS, which works everywhere. Most people never notice a difference.',
      'With it off, QUIC is allowed but still checked: the filter reads the site name from the first QUIC packets ' +
      '(their keys are public by design), blocks or warns as for HTTPS, and logs the visit. Data use of QUIC ' +
      'connections is counted too. Blocking stays the safer choice for apps that use other QUIC versions.',
    ],
  },
  safe_search: {
    title: 'Force SafeSearch',
    short: 'Turns on the safe mode of search engines and YouTube',
    body: [
      'Google, Bing, DuckDuckGo and YouTube all have a "safe" mode that hides explicit results. With this on, the ' +
      'filter sends these sites to their safe versions, and people cannot switch it off in their settings.',
      'Good for schools, guests and shared computers.',
    ],
  },
  strip_ech: {
    title: 'Remove Encrypted Client Hello',
    short: 'Keeps the site name visible to the filter',
    body: [
      'Encrypted Client Hello (ECH) is a new browser feature that hides which website a connection is going to. ' +
      'With this on, the filter quietly turns it off for your network, so it can keep checking site names. ' +
      'Sites work normally.',
    ],
  },
  bypass_canaries: {
    title: 'Turn off browser bypass',
    short: 'Tells browsers and phones not to go around the filter',
    body: [
      'Firefox and iCloud Private Relay first ask the network whether they are allowed to go around it. With this ' +
      'on, the filter answers "no", so they keep using your network\'s filtering, as the network owner intends.',
    ],
  },
  allow: {
    title: 'Always allow',
    short: 'Sites this group can always open, even if a category blocks them',
    body: [
      'Type one site per line, like example.com. It covers the whole site, including addresses such as ' +
      'www.example.com and mail.example.com.',
      'Use it when a category blocks something people need for work. It wins over the categories, but not over ' +
      'Always block.',
    ],
  },
  deny: {
    title: 'Always block',
    short: 'Sites this group can never open',
    body: [
      'Type one site per line, like example.com. It covers the whole site. Blocked sites show the block page in the ' +
      'browser, which tells the person it was blocked by the administrator.',
    ],
  },
  groups: {
    title: 'Groups',
    short: 'Different rules for different people and devices',
    body: [
      'A group is a set of rules for some of your devices. Pick them in one of two ways:',
      'By who: Active Directory groups (for example Mechanical Engineers) or device names (KIOSK-*). The group follows ' +
      'those people and devices across the whole network, or only the subnets you list.',
      'By address: leave "Who it is for" empty and list addresses or subnets - for example printers on 172.16.1.0/24, ' +
      'phones on 172.16.2.0/24, guest Wi-Fi, or one computer (10.0.5.23). When a device matches several, the most ' +
      'specific wins: a single address beats a range, and a small range beats a big one.',
      '"Everyone" (0.0.0.0/0) catches every device no other group takes. Groups chosen by who come first.',
    ],
  },
  services: {
    title: 'Services',
    short: 'The programs that make up the filter',
    body: [
      'Filter: checks lookups and connections against the policy. Block page: what people see when a site is ' +
      'blocked. Fail-open guard: keeps the internet working if anything goes wrong. Web UI: this page. ' +
      'Device detector: learns what each device is.',
      'All of them should say Running. If one does not, it restarts by itself within seconds; if it stays down, ' +
      'restarting the box usually fixes it.',
      'Filter open files (on the System card): every network connection the filter carries (HTTPS inspection on the ' +
      'bridge, proxy mode) uses one or two, plus its own logs. Above 80% of the limit an alert is raised; at 95% the ' +
      'filter restarts itself (a pause of a few seconds, too short for the fail-open guard to switch) rather than ' +
      'stall. If it keeps climbing while the network is quiet, send the diagnostic report.',
    ],
  },
  failopen: {
    title: 'Bridge and fail-open',
    short: 'How traffic passes through the box, and what happens if it fails',
    body: [
      'The box sits between your router and your network like a cable with a brain: everything passes through it. ' +
      'That is the bridge.',
      '"Fail-open" means that if the filter software stops or the box has a problem, traffic keeps flowing ' +
      'unfiltered rather than cutting everyone off. "Filtering (inline)" is the normal state; "Bypass" means traffic ' +
      'is passing straight through right now.',
      'With a bypass card, every switch between inline and bypass drops the link for everyone for a moment (a few ' +
      'seconds). Drops to bypass counts them. A few a week is normal (updates, restarts). Many in a day means ' +
      'something keeps failing: the box then holds bypass longer each time (1, 5, 15 minutes, then an hour) and raises ' +
      'an alert. The reason is shown on the line under the count; if it does not settle, put the box in bypass ' +
      '(or take it out of the path) and send the diagnostic report.',
    ],
  },
  ports: {
    title: 'Ports',
    short: 'Which network ports are connected, and which way traffic goes',
    body: [
      'The picture shows the way traffic between the internet (WAN) and your network (LAN) takes right now: through ' +
      'the filter (normal), around it on the bypass relays (appliances, when the filter or the box has a problem), ' +
      'or through the box without filtering (the filter stepped aside).',
      'Below it, every wired port: its job, whether a cable with a working device on the other end is plugged in, ' +
      'its speed, and how much is going in and out right now. The lights on each jack: left = link, right = traffic.',
    ],
  },
  health: {
    title: 'Hardware health',
    short: 'Temperatures, fans and disks',
    body: [
      'Read from the box\'s own sensors and the disks\' self-checks (SMART). Problems also show on the wall screen: ' +
      'overheating, a fan that stopped, a disk that is failing or nearly full.',
      'Reallocated sectors are spots the disk has replaced with spares. A few, staying the same, are normal on an ' +
      'older disk; a growing number, or unreadable sectors, means it is time to replace it.',
    ],
  },
  watchdog: {
    title: 'Watchdog',
    short: 'Restarts the box by itself if it freezes',
    body: [
      'Most mainboards have a watchdog timer. While the box runs normally, Linux resets it every few seconds; if the box ' +
      'freezes and stops resetting it, the mainboard restarts the box after about a minute.',
      'It is off until you turn it on. Turning it on loads the usual chipset watchdog drivers if none is running; if the ' +
      'box has no watchdog, it says so and nothing changes. During the restart a bypass card keeps the network running.',
    ],
  },
  bypass: {
    title: 'Hardware bypass',
    short: 'The relay board that keeps the network running if the box fails',
    body: [
      'Some appliances have a relay board between the WAN and LAN ports. While the filter is healthy it puts the ' +
      'network through the box; if the filter stops, the box hangs or the power goes, the relays join WAN and LAN ' +
      'directly and the network keeps running, unfiltered.',
      'This card only appears on hardware whose relay board we know (from its motherboard and network chips). The ' +
      'board itself cannot be detected, so the test shows it is there and works before you turn it on.',
    ],
  },
  lookinside: {
    title: 'Look inside the lists',
    short: 'Which category lists name a site, and on which line',
    body: [
      'The category lists are kept on this box, so anything in them can be looked up. Type a site, or part of a name, ' +
      'and choose one list or all. Each line found shows the list, its line number and the site it names; the site ' +
      'itself comes first, then everything else with those letters in its name.',
      'A site you think is in the wrong list: Wrong category? puts it in Category corrections, below, to put right. ' +
      'Sites already corrected say so.',
      'At most 200 lines are shown; the counts say how many each list has in all.',
    ],
  },
  corrections: {
    title: 'Category corrections',
    short: 'Put a site the lists got wrong in the right category',
    body: [
      'The category lists come from public sources and are sometimes wrong: a fashion magazine listed as Adult, a ' +
      'company\'s own site listed as Games. A correction puts the site in the right category, or in none, for the site ' +
      'and everything under it (www., shop. and so on), in every policy group.',
      'Corrections stay through the nightly list downloads, and they count straight away. The why-was-it-blocked steps ' +
      'say when a correction decided a site\'s category, and have a "Wrong category?" link for administrators.',
      'To let only one group use a site without changing what it is, put it on that group\'s Always allow list instead.',
      'Every correction (and its removal) goes in the Admin log, with who made it and why. Remove one to go back to the list\'s category.',
    ],
  },
  lists: {
    title: 'Category lists',
    short: 'The website lists behind the categories',
    body: [
      'These are downloaded every night from public sources (mainly the UT1 lists of the University of Toulouse, ' +
      'plus abuse.ch threat data) and kept on the box. The number is how many sites each list holds.',
      'Use the switches to choose which lists the box downloads. A list that is off cannot be blocked by any group. ' +
      'The Adult list is large (millions of sites), so it is off until you turn it on; check the box has the memory.',
    ],
  },
  wall: {
    title: 'Wall screen',
    short: 'A screen for the IT office that shows what needs attention, without signing in',
    body: [
      'The wall screen is meant for a TV or monitor in the IT office or NOC. It shows one big answer - all clear, ' +
      'or what needs attention - plus a few numbers, and refreshes itself every 15 seconds. It never signs out.',
      'It is read-only: nobody can change anything from it. Choose who can open it: only signed-in administrators ' +
      '(Off), anyone with its link (the link holds a secret key), or anyone on the network.',
      'It shows device names and the sites in the alerts, so put it where only the people who should see that can.',
    ],
  },
  wall_alerts: {
    title: 'Alerts',
    short: 'Things an administrator should know about right away',
    body: [
      'Critical: a device tried to reach a malware, phishing or crypto-mining site (it may be infected), a filter ' +
      'service stopped, or filtering is off. Serious: an adult site was blocked. Warning: a VPN or proxy was blocked ' +
      '(someone may be trying to get around the filter), or the category lists are out of date. Info: a new device ' +
      'joined the network.',
      'Repeats are grouped: one line per device and site, with how many times it happened. Mark a line as handled ' +
      'once you have dealt with it; it comes back only if it happens again. Problems with the box itself stay until fixed.',
      'This is based on what the filter blocks. It is not a full intrusion-detection system.',
      'You choose which kinds of blocks raise an alert, and how loud, under "What raises an alert".',
    ],
  },
  alert_levels: {
    title: 'What raises an alert',
    short: 'Pick which blocked sites show up on the wall screen, and how loud',
    body: [
      'Every blocked site is recorded in Activity. This only decides which ones also pop up as alerts on the wall ' +
      'screen and the Dashboard.',
      'Critical and Serious turn the wall screen\'s banner red; Warning turns it amber; Info only adds a line. ' +
      'No alert keeps that kind of block quiet.',
      'Encrypted DNS is off by default: phones and browsers try it on their own many times a day, which would ' +
      'flood the screen.',
    ],
  },
};

function helpTip(key) {
  const h = HELP[key];
  if (!h) return '';
  return '<button type="button" class="help" data-help="' + key + '" title="' + esc(h.short) +
    '" aria-label="What is ' + esc(h.title) + '?">' + icon('info') + '</button>';
}

function openHelp(key) {
  const h = HELP[key];
  if (!h) return;
  closeHelp();
  const back = document.createElement('div');
  back.className = 'help-back';
  back.innerHTML = '<aside class="help-panel" role="dialog" aria-modal="true" aria-labelledby="help-title">' +
    '<div class="help-head">' + icon('info') + '<h2 id="help-title">' + esc(h.title) + '</h2>' +
    '<button type="button" class="icon-btn" id="help-close" title="Close">' + icon('x') + '</button></div>' +
    '<p class="help-short">' + esc(h.short) + '</p>' +
    h.body.map(function (p) { return '<p>' + esc(p) + '</p>'; }).join('') + '</aside>';
  document.body.appendChild(back);
  back.addEventListener('click', function (ev) { if (ev.target === back) closeHelp(); });
  document.getElementById('help-close').addEventListener('click', closeHelp);
  document.getElementById('help-close').focus();
}

function closeHelp() {
  const b = document.querySelector('.help-back');
  if (b) b.remove();
}

document.addEventListener('click', function (ev) {
  const b = ev.target.closest && ev.target.closest('[data-help]');
  if (b) { ev.preventDefault(); ev.stopPropagation(); openHelp(b.dataset.help); }
}, true);
document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') closeHelp(); });
