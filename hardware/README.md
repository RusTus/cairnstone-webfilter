# The bypass relay board: what we know and how we drive it

Everything learned so far about the fail-open relay board in second-hand web filter appliances of the MSI-board
generation (410 version 2 and version 3, and units with the same insides: 310, 460). It is written from our own
observation of the hardware (photos, port reads, relay clicks, network card link state, test traffic) and the
public parallel-port documentation of the Linux kernel. No vendor software, scripts, drivers or configuration were
used or looked at (see docs/PLAN.md, "Clean-room rules").

Raw evidence: `surveys/msi-h110-v3/` and `surveys/msi-h61-v2/` (hardware surveys, NOTES.txt, relay test logs).

---

## 1. In one paragraph

The two front jacks (WAN, LAN) are not wired to a network card. They go to a relay board. At rest, and with the
power off, the relays join WAN straight to LAN: the box is a piece of wire (**bypass**, fail-open). When the relays
pull in, WAN is switched onto one network card and LAN onto the other (**inline**), and traffic only flows if
software forwards it between the two cards (our bridge). The relay board hangs off the motherboard's **parallel
port**. It has its own **watchdog**: it only stays inline while a data pin (pin 6, D4) keeps **changing**. Stop
toggling it - software hang, crash, reboot, power cut - and about 6 seconds later the relays drop back to bypass.
That is exactly the behaviour a fail-open filter wants, and it is what `wsa-guard` uses.

```
                     bypass (rest, power off, toggling stopped)
   WAN jack ──────────────────────────────────────────────── LAN jack

                     inline (pin 6 toggled every 0.25 s)
   WAN jack ──── card 1 (enp1s0) ══ bridge br0 / filter ══ card 2 (enp2s0) ──── LAN jack
```

---

## 2. The hardware

### Boards seen

| Unit | Motherboard | WAN / LAN cards | Management port | Relay board |
|------|-------------|-----------------|-----------------|-------------|
| 410 version 3 (and 310, 460) | MSI H110M ECO (MS-7994) | 2 x Intel I210 (8086:1533, `igb`), single-port add-in cards | Intel I219-V onboard (`enp0s31f6`) | BNBN015 |
| 410 version 2 | MSI H61M-P25 (MS-7680) | 2 x Intel 82574L (8086:10d3, `e1000e`), each on its own PCIe port | Realtek RTL8168E onboard (`enp3s0`) | BNBN015 V2.04 |

Both are ordinary desktop boards with ordinary Linux drivers; nothing special is needed to run Debian on them.
CPUs vary (Pentium G850 and G4400 seen; some owners fitted Core i5/i7 for HTTPS inspection). The platform is
recognised by the board, not the CPU (`tools/hardware-platforms.json`).

### The relay board (BNBN015)

- **8 x Takamisawa RY5W-K**: small non-latching DPDT signal relays. 8 relays x 2 poles = 16 contacts = all 8 wires
  of both ports, so all four pairs are switched and the bypass carries gigabit.
- **2 x NEC EA2** (positions T9 / T10): two more relays, not in the data path. From the click pattern they are most
  likely the control stage: one follows pin 5 (D3) directly, one is held by the watchdog on pin 6 (D4); either one
  pulls in the eight data relays. (Inference from behaviour; the board has not been traced.)
- **Non-latching** relays fall back to their resting contact when their coil loses power. The resting contact is
  WAN-to-LAN. So fail-open on power loss is pure hardware: no software, no battery, no timer involved.
- **Cables**: short cables from each network card to the relay board (the cards have no jack of their own), and a
  ribbon cable to the motherboard's **JLPT1** header (the internal parallel/printer port), at the pin-1 end.

### The parallel port

Standard PC parallel port, `parport0` at I/O address **0x378** (seen in `/proc/ioports` on both boards; on the H61
board `parport_pc` and `ppdev` load by themselves). It must be enabled in the BIOS. Three registers:

| Address | Register | What we saw |
|---------|----------|-------------|
| 0x378 | data (D0-D7, pins 2-9, outputs) | 0x04 or 0x00 after boot; this is what drives the board |
| 0x379 | status (inputs) | always 0x7f: the board gives no feedback, so the relay position cannot be read back |
| 0x37A | control | 0xcc after boot; no effect on the relays |

Data pins: D0 = pin 2, D1 = pin 3, D2 = pin 4, D3 = pin 5, **D4 = pin 6**, D5 = pin 7, D6 = pin 8, D7 = pin 9.

---

## 3. What each pin does

Measured on both units with `tools/relaytest.sh`, judged by the network cards' link (carrier), test frames and a
laptop's ping:

| Data byte | Pin | Effect |
|-----------|-----|--------|
| 0x08 steady | D3, pin 5 | Inline, and **stays inline with no further action**. Not fail-safe: a hung box would stay inline and cut the network. Never used. |
| 0x10 toggled (on/off every 0.25 s; 0.5 s also works) | D4, pin 6 | Inline while it keeps changing; back to bypass about **6 s** after the last change. The board's own watchdog. **This is the one we use.** |
| 0x10 steady | D4, pin 6 | Nothing (or bypass after 6 s): a steady level does not count as a heartbeat. |
| D0, D1, D2, D5, D6, D7, control lines | | Nothing on their own. D5 with D3 or with D4 toggled changes nothing. |

Timing: the relays click about at once; the cards then take **2-3 s** to negotiate a link (1000 Mb/s full duplex on
each side), so there is a short gap in traffic each time the box switches, in either direction: a ping loses a few
replies ("General failure" on Windows while the laptop's own link renegotiates).

What inline looks like from Linux: both cards get carrier; frames from the outside arrive on each card; test frames
sent from one card never arrive on the other (they are not wired to each other, the jacks are). Without a bridge
nothing forwards, and the network is cut - which is how round 6 proved the box was really inline.

---

## 4. How the software drives it

### wsa-guard (the only thing that switches the relays in normal running)

`guard/` (Rust). Config in `/etc/wsa/guard.toml`:

```toml
[relay]
kind = "parallel"
device = "/dev/parport0"
inline_byte = 0x00
bypass_byte = 0x00
feed_mask = 0x10      # pin 6 (D4): toggled while inline
# feed_ms = 250       # how often (50-1000 ms)
# stall_ms = 10000    # stop toggling if the guard's own loop stalls this long
```

- It writes through the kernel's `ppdev` driver (`/dev/parport0`: claim the port, write the data byte, release),
  not raw I/O ports.
- **Inline** = a feeder thread writes `inline_byte`, then `inline_byte ^ feed_mask`, alternately every `feed_ms`.
- **Bypass** = write `bypass_byte` and stop feeding. The board lets go about 6 s later.
- The guard goes inline only while the filter is healthy (its checks: bridge up, filter services running), and back
  to bypass after a few failed checks in a row.
- If the guard's main loop stalls for `stall_ms`, the feeder stops by itself, so a half-dead guard cannot hold the
  box inline. If the whole machine hangs or reboots, the toggling stops with it. If the power goes, the relays drop.
  Three independent ways back to bypass, all without anyone touching the box.
- Optionally (`[watchdog] kind = "linux"`, off by default) the guard also feeds the motherboard's own hardware
  watchdog (Intel `iTCO_wdt`), which resets a hung box; the relays drop to bypass during the reset.
- By hand: `wsa-guard set inline` (feeds until Ctrl-C, then bypass), `wsa-guard set bypass`, `wsa-guard check`.

### The web interface (Status page, Hardware bypass card)

Off by default. Shown only when `wsa-report` recognises the hardware as a platform whose relay board is known
(the `relay` entry in `tools/hardware-platforms.json`). Two steps:

1. **Test**: needs the bridge up and the parallel port present. Runs `wsa-guard set inline` for 20 s, then releases;
   the admin says whether the network kept working.
2. **Turn on**: only after a test that worked (within an hour). Writes the `[relay]` section into `guard.toml`
   (checked by `wsa-guard check` first), loads `ppdev` now and at boot (`/etc/modules-load.d/wsa-bypass.conf`) and
   restarts the guard. Turning it off writes `kind = "none"`; the relays drop to bypass.

Nothing is probed or switched by the installer or by updates. The Ports card on the Status page shows which way the
traffic is going (relays / unfiltered bridge / filtered).

### Which card is WAN and which is LAN

The two bridge cards are the **twin** network chips: the one PCI chip model that appears exactly twice (I210 x 2 on
the v3, 82574L x 2 on the v2). In bus order the first is WAN (`enp1s0`), the second LAN (`enp2s0`). The odd one out
is the management port. `tools/wsa-common.sh` (`wsa_twin_ports`) and `tools/relaytest.sh` use this rule. On a
plain PC with three identical cards the rule does not apply and the admin picks the ports.

---

## 5. How we found out (the test rounds)

`tools/relaytest.sh` - manual, opt-in, run as root by the owner; never run by the installer. It puts the pins back
to their boot values when it ends.

| Round | What it did | What we learned |
|-------|-------------|-----------------|
| 1 | Each data pin on its own, steady and toggled, by ear | D3 clicks on every change (drives a relay directly). D4 clicks at the start and once a while after it stops (a relay held while the pin keeps changing: a watchdog). Others: nothing. Status pins never change. |
| 2 | D4 fed with and without D3 | D4 fed holds a relay, which lets go a couple of seconds after the feeding stops. |
| 3 | Control lines (0x37A) | Nothing. |
| 4 | Automatic, judged by the cards' link | D3 on, or D4 fed, gives both cards a link. (Some links "carried over" because the rest between steps was shorter than the 6 s release.) |
| 5 | Waits for no link before each step; frames from outside; test frames card to card | D3 on and D4 fed really switch the jacks onto the cards (frames from outside arrive, card-to-card frames do not). |
| 6 | Temporary bridge `wsatest0`, laptop Wi-Fi off, continuous ping | D4 fed + bridge: ping goes through the box. Bridge removed while fed: ping stops (truly inline). Bridge back, feeding stopped: ping through the box, then ~6 s later a click and the ping carries on over the bypass. D3: inline but holds without feeding. |

Same results on the 410 version 3 and version 2: same board, same behaviour, same settings.

### Lessons (mistakes worth not repeating)

- **Turn the test laptop's Wi-Fi off.** Early rounds "never lost a ping" because the laptop quietly used Wi-Fi.
  Judge by the network cards (carrier, counters) or a cable-only laptop, not a ping alone.
- **Wait for the relays to drop before the next step.** The board holds for ~6 s after feeding stops; a shorter rest
  makes the next setting look like it worked.
- **Prove inline by breaking it**: with the relays in but no bridge, traffic must stop. Link lights alone don't
  prove the cards are in the path.
- **Test the bypass itself, powered off and at rest**, with Wi-Fi off and a laptop on each jack. A unit can switch
  inline perfectly and still have a dead bypass path.
- **Set up the bridge before going inline**, or the network stops while inline (the web card refuses to test
  without it).

---

## 6. Known faults and checks

- **410 version 3 (owner's unit):** inline works, but at rest and powered off WAN-LAN does **not** pass traffic (no
  link on either side). Another unit of the same model passes traffic powered off, and the version 2 works too, so
  this unit's bypass path is faulty: relay board, its cable, or a stuck relay. Do not rely on its fail-open.
- **410 version 2 (owner's unit):** passes everything: bypass powered off and at rest, inline while fed, back to
  bypass about 6 s after feeding stops, the web card's test, and with hardware bypass on, a pulled power cord lost
  one ping before the network carried on over the relays, and on power-up it went back inline by itself.
- **Quick acceptance test for any unit** (in this order):
  1. Power off, laptop Wi-Fi off, laptop on LAN, network on WAN: the laptop must get an address and ping.
  2. Power on, at rest (nothing feeding the pins): same.
  3. `sudo bash relaytest.sh 6` with a continuous ping: ping through the box while fed; stops with the bridge
     removed; comes back over the bypass ~6 s after feeding stops.
  4. Web interface: Hardware bypass card -> Test -> Turn on.
- Read the pins by hand (read-only):
  `dd if=/dev/port bs=1 skip=$((0x378)) count=1 2>/dev/null | od -An -tx1`

---

## 7. Open questions

- The exact circuit (which EA2 relay does what; whether the watchdog counts edges or a minimum rate). Toggling at
  0.25 s and 0.5 s both hold it; slower rates are untested, so the guard stays at 250 ms.
- Other appliance generations (older boards, the Supermicro-based larger models) may use a different board or a
  network card with built-in bypass. Survey them before assuming this behaviour (docs/HARDWARE.md, "How to survey
  a unit").
- Whether the relay board needs the pins at any particular value during BIOS/boot (seen: 0x00 or 0x04; both leave
  it in bypass).
