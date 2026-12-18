# Hardware

Target: second-hand Barracuda Web Security Gateway appliances (310 / 410 / 610 / ...), reused with our own OS
only - no vendor software, drivers, category data or branding - plus ordinary x86 machines with 2-4 Intel ports.

## How to survey a unit

1. Clear the BIOS password if there is one (CMOS jumper or remove the battery for a minute).
2. Boot a Debian 13 live USB (serial console or VGA + keyboard). A unit already running this project's Debian install
   needs no live USB: run the survey there (the hardware facts are the same).
3. Copy `tools/survey.sh` to the unit (second USB stick, or `wget` from GitHub if it has network) and run
   `sudo bash survey.sh`. It changes nothing on the unit's disks.
4. Extract the archive, fill in `NOTES.txt` by hand (port labels, which interface is which port, power-off
   bypass test), blank serial numbers and MAC addresses (the repository is public), and add the folder under
   `hardware/surveys/`.

The most important manual test: **with the unit powered off**, connect a laptop to WAN and another to LAN with
static IPs in the same subnet and ping. If they reach each other, the box has hardware bypass on that pair.

## What we are looking for

- **The bypass (fail-open) mechanism**: a bypass NIC (Silicom, Portwell, Lanner, Caswell - some have open Linux
  drivers or documented SMBus/GPIO controls), or a relay held by a watchdog timer (the filter "pets" it while
  healthy; on hang or power loss the relay drops and WAN-LAN connect directly). We need to learn how to switch
  it between *normal*, *bypass* and *disconnect*, and how its watchdog is armed.
- NIC chipsets (Intel igb / e1000e / ixgbe expected).
- CPU, RAM (max supported), disk (often small and old - plan to replace with an SSD), serial console speed.

## Fail-open acceptance tests (phase 1 is done when all pass on each model)

With the unit in-line between two test machines (or the real switch and firewall), a continuous ping and a
large download running across it:

1. **Power loss:** pull the power cord. Traffic between WAN and LAN must keep flowing (a short blip while the
   relay switches is acceptable; note how long).
2. **Filter dies, box still running:** kill the filter service without rebooting. The health check fails,
   the watchdog is no longer petted, it times out and switches to bypass. Traffic keeps flowing.
3. **Box hangs:** freeze the kernel (e.g. `echo c > /proc/sysrq-trigger` on a test unit). The watchdog must
   switch to bypass.
4. **Recovery:** power back / service restarted. Once the filter is healthy again it must come back into the
   path cleanly, with no loop or long outage, and log + alert both the bypass and the return.

Record the switch-over times for each model in the table below.

## Findings so far

The relay board is written up in full in [hardware/README.md](../hardware/README.md): pins, timing, how
`wsa-guard` drives it, the test rounds and the lessons from them.

### Common platform

The owner reports that Barracuda's appliances of this generation share this same internal design, whatever
the product or model number (web filter 310 / 410 / 460, and their other appliance lines). So any discarded
unit of this design is usable hardware, not only web filters. Exception: the larger enterprise models are a
different platform - Supermicro servers with hardware RAID. Those are a separate, later target (more CPU and
disk for big sites; bypass hardware there still to be surveyed). Each new unit still gets a quick check (board
model, `lspci -nn`, relay board present) since boards may change between production runs.

### Unit 1 (a 460; the owner confirms it is the same hardware as the 410 units)

From photos (no software run yet):

- **Motherboard:** MSI H110M ECO-S01 (MS-7994 v1.2) - a standard desktop board: Intel H110 chipset,
  LGA1151 (6th/7th-gen Intel), DDR4, SATA, UEFI. Debian 13 runs on this class of board without issues.
- **Rear I/O:** VGA, DVI, HDMI, USB, PS/2, one RJ45 (the board's own network port -> management port).
- **Front:** two RJ45 labelled WAN and LAN, wired to a relay board, not directly to a NIC.
- **NICs:** two single-port add-on cards (one for WAN, one for LAN), each with an **Intel I210-AT**
  (chip marked WGI210AT), on-card magnetics, an SPI flash, and a cable to the relay board instead of an RJ45.
  Driver: `igb`, in the stock Debian kernel; supports native XDP and hardware timestamps. To confirm with
  `lspci -nn` (expected vendor:device 8086:1533).
- **Relay control = parallel port.** The relay board's control cable plugs into the motherboard's **JLPT1**
  (parallel / printer port header), on the pins at the pin-1 end. The relays are switched by software
  setting the parallel port's data pins (Linux `parport_pc`, `/dev/parport0`, usually I/O address 0x378).
  Exact pin-to-relay mapping still to confirm.
- **Test to run (manual, live USB, opt-in):** ping across WAN-LAN, then
  `printf '\xff' | sudo dd of=/dev/port bs=1 seek=$((0x378)) count=1` (all pins on) and `'\x00'` (off).
  Watch for: relay clicks; ping stopping while on (traffic now goes through the idle NICs); and whether the
  relays drop back by themselves after a few seconds with pins left on (built-in watchdog on the relay
  board) or stay on (then a hang is handled by the motherboard's hardware watchdog resetting the box).
- **Bypass = relay board** (marked BNBN015):
  - 8 x Takamisawa RY5W-K (non-latching DPDT signal relays) = 16 contacts = all 8 wires of both ports, so
    the bypass covers all four pairs (gigabit-capable).
  - 2 x NEC EA2-5NU (positions T9 / T10), function unknown (port disconnect or link/LED switching?).
  - 8-pin headers J3 / J4: probably the cables from the two NICs.
  - Non-latching relays fall back to their resting position when unpowered. If the resting position is
    WAN-LAN (power-off ping test), **fail-open on power loss is pure hardware**.

**Open question: what energises the relays while the box runs.**
(a) a motherboard power line plus a timer / watchdog circuit on the relay board, or
(b) a host-controlled line (serial-port DTR/RTS, GPIO, fan header...). For (b) we drive that line and use the
board's Super I/O hardware watchdog to reset a hung box (relays drop during the reset, traffic flows).

**Next checks:** trace the relay board's control wires to their motherboard header (photo of the header
label); photo of the relay board with cables moved aside (both sides); listen for relay clicks at power-on /
BIOS / live-USB boot (no vendor software); power-off ping test; network details (below).

### A third H110 unit: 82574L ports

One MSI H110 (MS-7994) unit has two Intel 82574L ports (8086:10d3, e1000e, subsystem 8086:0000), the chips of the
older H61 units, in place of the I210s, with the onboard I219-V for management. The relay board and its parallel-port
control are the same, so the H110 platform accepts either chip for its two bridge ports and offers the relay board.

## Generations and revisions

The appliances were rebuilt every few years as boards went out of production, so one model number (310, 410, 610)
can be several different builds. `wsa-report` (or the Status page's diagnostic report) sorts a unit into:

- **a known appliance platform** - matched on the board (DMI strings) in `tools/hardware-platforms.json`, e.g. the
  MSI H110 platform seen in 410 / 460 units; then, once identified, its **model and revision**;
- **an appliance platform not known yet** (the maker string says so, the board is new to us);
- **a virtual machine**;
- **a generic machine** (someone's own PC), with notes on how well it suits the job (ports, network chips, memory,
  no bypass hardware).

It also prints a **fingerprint** (`hw-` and 10 hex digits) made from the board, CPU model and the network
chips' PCI IDs only - never serial numbers or MAC addresses - so every unit of the same build has the same one.
To add a revision: the owner says which model and revision a unit is (from its label, or what they know of it),
and the fingerprint goes into that platform's `revisions` list:

```json
"revisions": [{"name": "Barracuda 410, revision 1", "fingerprints": ["hw-0123456789"]}]
```

A new board gets its own platform entry (board match, expected network chips, bypass hardware).

## Models

| Model | Units | CPU | RAM | Disk | NICs (chip / driver) | Bypass pair & control | Bypass switch time | Serial | Notes |
|-------|-------|-----|-----|------|----------------------|-----------------------|--------------------|--------|-------|
| 310   |       |     |     |      |                      |                       |                    |        |       |
| 410   | 1 (MSI MS-7680, H61) | | | | 2 x Intel 82574L (e1000e), replaced in this unit by a Silicom PEG2BPI6 card | parallel-port relay board (82574L units); Silicom card watchdog in the tested unit | relay click, no pings lost going to bypass | (blanked) | the platform's relay is not offered when its 82574L ports are missing (`ports_as_expected`) |
| 610   |       |     |     |      |                      |                       |                    |        |       |

## Build your own: any PC plus a bypass card

Fail-open does not need an appliance. A plain PC (two spare Intel ports, or the card's own two) plus a plug-in
**bypass network card** gets the same behaviour: relays on the card join WAN to LAN directly when the box hangs,
the filter stops or the power goes off. The card has its own watchdog; `wsa-guard` keeps it reset only while
filtering works.

**Status: supported for Silicom 82576 and i350 cards (copper and fiber) and the 82571 PEG4BPIN; the PEG2BPI6 and the PEG4BPIN passed every hardware test.** Control is
written from Silicom's GPL Linux driver (once in the kernel's staging tree). Detection runs only when asked for
(Status, Look for a bypass card), never during an install or update, and only reads the card's version.

| Card | Chip (Linux driver) | Ports | Status |
|------|---------------------|-------|--------|
| Silicom PEG2BPI6 (sold as PEG2BPi5 too) | Intel 82576 (igb): PCI 8086:10c9, subsystem 1374:0300 (Silicom) | 2 x 1 GbE copper, PCIe x4 | **tested, passed** (see below) |
| Silicom PEG4BPIN (label PEG4BPI) | two Intel 82571EB (e1000e) behind a PCIe switch: PCI 8086:105e, subsystem 1374:0038 | 4 x 1 GbE copper, PCIe x4 (two pairs, each chip on its own bus: 03:00.0 and 04:00.0) | **tested, passed** (both pairs, see below). Its switch takes bus numbers, so the onboard port after it is renamed (port names are now kept by hardware address) |
| Silicom PE2G2BPi35 / PE2G2BPFi35 | Intel i350 (igb) | 2 x 1 GbE copper / fiber | supported, untested (card being bought) |
| Other Silicom 82576 / i350 bypass cards (4 and 6 ports) | as above | 4 or 6 ports | supported, untested; each pair has its own relays. Two pairs can be used: the second filters a segment of its own (bridge `br1`) and is switched with the first (`more_pairs` in guard.toml). HTTPS inspection on the bridge covers the first pair only. |

**PEG2BPI6 hardware test** (a 410 with an MSI H61 board, Debian 13, ping running from LAN to WAN throughout):

| Step | Result |
|------|--------|
| PC off | traffic passes (relays fail open) |
| Power on, before the filter starts | stays in bypass, no glitch |
| Look for a bypass card | answers after Allow access to the card and one restart (`iomem=relaxed`, see below) |
| Test (20 s through the filter, then back) | both ports at 1 Gb/s, WAN/LAN swap found and fixed, no pings lost |
| Hardware bypass on, Through the filter | no pings lost |
| Power cord pulled | relay click, **no pings lost** |
| Power back on | in bypass while booting; back through the filter by itself as the login prompt appears, **one ping lost** (the ports come up fresh and the router and switch take about a second to see the link) |

**PEG4BPIN hardware test** (the same 410, Debian 13, both pairs set up, second pair as bridge `br1`, ping from LAN to the gateway):

| Step | Result |
|------|--------|
| Card fitted after install | the onboard port moved from bus 2 to bus 6 and lost its settings (fixed: port names are now kept by hardware address) |
| Look for a bypass card | found the PEG4BPIN, two pairs (03:00.0 and 04:00.0); answered after Allow access to the card and one restart |
| Test (20 s through the filter, then back) | relays clicked, both pairs switched together, traffic kept flowing |
| Hardware bypass on | traffic through the filter on both pairs (cables moved to WAN 2 / LAN 2: works) |
| Power cord pulled | relay click, one ping lost |
| Power back on | a couple of pings lost as the ports come up, then back through the filter on both pairs |

**Access to the card:** Debian's kernel blocks direct access to a card's registers while its network driver
holds them (`CONFIG_IO_STRICT_DEVMEM`). Bypass, Allow access to the card adds `iomem=relaxed` to the boot options
(a GRUB drop-in, `/etc/default/grub.d/wsa-card-access.cfg`) and offers a restart; Take it back removes it. Never
done by an install or update.

Silicom's names read as: PE2 = PCIe gen 2, G2 = two gigabit ports, BP = bypass, i35 = Intel i350.

**Buying one second hand:** look for "Silicom" and "BP" (bypass) in the model; the two copper ports are marked
LAN and WAN, and the bracket usually explains the modes (BYP = bypass, DIS = disconnect). Low-profile brackets
are common, for small cases. Used cards often sell for well under $50.

**Check a card** (before trusting it in line):

1. `lspci -nn`: the Intel network chip, and the card maker in the subsystem ID.
2. **Power-off test:** with the PC off, a laptop on WAN and one on LAN (static addresses, same subnet) must ping
   each other. That is the relays failing open with no power at all.
3. After installing: Status, Look for a bypass card; then Test with a ping running; turn on hardware bypass, stop
   the filter and watch the watchdog drop into bypass; pull the power cord. Secure Boot can block access to the card.

**Tiny PCs:** the box needs three ports today: WAN and LAN (the filtered pair) plus a management port. The best
small option is a fanless "firewall mini PC" (Intel N100 / N150 class) with 2-4 built-in Intel i226 2.5 GbE ports
(Debian's igc driver): no adapters, quiet, fast. A two-port box will be able to use a management address on the
bridge itself (planned).

**USB network adapters** work (any wired port is accepted; they show up as `enx` plus the MAC address):

- best as the **management port**; for the filtered pair prefer built-in or PCIe ports;
- no relays, so no hardware fail-open (software fail-open still applies);
- USB 3 gigabit adapters (Realtek RTL8153, ASIX AX88179 - drivers built into Debian) are fine for a small office;
  avoid USB 2.0 ones (about 300 Mbit/s at best); cheap ones can drop out under constant load;
- the name follows the adapter's MAC address: after swapping an adapter, run the port setup again.

**In a virtual machine:** a virtual port has no relays, so a VM alone has no hardware fail-open (software
fail-open still covers the filter stopping). For real fail-open, pass the bypass card through to the VM (VMware
DirectPath I/O, or VFIO on Proxmox / KVM): the VM then drives the real card, and its watchdog and relays still
fail open if the VM hangs or the host loses power. Needs IOMMU (VT-d / AMD-Vi) on, and **both** ports passed to
the same VM. On VMware, DirectPath needs a full memory reservation and rules out vMotion. For ordinary virtual
ports, vmxnet3 (VMware) is the fastest; e1000 and e1000e also work.
