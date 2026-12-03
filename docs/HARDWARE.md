# Hardware

Target: second-hand Barracuda Web Security Gateway appliances (310 / 410 / 610 / ...), reused with our own OS
only - no vendor software, drivers, category data or branding - plus ordinary x86 machines with 2-4 Intel ports.

## How to survey a unit

1. Clear the BIOS password if there is one (CMOS jumper or remove the battery for a minute).
2. Boot a Debian 13 live USB (serial console or VGA + keyboard).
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

## Models

| Model | Units | CPU | RAM | Disk | NICs (chip / driver) | Bypass pair & control | Serial | Notes |
|-------|-------|-----|-----|------|----------------------|-----------------------|--------|-------|
| 310   |       |     |     |      |                      |                       |        |       |
| 410   |       |     |     |      |                      |                       |        |       |
| 610   |       |     |     |      |                      |                       |        |       |
