# Cudabarra (codename)

An open-source web filter appliance OS. It runs in-line as a transparent, fail-open bridge, on second-hand
web-security-gateway hardware (such as Barracuda 310 / 410 / 610 units that can no longer be activated) or on
any x86 machine with two or more Intel network ports.

Not affiliated with or endorsed by Barracuda Networks. Contains none of their software, data or branding;
their product names are used only to identify compatible hardware.

**Status: just started - surveying the hardware.**

- [Vision](docs/VISION.md) - how it should work on today's web: the big ideas
- [Identity model](docs/IDENTITY.md) - authenticated people vs unauthenticated devices
- [Web UI design](docs/DESIGN.md) - look and colours (Dark / Light / Auto)
- [Testing in a VMware VM](docs/VM-TESTING.md)
- [Project plan](docs/PLAN.md) - goals, clean-room rules, architecture, phases
- [Hardware](docs/HARDWARE.md) - supported models and how to survey a unit
- [`tools/survey.sh`](tools/survey.sh) - read-only hardware survey to run from a Debian live USB

License: to be decided (GPL-3.0 to match Cynthology, so code can be shared between the two).
