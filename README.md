# Cairnstone Web Filter

Website: https://rustus.github.io/cairnstone-webfilter/

An open-source web filter appliance OS. It runs in-line as a transparent, fail-open bridge, on second-hand
web-security-gateway hardware (such as Barracuda 310 / 410 / 610 units that can no longer be activated) or on
any x86 machine with two or more Intel network ports.

Not affiliated with or endorsed by Barracuda Networks. Contains none of their software, data or branding;
their product names are used only to identify compatible hardware.

**Status: in development.** Filtering, the web UI, reports, Active Directory users, multi-site sync, intrusion
detection, the assistant, alerts and summary reports, syslog/SIEM export, access requests, backups with safe
updates, two-step sign-in and help desk accounts are written and tested in CI (including a full install in a
Debian 13 container); not yet run on the real hardware.

- [Administrator's guide](docs/ADMIN-GUIDE.md) - installing, setting up and running the box
- [Vision](docs/VISION.md) - how it should work on today's web: the big ideas
- [Identity model](docs/IDENTITY.md) - authenticated people vs unauthenticated devices
- [Web UI design](docs/DESIGN.md) - look and colours (Dark / Light / Auto)
- [Testing in a VMware VM](docs/VM-TESTING.md)
- [Project plan](docs/PLAN.md) - goals, clean-room rules, architecture, phases
- [Hardware](docs/HARDWARE.md) - supported models and how to survey a unit
- [`tools/survey.sh`](tools/survey.sh) - read-only hardware survey to run from a Debian live USB

## How it's made

Designed, directed and tested by the project's owner. Most of the code, tests and documentation are written by
Claude (Anthropic's AI model) through Claude Code, working from the owner's plans and rules ([CLAUDE.md](CLAUDE.md)).
Commits it wrote say so in their `Co-Authored-By` line. Every change runs through the automated tests before release.

License: to be decided (GPL-3.0 to match Cairnstone NAS, so code can be shared between the two).
