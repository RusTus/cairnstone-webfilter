# Working on Cudabarra (cairnstone-webfilter)

Cudabarra is an internal codename only (too close to "Barracuda" to use publicly). The public name is
**Cairnstone Web Filter**, one of the Cairnstone family (Cairnstone NAS, Cairnstone Web Hosting, Cairnstone Web Filter).
Never put the codename in the product UI, installer output or release files. Internal names (`wsa-*` programs,
/etc/wsa, services) stay as they are: renaming them would break updates on running boxes.

## Repositories

- Make changes **only in this repository** (RusTus/cairnstone-webfilter).
- **Never change RusTus/cynthology** (Cairnstone NAS, worked on in another session). Reading it and copying
  code from it is fine.

## Legal lines

- Never copy, run, study or ship anything of Barracuda's: software, scripts, drivers, firmware, category data,
  configs, branding. See docs/PLAN.md "Clean-room rules".
- Bypass / fail-open control is written from public chipset documentation and open-source Linux drivers.

## How the owner likes to work

- A release after each item; say when each release is out.
- Screenshots of every UI change (Dark and Light). Look: docs/DESIGN.md (the owner's Sentora "Modern" style;
  Dark default, Light and Auto too).
- Hardware probing is opt-in only, never run automatically by an install or update.
- Never disable TLS verification (certificate pinning is fine).
- No personal details in test data, docs or commits; keep the owner's contact details private.
- Never share or commit signing key secrets.
- Credit Claude openly: commits keep the `Co-Authored-By` line with the model name (owner's choice, for transparency).
  No model name hard-coded in the product (the Assistant's model is a setting).
- Never copy or use credentials that appear in screenshots or logs (VPN credentials have appeared before).
- The repository is public: blank serial numbers and MAC addresses in hardware surveys before committing.

## Stack

Debian 13 (trixie) minimal + one-command installer (`get.sh` → `install.sh`), Rust for the data path,
Python/FastAPI web UI and API (patterns from Cairnstone NAS; look from docs/DESIGN.md). Design: docs/VISION.md, docs/IDENTITY.md,
docs/PLAN.md, docs/HARDWARE.md.
