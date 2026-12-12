# Plan: the agent on Macs (unmanaged)

The same agent as on Windows (docs/PLAN-AGENT.md), for macOS 13 and later, Apple silicon and Intel. The Macs are
**not managed** (no MDM): everything below works without one, and the differences that makes are called out.

## What carries over unchanged

The Go code that talks to the box: enrolment, the report format, the offline queue (up to 14 days), the send
schedule, the update download and its checks, the box's settings (titles on or off, screenshots per group, exclusions,
the notice text). On the box: the PCs list, Programs in front, the App catalogue, the work score and Usage for a person
take Mac reports as they are. The App catalogue gets the common Mac programs (by bundle id, `com.microsoft.Excel`).

## What is new for the Mac

| Piece | How |
|---|---|
| Runs at startup | A LaunchDaemon (root): enrolment, the queue, sending, updates. A LaunchAgent (each signed-in user): the watcher. The same split as the Windows service and its per-session helper |
| Program in front | The frontmost application (NSWorkspace) through a small Objective-C bridge; no permission needed |
| Idle | IOKit's HIDIdleTime; no permission needed |
| Locked | The session's screen-locked flag (CGSession); fast user switching counts as away |
| Window titles | Need the **Screen Recording** permission (macOS rule since 10.15). Without it the program is reported without its title |
| Screenshots | Need **Screen Recording** too. Without it, none are taken; the box shows *Permission off* for that Mac |
| Notice to staff | The same notice text, shown at sign-in as a system dialog |
| The person | The Mac's local account. Unmanaged Macs are not in the domain, so the box offers **Same person as** to join a Mac user (`MAC-0107\pat`) to their domain name (`EXAMPLE\pat`) for Usage for a person |
| Remove | `sudo /Library/Cairnstone/Agent/wsa-agent uninstall` |

## Unmanaged: what that means

- **Installing** needs an administrator on each Mac, once. Settings, Agent gets a **Mac** section with one Terminal
  command to copy, `curl -fsSL https://<box>/api/agent/mac/install | sudo sh -s <token>`: it fetches the program for
  that Mac's processor from the box, checks its checksum, installs it under /Library/Cairnstone/Agent and starts it.
  A signed .pkg (double-click) can come with the Developer ID below.
- **The box's certificate.** The Mac must trust it, and an unmanaged Mac does not trust an internal certificate
  authority on its own. Either the box uses a public certificate (Settings, Web interface: Let's Encrypt), or each
  Mac's administrator adds the internal root to the System keychain once (the install command can do it, showing the
  root's fingerprint to check). The agent never skips the check.
- **Permissions.** Without an MDM nothing can grant Screen Recording silently: macOS asks the person, and they can turn
  it off in System Settings, Privacy & Security at any time. The agent asks once, after the notice, only when the
  person's group has titles or screenshots on. The box shows per Mac whether the permission is on.

## Signing (Apple Developer ID)

macOS checks who made a program. Two levels:

1. **Without a Developer ID** (pilot): the Terminal install works (a program fetched by `curl` is not quarantined, and
   Apple silicon accepts the build's own ad-hoc signature). The catch: macOS ties the Screen Recording permission to the
   exact program, so **each update asks for the permission again**. Updates still come from the box, checked by
   checksum over the verified connection; no publisher check.
2. **With a Developer ID** (rollout; Apple Developer Program, about $99 a year, in the organisation's name): the program
   is signed and notarised by Apple in our build (CI, the keys in CI secrets only, never in the repository). The
   permission then survives updates, a double-click .pkg installs without warnings, and an update must come from the
   same Team ID, as on Windows (same publisher).

An AD CS certificate cannot sign for macOS: Apple only accepts its own Developer ID certificates.

## Build and test

Built and tested on GitHub's macOS runners (the Objective-C bridge needs cgo and Apple's SDK, so not cross-compiled
from Linux). CI on a Mac: the calls answer (front program, idle, locked), install and uninstall as a LaunchDaemon, a
report reaches a stand-in box. Screenshots and titles cannot be tested in CI (no permission there): tested by hand on
the pilot Mac.

## Steps (one release each)

1. **Mac, part 1**: the watcher and the daemon, the Terminal install from the box, programs in front, idle and locked;
   Mac programs in the App catalogue; the Mac section in Settings, Agent; **Same person as**.
2. **Mac, part 2**: window titles and screenshots with the Screen Recording permission, its state shown on the box;
   updates from the box.
3. **Mac, part 3** (with a Developer ID): signing and notarisation in the build, the .pkg, the same-Team-ID check on
   updates.
