# Plan: the agent on Macs (unmanaged)

The same agent as on Windows (docs/PLAN-AGENT.md), for macOS 13 and later, Apple silicon and Intel. The Macs are
**not managed** (no MDM): everything below works without one, and the differences that makes are called out.

## What carries over unchanged

The Go code that talks to the box: enrolment, the report format, the offline queue (up to 14 days), the send
schedule, the update download and its checks, the box's settings (titles on or off, screenshots per group, exclusions,
the notice text). On the box: the PCs list, Programs in front, the App catalogue, the work score and Usage for a person
take Mac reports as they are. The App catalogue gets the common Mac programs, by their .app name in lower case (`microsoft excel.app`), which reads
like the Windows `excel.exe` and never clashes with it.

## What is new for the Mac

| Piece | How |
|---|---|
| Runs at startup | A LaunchDaemon (root): enrolment, the queue, sending, updates. A LaunchAgent (each signed-in user): the watcher. The same split as the Windows service and its per-session helper |
| Program in front | The owner of the frontmost normal window (CoreGraphics window list), its .app bundle from the process path; no permission needed. Plain C through cgo, no Objective-C |
| Idle | CoreGraphics' seconds since the last input event (the same counter as IOKit's HIDIdleTime); no permission needed |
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
- **The box's certificate** is public (Let's Encrypt), which Macs trust already. The agent never skips the check.
- **Permissions.** Without an MDM nothing can grant Screen Recording silently: macOS asks the person, and they can turn
  it off in System Settings, Privacy & Security at any time. The agent asks once, after the notice, only when the
  person's group has titles or screenshots on. The box shows per Mac whether the permission is on.

## Signing (decided: no Apple Developer ID)

macOS checks who made a program, and remembers the Screen Recording permission by the program's signing identity.

- The Terminal install needs no Apple signature: a program fetched by `curl` is not quarantined by Gatekeeper.
- Every build is signed with **one fixed certificate of our own** (made once, its key only in CI secrets, never in the
  repository). macOS ties the permission to that certificate and the program's identifier, so it **stays after
  updates**, which an unsigned (ad-hoc) program would lose each time. The pilot confirms this on a real Mac.
- Updates come from the box over the verified connection, with the checksum and size the box announced, and the agent
  takes one only if it is signed with that same certificate.
- What a Developer ID would add (not planned): a double-click .pkg without warnings, and Apple's notarisation.

## How the pieces talk

The LaunchDaemon (root) listens on `/var/run/cairnstone-agent.sock`. Each person's LaunchAgent connects and writes its
minute records there, one JSON line each, as the Windows watcher writes to its pipe. The daemon takes the person's
name from the kernel (the socket's peer user), never from the watcher, and reports it as `COMPUTER\name`. A Mac
reports its processor as `mac-arm64` or `mac-amd64`, so the box never offers it the Windows program.

## Signing in CI (part 2)

The dev build signs the Mac agent in its own job (`mac-sign`, which runs only `agent/mac-sign.sh`) with the
certificate in the repository's Actions secrets `MAC_SIGN_P12` (the .p12, base64) and `MAC_SIGN_PASSWORD`. Without
them the agent stays signed ad hoc and the box shows it as *Not signed*: Macs keep working but do not update
themselves. The certificate is self-made, named `Cairnstone Agent`, with the code-signing use; made once and kept
(a new one means each Mac asks for Screen Recording again and takes updates only after the install command is run
again). macOS keeps the permission by the program's designated requirement: identifier `com.cairnstone.agent` and
that certificate.

The screenshot uses CoreGraphics' display image, found at run time (newer SDKs point to ScreenCaptureKit; macOS still
answers it). If a future macOS stops answering, ScreenCaptureKit is the replacement.

## Build and test

Built and tested on GitHub's macOS runners (the Objective-C bridge needs cgo and Apple's SDK, so not cross-compiled
from Linux). CI on a Mac: the calls answer (front program, idle, locked), install and uninstall as a LaunchDaemon, a
report reaches a stand-in box. Screenshots and titles cannot be tested in CI (no permission there): tested by hand on
the pilot Mac.

## Steps (one release each)

1. **Mac, part 1** (Done): the watcher and the daemon, the Terminal install from the box, programs in front, idle and locked;
   Mac programs in the App catalogue; the Mac section in Settings, Agent; **Same person as**.
2. **Mac, part 2** (Done): window titles and screenshots with the Screen Recording permission, its state shown on the box;
   signing with our fixed certificate; updates from the box.
