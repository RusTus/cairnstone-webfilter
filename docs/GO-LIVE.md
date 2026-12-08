# Going live: update, quick test, switch on, go back

A short checklist for putting a box into service on a production network, or for moving a box that already runs in
**Audit only** to **Warn** or **Block**. Takes about 15 minutes. Every step can be undone in seconds (see "Going back").

## 1. Update

On the box (or over SSH):

```bash
wget -qO- https://raw.githubusercontent.com/RusTus/cairnstone-webfilter/main/get.sh | bash
```

Before updating, the box keeps a copy of its programs and settings, and goes back to it by itself if the updated
services do not start. The bridge stays up during an update: traffic keeps flowing (on relay hardware the relays
join WAN and LAN while the filter restarts).

Then reload the web interface in the browser (Ctrl+F5) so it picks up the new version.

## 2. Ready to go live?

Open **Getting started** (bottom of the Status page if it is closed). The **Ready to go live?** card at the top reads
the box live:

| Line | Must be | If not |
|---|---|---|
| Network bridge | green | `sudo wsa-bridge status` on the box; `sudo wsa-bridge confirm` once the network works through it |
| WAN and LAN the right way round | green (amber just means the router has not been heard yet) | Swap WAN and LAN on the Ports card |
| Traffic goes through the filter | green | Check both cables; the Ports card shows which port has no link |
| Filter services running | green | Status page; `systemctl status wsa-dns` (or the one named) |
| Hardware bypass | green on relay hardware | Test it and turn it on (Hardware bypass card) |
| Threat lists | green | Getting started step 2; the box needs DNS and internet access to download them |
| Clock | green | Settings, Time: the time servers |
| Backup | green | Backup page: Download (with a passphrase), keep it off the box |
| Hardware | green | Health card on the Status page |

Red lines stop going live. Amber lines are worth a look but do not.

## 3. Quick test (5 minutes)

From a computer on the LAN side:

1. **Internet works**: open a few sites you use every day, and a video.
2. **Blocking works** (in Warn or Block): open a test site from a blocked category. Activity shows it within a few
   seconds; in Audit only it shows as "would be blocked".
3. **Why?**: on Activity, open the entry to see each step of the decision.
4. **Devices**: the computer shows on Devices, tagged **LAN**. The router shows tagged **WAN · router**.
5. **Wall**: the wall screen shows no red banner.

## 4. Switch on

Getting started, step 3 (**How strict to start**), or the mode at the top of the Policy page:

- **Audit only**: nothing is blocked; what would be is logged. The safe first week.
- **Warn**: people see a warning page and can carry on. Security threats stay blocked.
- **Block**: the policy is enforced.

The change is live within a second, with no restart. Watch Activity for the first half hour: anything blocked that
should not be can be allowed for everyone at once (Policy, Sites) or for one group.

## Going back

From fastest to biggest:

1. **Back to Audit only** (one click: Getting started step 3, or Policy): nothing is blocked any more; the box keeps logging.
2. **Hardware bypass by hand** (relay hardware): stop the guard on the box with `sudo systemctl stop wsa-guard`;
   within a few seconds the relays join WAN and LAN directly, and the box is out of the path. `sudo systemctl start
   wsa-guard` puts it back inline.
3. **Previous version**: Backup page, **Go back** to the version kept before the update; or on the box:

   ```bash
   sudo wsa-backup rollback
   ```

4. **Take the box out**: join the router cable and the network cable with a coupler (or move the network cable to
   the router). The network does not depend on the box for anything else.
