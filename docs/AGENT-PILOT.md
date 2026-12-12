# Trying the Windows agent on a few PCs

A pilot on two or three PCs before the whole network. About an hour, most of it waiting for restarts. Nothing here
changes filtering; the agent only reports.

## 1. Before you start

- **The box's address and certificate.** PCs reach the box by the address in Settings, Agent (for example
  `https://filter.example.com`). That name must resolve on the PCs, and the box's web certificate (Settings, Web
  interface) must be trusted by them: one from your own certificate authority, or a public one. The agent always
  checks it and will not report to a box it cannot verify. Quick test from a pilot PC: open the address in Edge; no
  certificate warning means the agent is fine too.
- **The program on the box.** Settings, Agent, Program shows its version. *Not on this box yet* means the box needs an
  update first (Settings, Updates).
- **Tell the people whose PCs are in the pilot.** The card on Settings, Agent lists what is sent and what never is.
  Screenshots stay off unless you turn them on for a policy group; leave them off for the pilot.

## 2. A code-signing certificate (recommended)

Signed, the agent is trusted by name in antivirus rules, and later versions install themselves. Without it the pilot
works, but every update means a new file on the share.

On the certificate authority (AD CS):

1. `certtmpl.msc`: duplicate **Code Signing**. On *Request Handling* tick *Allow private key to be exported*. On
   *Security* give your admin account (or a small group) *Enroll*. Name it, for example, *Cairnstone Code Signing*.
2. `certsrv.msc`: Certificate Templates, New, Certificate Template to Issue: pick it.
3. As that admin, on any domain PC: `certmgr.msc`, Personal, All Tasks, Request New Certificate, pick the template.
4. Export it: *Yes, export the private key*, *.pfx*, encryption **AES256-SHA256**, a password.
5. Group Policy (a GPO for the computers): Computer Configuration, Policies, Windows Settings, Security Settings,
   Public Key Policies, **Trusted Publishers**: import the certificate (without the key, the .cer).

On the box: Settings, Agent, **Code signing**: choose the .pfx, give its password, *Use this certificate*. The card
shows the name, issuer and expiry, and the program shows **Signed**. Keep the .pfx somewhere safe off the box: it is
never in the box's backups.

## 3. Turn it on

Settings, Agent:

1. Tick *Accept reports from the agent*, check the address, leave *Update PCs by themselves* on, **Save**.
2. Download **wsa-agent.exe (64-bit)** and the **Startup script** (`cairnstone-agent.cmd`). Download them after the
   certificate is in, so the program is the signed one.

## 4. The pilot GPO

1. Make a security group with the pilot computers (for example *Agent pilot*), and a new GPO.
2. GPO, Security Filtering: remove *Authenticated Users*, add the group. (Delegation: keep *Authenticated Users*
   with Read, or the GPO is not read at all.)
3. Computer Configuration, Policies, Windows Settings, Scripts, **Startup**, *Show Files*: copy both files into that
   folder (it is in SYSVOL, readable by every computer), then *Add* `cairnstone-agent.cmd`.
4. Recommended in the same GPO: Computer Configuration, Policies, Administrative Templates, System, Logon, **Always
   wait for the network at computer startup and logon**: Enabled (otherwise a startup script can run before the
   network is up and be skipped on some boots).
5. Link the GPO to the OU that holds the pilot computers.
6. Antivirus: if you use Defender Attack Surface Reduction, AppLocker, WDAC or another product that blocks unknown
   programs, add the publisher rule (or the path `C:\Program Files\Cairnstone\Agent\wsa-agent.exe`) now. See the
   admin guide, section 7c3.

**Or with the .msi** (instead of steps 3.2 and 4.3): download **cairnstone-agent.msi** from Settings, Agent, put it on
a share the computers can read, and in the pilot GPO: Computer Configuration, Policies, Software Settings, Software
installation, New, Package (by its UNC path, `\\server\share\cairnstone-agent.msi`), **Assigned**. Software
installation runs at startup, so step 4.4 matters here too.

## 5. Check each pilot PC

Restart it twice (the first restart picks up the group membership, the second runs the script). Or, as an
administrator, run `gpupdate /force` and then the script by hand.

| Check | Where | Expected |
|---|---|---|
| The service | `services.msc` | **Cairnstone Agent**, Running, Automatic |
| The program | `C:\Program Files\Cairnstone\Agent\wsa-agent.exe version` | the version the box shows |
| The signature | `wsa-agent.exe verify "C:\Program Files\Cairnstone\Agent\wsa-agent.exe"` | your certificate's name |
| On the box | Settings, Agent, PCs | the PC, **Reporting**, within two minutes |
| Programs | the PC's device page | a **Programs in front** card after a few minutes of use |
| The person | Usage for a person | their programs next to their sites |

Then use the PC normally for a day: lock it, leave it idle, open Office, a browser and your business programs.
Next day, look at Usage for that person: are the idle and locked times right, and are programs shown as *Unknown*
that should have a kind? Set those in the App catalogue (Settings, Agent).

## 6. If something is wrong

The agent's own log: `C:\ProgramData\Cairnstone\Agent\agent.log` (readable by administrators).

| What you see | Likely cause |
|---|---|
| No service at all | The script did not run: GPO not applied (`gpresult /r /scope computer`), or the network was not up at startup (step 4.4) |
| Service runs, PC not in the list | Lines starting *sending:* in the log. *x509: certificate signed by unknown authority*: the PC does not trust the box's certificate. *no such host* or *timeout*: it cannot reach the address |
| No service; the script run by hand says *box answered 403* | The token was changed: download the startup script again and replace it on the share |
| PC shows **Agent silent** | Turned off, unplugged, or off the network for the set days |
| Blocked by antivirus | Add the publisher or path rule (step 4.6) |
| **Older** beside a PC | It has not picked up the box's newer agent yet; it checks with each report. If it stays: unsigned agent (put the signed one on the share once) or *Update PCs by themselves* is off |

## 7. Undo

Remove the PCs from the pilot group (or unlink the GPO). On a PC: `wsa-agent.exe uninstall` as an administrator
(add `--purge` to delete its queued reports too). On the box: Forget the PC in the list.

## 8. After the pilot

Add more computers to the group, or link the GPO to more OUs. Nothing else changes: the same script and program
work for every PC, and Remote Desktop servers too (see the admin guide, section 7c3).
