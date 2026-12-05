<#
  Web filter - logon reporter for a domain controller.

  Tells the web filter which user signed in at which address, so it can show who is using each device.
  It reads this domain controller's own Security log (event 4624: logon, event 4768: Kerberos ticket) and
  sends user name, domain, address, time and the user's group names (for policy groups by Active Directory
  group) to the filter over HTTPS. Nothing else is read or sent, nothing is installed on the PCs, and no
  password is involved. The connection only trusts the filter's own
  certificate (pinned by its SHA-256 fingerprint below).

  Install on each domain controller, in an administrator PowerShell:
      Unblock-File .\webfilter-logons.ps1
      powershell -ExecutionPolicy Bypass -File .\webfilter-logons.ps1 -Install
  (Unblock-File clears the "downloaded from the internet" mark, which a Group Policy asking for signed scripts
  refuses even with -ExecutionPolicy Bypass. Where the policy is AllSigned, sign it: Set-AuthenticodeSignature.)
  Check the connection:      ... -File .\webfilter-logons.ps1 -Test
  Remove:                    ... -File .\webfilter-logons.ps1 -Uninstall

  It runs as a scheduled task ("Web filter logon reporter", as SYSTEM, at startup) from
  C:\ProgramData\WebFilter, which only SYSTEM and Administrators can read (the file holds the token).
#>
param([switch]$Install, [switch]$Uninstall, [switch]$Test)

$Box   = '@BOX@'
$Token = '@TOKEN@'
$Pin   = '@PIN@'
$Dir   = Join-Path $env:ProgramData 'WebFilter'
$Task  = 'Web filter logon reporter'
$ErrorActionPreference = 'Stop'

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
    Write-Host 'Removed.'
    return
}

if ($Install) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $dest = Join-Path $Dir 'logon-reporter.ps1'
    Copy-Item -Force -LiteralPath $PSCommandPath -Destination $dest
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$dest`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Settings $settings `
        -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force | Out-Null
    Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue  # an update: the old copy stops, the new one starts
    Start-ScheduledTask -TaskName $Task
    Write-Host "Installed and started. It reports to $Box"
    return
}

# Trust only the filter's certificate (pinning; the normal certificate checks would reject a self-signed one).
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if (-not ('WebFilterPin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class WebFilterPin {
    public static string Pin;
    // Made here: Windows PowerShell 5.1 cannot turn a method into the callback itself.
    public static RemoteCertificateValidationCallback Callback() {
        return new RemoteCertificateValidationCallback(Check);
    }
    public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (cert == null || String.IsNullOrEmpty(Pin)) return false;
        // The pin is the SHA-256 of the box's public key, which stays the same when its certificate is renewed.
        using (SHA256 h = SHA256.Create()) {
            string got = BitConverter.ToString(h.ComputeHash(cert.GetPublicKey())).Replace("-", "");
            return String.Equals(got, Pin, StringComparison.OrdinalIgnoreCase);
        }
    }
}
'@
}
[WebFilterPin]::Pin = $Pin
[Net.ServicePointManager]::ServerCertificateValidationCallback = [WebFilterPin]::Callback()

function Send-Logons($events) {
    $body = @{ dc = $env:COMPUTERNAME; events = @($events) } | ConvertTo-Json -Depth 4 -Compress
    Invoke-RestMethod -Method Post -Uri "$Box/api/logons" -Headers @{ Authorization = "Bearer $Token" } `
        -ContentType 'application/json' -Body $body -TimeoutSec 20
}

if ($Test) {
    $r = Send-Logons @()
    Write-Host "Connected to $Box (ok: $($r.ok))."
    return
}

# The user's groups, nested ones included (LDAP_MATCHING_RULE_IN_CHAIN), looked up at most once an hour.
$groupCache = @{}
function LdapEscape([string]$s) {
    $s.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}
function Get-UserGroups([string]$user) {
    $c = $groupCache[$user.ToLower()]
    if ($c -and $c.t -gt (Get-Date).AddHours(-1)) { return $c.g }
    $g = @()
    try {
        $s = [adsisearcher]"(&(objectCategory=person)(sAMAccountName=$(LdapEscape $user)))"
        $r = $s.FindOne()
        if ($r) {
            $dn = [string]$r.Properties['distinguishedname'][0]
            $s2 = [adsisearcher]"(member:1.2.840.113556.1.4.1941:=$(LdapEscape $dn))"
            $s2.PageSize = 500
            [void]$s2.PropertiesToLoad.Add('cn')
            foreach ($x in $s2.FindAll()) { $g += [string]$x.Properties['cn'][0] }
        }
    } catch { }
    $groupCache[$user.ToLower()] = @{ t = Get-Date; g = $g }
    return $g
}

$skip = '^(ANONYMOUS LOGON|SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+)$'
$last = $null
$lastSend = Get-Date '2000-01-01'
while ($true) {
    try {
        if ($null -eq $last) {
            # first round: the last 30 minutes, so people already signed in are known
            $xp = '*[System[(EventID=4624 or EventID=4768) and TimeCreated[timediff(@SystemTime) <= 1800000]]]'
            $newest = Get-WinEvent -LogName Security -MaxEvents 1
            $start = $newest.RecordId
        } else {
            $xp = "*[System[(EventID=4624 or EventID=4768) and EventRecordID > $last]]"
            $start = $last
        }
        $found = @(Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction SilentlyContinue | Sort-Object RecordId)
        $out = New-Object System.Collections.ArrayList
        $top = $start
        foreach ($e in $found) {
            if ($e.RecordId -gt $top) { $top = $e.RecordId }
            $d = @{}
            foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
            $user = $d['TargetUserName']; $ip = $d['IpAddress']
            if (-not $user -or $user -match $skip -or -not $ip -or $ip -eq '-') { continue }
            $ip = $ip -replace '^::ffff:', ''
            if ($ip -eq '127.0.0.1' -or $ip -eq '::1') { continue }
            if ($e.Id -eq 4624 -and @('2', '3', '10', '11') -notcontains $d['LogonType']) { continue }
            # a computer account (NAME$): only its Kerberos sign-in, which tells the box the computer's name
            $pc = $user.EndsWith('$')
            if ($pc -and $e.Id -ne 4768) { continue }
            $how = if ($e.Id -eq 4768) { 'kerberos' } else { 'logon-' + $d['LogonType'] }
            $item = @{ t = ([DateTimeOffset]$e.TimeCreated).ToUnixTimeSeconds(); user = $user
                       domain = $d['TargetDomainName']; ip = $ip; how = $how }
            if (-not $pc) { $item.groups = @(Get-UserGroups $user) }   # (not through $(): one group stays a list)
            [void]$out.Add($item)
        }
        if ($out.Count -gt 0 -or ((Get-Date) - $lastSend).TotalSeconds -ge 60) {
            for ($i = 0; $i -lt [Math]::Max(1, $out.Count); $i += 500) {
                $batch = if ($out.Count) { $out[$i..([Math]::Min($i + 499, $out.Count - 1))] } else { @() }
                Send-Logons $batch | Out-Null
            }
            $lastSend = Get-Date
        }
        $last = $top   # only after the filter has them: on a failure they are read again next round
    } catch {
        Start-Sleep -Seconds 20
    }
    Start-Sleep -Seconds 10
}
