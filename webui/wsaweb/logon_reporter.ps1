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

  It runs as a scheduled task ("Web filter logon reporter (box name)", as SYSTEM, at startup) from
  C:\ProgramData\WebFilter, which only SYSTEM and Administrators can read (the file holds the token).
  With a box at each site, install each box's script on every domain controller: each runs as its own task,
  so every box hears every sign-in, whichever domain controller handled it. About once an hour it also sends
  Active Directory's Sites and Subnets (site names and subnets only), so each box knows which site it is at.

  Safe on a domain controller: when the box cannot be reached it backs off (up to 10 minutes between tries),
  reads at most the last 30 minutes of sign-ins, writes one warning to the Application log (source WebFilter,
  event 1001; 1000 when it works again), and stops itself if it ever uses more than 512 MB (the task starts it
  again within 5 minutes). -Install removes every other copy that reports to the same box (an older script, or
  the same box under another name or address), stopping its running process too.
#>
param([switch]$Install, [switch]$Uninstall, [switch]$Test)

$Box   = '@BOX@'
$Token = '@TOKEN@'
$Pin   = '@PIN@'
$Dir   = Join-Path $env:ProgramData 'WebFilter'
$Id    = ([Uri]$Box).Host -replace '[^A-Za-z0-9.-]', '-'   # one task and copy per box
$Task  = "Web filter logon reporter ($Id)"
$File  = Join-Path $Dir "logon-reporter-$Id.ps1"
$Old   = 'Web filter logon reporter'                          # the name before one task per box
$ErrorActionPreference = 'Stop'

# Every address a box name stands for (a name and its IP address are the same box)
function Get-Addrs([string]$url) {
    $h = ([Uri]$url).Host
    $a = @($h.ToLower())
    try { $a += @([Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.IPAddressToString }) } catch { }
    return $a
}

# The same box: the same name, or a name and the IP address it resolves to. Two different names are never the same
# box, even when they resolve to one address (a wildcard DNS record, or two boxes behind one public address).
function Test-SameBox([string]$a, [string]$b) {
    $ha = ([Uri]$a).Host.ToLower().Trim('[', ']'); $hb = ([Uri]$b).Host.ToLower().Trim('[', ']')
    if ($ha -eq $hb) { return $true }
    $ip = $null
    if ([Net.IPAddress]::TryParse($ha, [ref]$ip)) { return @(Get-Addrs $b) -contains $ip.IPAddressToString }
    if ([Net.IPAddress]::TryParse($hb, [ref]$ip)) { return @(Get-Addrs $a) -contains $ip.IPAddressToString }
    return $false
}

# Stop a reporter task and its process (Unregister alone leaves the running copy going), then remove it.
function Remove-Reporter($t) {
    $script = $null
    foreach ($a in $t.Actions) { if ($a.Arguments -match '-File\s+"([^"]+)"') { $script = $Matches[1] } }
    Stop-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
    if ($script) {
        $leaf = [IO.Path]::GetFileName($script)
        Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
            Where-Object { $_.CommandLine -and $_.CommandLine.Contains($leaf) -and $_.ProcessId -ne $PID } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false
    if (Get-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue) {
        throw "Could not remove the task '$($t.TaskName)'."
    }
    if ($script -and (Test-Path -LiteralPath $script)) { Remove-Item -Force -LiteralPath $script }
    Write-Host "Removed '$($t.TaskName)'."
}

# Other reporters for this same box: an older script (one task for all boxes), the box under another name or
# address, or a task whose script is gone (it cannot be started again, but its process may still be running).
function Remove-OtherReporters([switch]$All) {
    foreach ($t in @(Get-ScheduledTask -TaskName 'Web filter logon reporter*' -ErrorAction SilentlyContinue)) {
        if ($t.TaskName -eq $Task -and -not $All) { continue }
        $script = $null
        foreach ($a in $t.Actions) { if ($a.Arguments -match '-File\s+"([^"]+)"') { $script = $Matches[1] } }
        $same = $t.TaskName -eq $Task
        if (-not $same -and (-not $script -or -not (Test-Path -LiteralPath $script))) { $same = $true }
        if (-not $same) {
            $m = Select-String -LiteralPath $script -Pattern "^\`$Box\s*=\s*'([^']+)'" | Select-Object -First 1
            if ($m) { $same = Test-SameBox $Box $m.Matches[0].Groups[1].Value }
        }
        if ($same) { Remove-Reporter $t }
    }
}

function Write-Log([int]$id, [string]$type, [string]$msg) {
    try { Write-EventLog -LogName Application -Source 'WebFilter' -EventId $id -EntryType $type -Message $msg } catch { }
}

if ($Uninstall) {
    Remove-OtherReporters -All
    Remove-Item -Force -LiteralPath $File -ErrorAction SilentlyContinue
    if ((Test-Path $Dir) -and -not (Get-ChildItem $Dir)) { Remove-Item -Force $Dir }
    Write-Host 'Removed.'
    return
}

if ($Install) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    Remove-OtherReporters -All      # this box's old copies, under any name, and this task's running copy
    if (-not [Diagnostics.EventLog]::SourceExists('WebFilter')) { New-EventLog -LogName Application -Source 'WebFilter' }
    $dest = $File
    Copy-Item -Force -LiteralPath $PSCommandPath -Destination $dest
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$dest`""
    # At startup, and every 5 minutes in case it stopped itself (never a second copy: IgnoreNew)
    $trigger = @((New-ScheduledTaskTrigger -AtStartup),
                 (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)))
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 -MultipleInstances IgnoreNew `
        -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Settings $settings `
        -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force | Out-Null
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

# Active Directory's Sites and Subnets: {site name: [subnets]} (read from the directory; nothing else)
function Get-Sites {
    $o = @{}
    try {
        foreach ($s in [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Sites) {
            $n = New-Object System.Collections.ArrayList
            foreach ($x in $s.Subnets) { [void]$n.Add([string]$x.Name) }
            $o[[string]$s.Name] = $n
        }
    } catch { return $null }
    return $o
}

function Send-Logons($events, $sites) {
    $b = @{ dc = $env:COMPUTERNAME; events = @($events) }
    if ($null -ne $sites) { $b.sites = $sites }
    $body = $b | ConvertTo-Json -Depth 5 -Compress
    Invoke-RestMethod -Method Post -Uri "$Box/api/logons" -Headers @{ Authorization = "Bearer $Token" } `
        -ContentType 'application/json' -Body $body -TimeoutSec 20
}

if ($Test) {
    try { $r = Send-Logons @() (Get-Sites) }
    catch {
        Write-Host "Could not reach $Box : $($_.Exception.Message)"
        Write-Host 'A trust (SSL/TLS) error means this script was made for an older key of the box: download it again from the Users page.'
        exit 1
    }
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
function Clear-GroupCache {
    $old = (Get-Date).AddHours(-1)
    foreach ($k in @($groupCache.Keys)) { if ($groupCache[$k].t -lt $old) { $groupCache.Remove($k) } }
}

# Sign-ins since record $after, at most the last 30 minutes and $max of them, oldest first. Each record is
# disposed of (Get-WinEvent in Windows PowerShell 5.1 keeps their handles, which adds up on a busy controller).
function Read-Logons($after, [int]$max) {
    $xp = '*[System[(EventID=4624 or EventID=4768) and TimeCreated[timediff(@SystemTime) <= 1800000]' +
          $(if ($null -ne $after) { " and EventRecordID > $after" } else { '' }) + ']]'
    $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security',
        [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xp)
    $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
    $list = New-Object System.Collections.ArrayList
    try {
        while ($list.Count -lt $max) {
            $e = $r.ReadEvent()
            if ($null -eq $e) { break }
            try {
                $d = @{}
                foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                [void]$list.Add(@{ id = $e.Id; rec = $e.RecordId; time = $e.TimeCreated; d = $d })
            } finally { $e.Dispose() }
        }
    } finally { $r.Dispose() }
    return ,$list
}

$skip = '^(ANONYMOUS LOGON|SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+)$'
$last = $null
$lastSend = Get-Date '2000-01-01'
$sitesSent = Get-Date '2000-01-01'
$cacheCleared = Get-Date
$fails = 0
while ($true) {
    # never a burden on the domain controller: far more memory than it needs means something is wrong
    if ((Get-Process -Id $PID).PrivateMemorySize64 -gt 512MB) {
        Write-Log 1002 Warning "Web filter logon reporter for $Box used more than 512 MB and stopped itself. It starts again within 5 minutes."
        exit 1
    }
    if (((Get-Date) - $cacheCleared).TotalMinutes -ge 60) { Clear-GroupCache; $cacheCleared = Get-Date }
    $wait = 10
    try {
        if ($null -eq $last) {
            # first round: the last 30 minutes, so people already signed in are known
            $newest = Get-WinEvent -LogName Security -MaxEvents 1
            $top = $newest.RecordId
            $newest.Dispose()
        } else { $top = $last }
        $found = Read-Logons $last 5000
        $out = New-Object System.Collections.ArrayList
        foreach ($e in $found) {
            if ($e.rec -gt $top) { $top = $e.rec }
            $d = $e.d
            $user = $d['TargetUserName']; $ip = $d['IpAddress']
            if (-not $user -or $user -match $skip -or -not $ip -or $ip -eq '-') { continue }
            $ip = $ip -replace '^::ffff:', ''
            if ($ip -eq '127.0.0.1' -or $ip -eq '::1') { continue }
            if ($e.id -eq 4624 -and @('2', '3', '10', '11') -notcontains $d['LogonType']) { continue }
            # a computer account (NAME$): only its Kerberos sign-in, which tells the box the computer's name
            $pc = $user.EndsWith('$')
            if ($pc -and $e.id -ne 4768) { continue }
            $how = if ($e.id -eq 4768) { 'kerberos' } else { 'logon-' + $d['LogonType'] }
            $item = @{ t = ([DateTimeOffset]$e.time).ToUnixTimeSeconds(); user = $user
                       domain = $d['TargetDomainName']; ip = $ip; how = $how }
            if (-not $pc) { $item.groups = @(Get-UserGroups $user) }   # (not through $(): one group stays a list)
            [void]$out.Add($item)
        }
        $found = $null
        if ($out.Count -gt 0 -or ((Get-Date) - $lastSend).TotalSeconds -ge 60) {
            $sites = $null
            if (((Get-Date) - $sitesSent).TotalMinutes -ge 60) { $sites = Get-Sites }
            for ($i = 0; $i -lt [Math]::Max(1, $out.Count); $i += 500) {
                $batch = if ($out.Count) { $out[$i..([Math]::Min($i + 499, $out.Count - 1))] } else { @() }
                Send-Logons $batch $(if ($i -eq 0) { $sites } else { $null }) | Out-Null
            }
            if ($null -ne $sites) { $sitesSent = Get-Date }
            $lastSend = Get-Date
        }
        # only after the filter has them: on a failure they are read again next time (at most the last 30 minutes)
        $last = $top
        if ($fails -gt 0) { Write-Log 1000 Information "Web filter logon reporter reaches $Box again." }
        $fails = 0
    } catch {
        $fails++
        # back off: 20 s, 40 s, 80 s ... up to 10 minutes; one warning in the Application log per outage
        $wait = [Math]::Min(600, 20 * [Math]::Pow(2, [Math]::Min($fails - 1, 5)))
        if ($fails -eq 1) {
            Write-Log 1001 Warning ("Web filter logon reporter cannot send sign-ins to $Box : $($_.Exception.Message) " +
                'It keeps trying. A trust (SSL/TLS) error means the box has a new key: download the script again from the Users page and run it with -Install.')
        }
    }
    $out = $null
    Start-Sleep -Seconds $wait
}
