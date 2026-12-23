# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

foreach ($AmonName in @("OPERATOR", "TIER", "ENROLL_TOKEN", "PORT", "COUNTRY", "AUTHORITY_URL", "EXTRA_AUTHORITY_URLS", "AUTHORITY_SET", "ADVERTISE_IP", "ADVERTISE_ADDR", "RENDEZVOUS", "QUORUM_NEEDED")) {
    $AmonValue = [Environment]::GetEnvironmentVariable("AMON_$AmonName")
    if ($AmonValue) { [Environment]::SetEnvironmentVariable("GOTHAM_$AmonName", $AmonValue) }
}

$Repo    = "0x9Angel/amon-relay"
$Token   = $env:GOTHAM_ENROLL_TOKEN
$AuthUrl = if ($env:GOTHAM_AUTHORITY_URL) { $env:GOTHAM_AUTHORITY_URL } else { "http://144.24.205.188:8443" }
$Tier    = if ($env:GOTHAM_TIER) { $env:GOTHAM_TIER } else { "mix" }
$Port    = if ($env:GOTHAM_PORT) { $env:GOTHAM_PORT } else { "443" }
$ExtraAuthUrls = if ($env:GOTHAM_EXTRA_AUTHORITY_URLS) {
    $env:GOTHAM_EXTRA_AUTHORITY_URLS -split '\s+' | Where-Object { $_ }
} else {
    @("http://84.235.232.196:8443", "http://84.235.228.107:8443")
}
$Operator = $env:GOTHAM_OPERATOR
$AuthoritySet = if ($env:GOTHAM_AUTHORITY_SET) { $env:GOTHAM_AUTHORITY_SET } else { "http://144.24.205.188:8443@09135905bd19175f9f8c41ea4ad5db3f50c2f6dd3dc5ce3ade37319f30375fb7,http://84.235.232.196:8443@2602cd15da3b8d308fdc03a2c2d2bc643619561673984a03f3f43c879a513284,http://84.235.228.107:8443@56f73eeef2d011ea3e30122e9fcd1de193c80adebea11ee9df4320624c464e47" }

if (@("entry", "mix", "exit") -notcontains $Tier) { throw "AMON_TIER must be entry|mix|exit (got '$Tier')" }

if (-not $Operator) {
    throw @"
AMON_OPERATOR is required and was not set.

Clients refuse to build a path through two relays unless they can prove the
relays belong to DIFFERENT operators, and a relay with no operator label counts
as unproven. An unlabelled relay would run, report itself healthy, and never
carry a single packet.

Re-run with a public nickname, e.g.:
  `$env:AMON_OPERATOR='your-name'
  irm https://raw.githubusercontent.com/$Repo/main/infra/scripts/install-relay.ps1 | iex

Use the SAME value on every relay you run, so the network can tell your machines
apart from everyone else's.
"@
}
if ($Operator -notmatch '^[A-Za-z0-9._-]{1,32}$') {
    throw "AMON_OPERATOR must be 1 to 32 characters from A-Z a-z 0-9 . _ - (got '$Operator')"
}
if ($Port -notmatch '^[0-9]{1,5}$' -or [int]$Port -lt 1 -or [int]$Port -gt 65535) {
    throw "AMON_PORT must be a number from 1 to 65535 (got '$Port')"
}
if ($Token -and $Token -notmatch '^[A-Za-z0-9._~-]{1,256}$') {
    throw "AMON_ENROLL_TOKEN contains unexpected characters"
}

$ReleaseSigner = "gotham-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+EQdrc7Su5fnfV9OlVw7O8Tphx5G1nXeTan0zBp4Hz"
$MinReleaseTag = "v0.12.3"

function Test-GothamTagBelow {
    param([string]$Tag, [string]$Floor)
    $pattern = '^v(\d+)\.(\d+)\.(\d+)([.-][0-9A-Za-z.-]+)?$'
    if ($Tag -notmatch $pattern) { return $true }
    $tagParts = @($Matches[1], $Matches[2], $Matches[3]) | ForEach-Object { [decimal]$_ }
    $tagSuffix = $Matches[4]
    if ($Floor -notmatch $pattern) { return $true }
    $floorParts = @($Matches[1], $Matches[2], $Matches[3]) | ForEach-Object { [decimal]$_ }
    $floorSuffix = $Matches[4]
    for ($i = 0; $i -lt 3; $i++) {
        if ($tagParts[$i] -lt $floorParts[$i]) { return $true }
        if ($tagParts[$i] -gt $floorParts[$i]) { return $false }
    }
    [bool]($tagSuffix -and -not $floorSuffix)
}

function Get-GothamSshGap {
    param([string]$Keygen, [string]$Signer)
    $ssh = Join-Path (Split-Path -Parent $Keygen) "ssh.exe"
    if (-not (Test-Path -LiteralPath $ssh)) { return $null }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $said = (& $ssh -V 2>&1 | Out-String) } finally { $ErrorActionPreference = $previous }
    if ($said -notmatch 'OpenSSH\w*?_(\d+)\.(\d+)') { return $null }
    $have = [version]("{0}.{1}" -f $Matches[1], $Matches[2])
    $need = if ($Signer -match ' sk-ssh-ed25519@openssh\.com ') { [version]"8.2" } else { [version]"8.1" }
    if ($have -lt $need) {
        return "this host has OpenSSH $have and the pinned release key needs OpenSSH $need or later (a newer one is at https://github.com/PowerShell/Win32-OpenSSH/releases)"
    }
    $null
}

function Assert-GothamListed {
    param([string]$Dir, [string]$Name)
    $expected = @(Get-Content -LiteralPath (Join-Path $Dir "SHA256SUMS") | ForEach-Object {
        $fields = @($_ -split '\s+')
        if ($fields.Count -eq 2 -and $fields[1] -ceq $Name -and $fields[0] -cmatch '^[0-9a-f]{64}$') { $fields[0] }
    })
    if ($expected.Count -ne 1) {
        throw "$Name is not listed once in the signed SHA256SUMS: refusing to install the relay without it."
    }
    $actual = (Get-FileHash -LiteralPath (Join-Path $Dir $Name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected[0]) {
        throw "$Name is not the one the signed SHA256SUMS lists: refusing to install the relay without it."
    }
}

function Assert-GothamRelease {
    param([string]$Dir, [string]$Asset)
    if (-not $ReleaseSigner) {
        throw "This script pins no release signing key yet, so it cannot tell the published $Asset from a substituted one: refusing to install it."
    }
    $keygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
    if (-not $keygen) {
        $candidate = Join-Path $env:SystemRoot "System32\OpenSSH\ssh-keygen.exe"
        if (Test-Path -LiteralPath $candidate) { $keygen = $candidate }
    }
    if (-not $keygen) {
        throw "ssh-keygen, from the OpenSSH client of Windows, checks the release signature and is missing. Install it with: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0 - then run this again. Refusing to install $Asset."
    }
    $signers = Join-Path $Dir "release-signers"
    $sums = Join-Path $Dir "SHA256SUMS"
    $sig = Join-Path $Dir "SHA256SUMS.sig"
    [IO.File]::WriteAllText($signers, $ReleaseSigner + "`n")
    $check = Start-Process -FilePath $keygen -NoNewWindow -Wait -PassThru `
        -ArgumentList @("-Y", "verify", "-f", "`"$signers`"", "-I", "gotham-release", "-n", "gotham-release", "-s", "`"$sig`"") `
        -RedirectStandardInput $sums `
        -RedirectStandardOutput (Join-Path $Dir "verify.out") `
        -RedirectStandardError (Join-Path $Dir "verify.err")
    if ($check.ExitCode -ne 0) {
        $gap = Get-GothamSshGap -Keygen $keygen -Signer $ReleaseSigner
        if ($gap) {
            throw "The release signature cannot be checked here: $gap. Refusing to install $Asset."
        }
        throw "SHA256SUMS is not signed by the release key this script pins: refusing to install $Asset."
    }
    $lines = @(Get-Content -LiteralPath $sums)
    $tag = $null
    if ($lines.Count -gt 0 -and $lines[0] -match '^release (\S+)$') { $tag = $Matches[1] }
    $expected = @($lines | ForEach-Object {
        $fields = @($_ -split '\s+')
        if ($fields.Count -eq 2 -and $fields[1] -ceq $Asset -and $fields[0] -cmatch '^[0-9a-f]{64}$') { $fields[0] }
    })
    if (-not $tag -or $expected.Count -ne 1) {
        throw "$Asset is not listed once in the signed SHA256SUMS: refusing to install it."
    }
    if (Test-GothamTagBelow -Tag $tag -Floor $MinReleaseTag) {
        throw "The signed SHA256SUMS is for release '$tag', which is not $MinReleaseTag or later, the oldest this script accepts: refusing to install $Asset."
    }
    $actual = (Get-FileHash -LiteralPath (Join-Path $Dir $Asset) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected[0]) {
        throw "$Asset is not the one the signed SHA256SUMS of $tag lists: refusing to install it."
    }
    $tag
}

$TaskName  = "GothamRelay"
$BinDir    = Join-Path $env:ProgramFiles "GothamRelay"
$Bin       = Join-Path $BinDir "gotham-relay.exe"
$Notices   = @("THIRD-PARTY-NOTICES.md", "LICENSE-AGPL.txt", "LICENSE")
$DataDir   = Join-Path $env:ProgramData "Gotham"
$LegacyBin = Join-Path $DataDir "gotham-relay.exe"
$Key       = Join-Path $DataDir "relay.key"
$TokenFile = Join-Path $DataDir "enroll.token"
$SystemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
$AdminsSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
$UsersSid  = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")

function Get-ExistingItem {
    param([string]$Path)
    try { Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { $null }
}

function Test-GothamReparsePoint {
    param($Item)
    [bool]($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Assert-GothamRuntime {
    param([string]$Image)
    $bytes = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Image))
    $imports = @([regex]::Matches($bytes, '(?i)vcruntime140[_0-9]*\.dll') |
        ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique)
    foreach ($dll in $imports) {
        if (-not (Get-ExistingItem -Path (Join-Path $env:SystemRoot "System32\$dll"))) {
            throw "This relay build loads $dll and System32 has none, so Windows would look for it in folders local users may write to. Install the Microsoft Visual C++ Redistributable (x64): https://aka.ms/vs/17/release/vc_redist.x64.exe - then run this again."
        }
    }
}

function Stop-GothamRelay {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $paths = @($Bin, $LegacyBin)
    for ($i = 0; $i -lt 20; $i++) {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        $running = @(Get-Process -Name "gotham-relay" -ErrorAction SilentlyContinue |
            Where-Object { $paths -contains $_.Path })
        if (($null -eq $task -or "$($task.State)" -ne "Running") -and $running.Count -eq 0) { return }
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    throw "The relay still runs 10 seconds after it was asked to stop: run Stop-ScheduledTask $TaskName, then run this again."
}

function New-GothamDirectorySecurity {
    param([hashtable[]]$Grants)
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetOwner($AdminsSid)
    $sec.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($grant in $Grants) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($grant.Sid, $grant.Rights, $inherit, $propagate, "Allow")
        $sec.AddAccessRule($rule)
    }
    $sec
}

function New-GothamDirectory {
    param([string]$Path, [System.Security.AccessControl.DirectorySecurity]$Security)
    if ($PSVersionTable.PSEdition -eq "Core") {
        [System.IO.FileSystemAclExtensions]::Create([System.IO.DirectoryInfo]::new($Path), $Security)
    } else {
        [System.IO.Directory]::CreateDirectory($Path, $Security) | Out-Null
    }
}

function Test-GothamDirectory {
    param([string]$Path, [string[]]$Allowed)
    $item = Get-ExistingItem -Path $Path
    if (-not $item -or -not $item.PSIsContainer -or (Test-GothamReparsePoint $item)) { return $false }
    try {
        $acl = Get-Acl -LiteralPath $Path
    } catch [System.UnauthorizedAccessException] {
        return $false
    }
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (@($SystemSid.Value, $AdminsSid.Value) -notcontains $owner -or -not $acl.AreAccessRulesProtected) { return $false }
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) { return $false }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne "Allow" -or $Allowed -notcontains $rule.IdentityReference.Value) { return $false }
    }
    $true
}

function Remove-GothamTree {
    param([string]$Path)
    $item = Get-ExistingItem -Path $Path
    if (-not $item) { return }
    if (-not $item.PSIsContainer) {
        [IO.File]::Delete($Path)
    } elseif (Test-GothamReparsePoint $item) {
        [IO.Directory]::Delete($Path, $false)
    } else {
        [IO.Directory]::Delete($Path, $true)
    }
}

function Initialize-GothamBinDirectory {
    $sec = New-GothamDirectorySecurity -Grants @(
        @{ Sid = $SystemSid; Rights = "FullControl" },
        @{ Sid = $AdminsSid; Rights = "FullControl" },
        @{ Sid = $UsersSid; Rights = "ReadAndExecute" }
    )
    $existing = Get-ExistingItem -Path $BinDir
    if (-not $existing) {
        New-GothamDirectory -Path $BinDir -Security $sec
    } elseif (-not $existing.PSIsContainer -or (Test-GothamReparsePoint $existing)) {
        throw "$BinDir is not a plain directory: remove it, then run this again."
    } else {
        Set-Acl -LiteralPath $BinDir -AclObject $sec
    }
    if (-not (Test-GothamDirectory -Path $BinDir -Allowed @($SystemSid.Value, $AdminsSid.Value, $UsersSid.Value))) {
        throw "$BinDir does not carry the access list this installer gives it: refusing to install the relay there."
    }
}

function Get-GothamTaskSid {
    $shown = (& schtasks.exe /showsid /tn $TaskName | Out-String)
    if ($shown -match '\b(S-1-5-87(?:-\d+)+)\b') {
        return New-Object System.Security.Principal.SecurityIdentifier($Matches[1])
    }
    throw "Windows did not give the security identifier of the $TaskName task: refusing to open the relay key and token to a broader account."
}

function Test-GothamPreviousRelay {
    try {
        [bool](@("relay.key", "gotham-relay.exe") | Where-Object { Get-ExistingItem -Path (Join-Path $DataDir $_) })
    } catch [System.UnauthorizedAccessException] {
        $false
    }
}

function Initialize-GothamDataDirectory {
    param([System.Security.Principal.SecurityIdentifier]$TaskSid)
    $allowed = @($SystemSid.Value, $AdminsSid.Value, $TaskSid.Value)
    $existing = Get-ExistingItem -Path $DataDir
    if ($existing -and -not (Test-GothamDirectory -Path $DataDir -Allowed $allowed)) {
        if (-not (Test-GothamReparsePoint $existing) -and -not (Test-GothamPreviousRelay)) {
            throw "$DataDir exists, was not made by this installer and holds no relay key: it may belong to someone else, so nothing is deleted. Move it away, then run this again."
        }
        $aside = "Gotham.replaced-" + [guid]::NewGuid().ToString("N")
        $asidePath = Join-Path (Split-Path -Parent $DataDir) $aside
        try {
            Rename-Item -LiteralPath $DataDir -NewName $aside
        } catch {
            throw "$DataDir must be replaced and Windows refused to move it ($($_.Exception.Message)). Reboot, then run this again."
        }
        Write-Host "    $DataDir was made before this installer, or by someone else: local users could"
        Write-Host "    read the relay key there or plant files. It is replaced, and the relay gets a new"
        Write-Host "    identity, since the old key may have been read."
        try {
            Remove-GothamTree -Path $asidePath
        } catch {
            Write-Host "    $asidePath could not be deleted entirely ($($_.Exception.Message)): remove it after a reboot." -ForegroundColor Yellow
        }
        $existing = $null
    }
    if (-not $existing) {
        $sec = New-GothamDirectorySecurity -Grants @(
            @{ Sid = $SystemSid; Rights = "FullControl" },
            @{ Sid = $AdminsSid; Rights = "FullControl" },
            @{ Sid = $TaskSid; Rights = "Modify" }
        )
        New-GothamDirectory -Path $DataDir -Security $sec
    }
    if (-not (Test-GothamDirectory -Path $DataDir -Allowed $allowed)) {
        throw "$DataDir does not carry the access list this installer gives it: refusing to put the relay key and token there. Remove it, then run this again."
    }
}

function Get-GothamTokenArgument {
    param([string]$Arguments)
    $pattern = '(?:^|\s)--enroll-token\s+(?:"([A-Za-z0-9._~-]{1,256})"|([A-Za-z0-9._~-]{1,256}))(?=\s|$)'
    if ($Arguments -match $pattern) {
        if ($Matches[1]) { return $Matches[1] }
        return $Matches[2]
    }
    $null
}

function Get-GothamPreviousToken {
    $valid = '^[A-Za-z0-9._~-]{1,256}$'
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $taskSid = $null
    if ($task) {
        try { $taskSid = Get-GothamTaskSid } catch { $taskSid = $null }
    }
    if ($taskSid -and (Test-GothamDirectory -Path $DataDir -Allowed @($SystemSid.Value, $AdminsSid.Value, $taskSid.Value))) {
        $file = Get-ExistingItem -Path $TokenFile
        if ($file -and -not $file.PSIsContainer -and -not (Test-GothamReparsePoint $file)) {
            $saved = ([IO.File]::ReadAllText($TokenFile)).Trim()
            if ($saved -match $valid) { return @{ Value = $saved; From = $TokenFile } }
        }
    }
    if ($task -and $task.Actions.Count -gt 0) {
        $given = Get-GothamTokenArgument -Arguments $task.Actions[0].Arguments
        if ($given) { return @{ Value = $given; From = "the arguments of the $TaskName task" } }
    }
    $machine = [Environment]::GetEnvironmentVariable("GOTHAM_ENROLL_TOKEN", "Machine")
    if ($machine -and $machine.Trim() -match $valid) {
        return @{ Value = $machine.Trim(); From = "the machine variable GOTHAM_ENROLL_TOKEN" }
    }
    $null
}

if (-not $Token) {
    $previous = Get-GothamPreviousToken
    if ($previous) {
        $Token = $previous.Value
        Write-Host "    Keeping the enrollment token this relay already has (from $($previous.From))."
    } else {
        Write-Host "    No enrollment token was given and none is saved: an authority that asks for one refuses this relay (HTTP 401)." -ForegroundColor Yellow
        Write-Host "    If yours does, ask the network operator for it and run this again with `$env:AMON_ENROLL_TOKEN set." -ForegroundColor Yellow
    }
}

Write-Host "[1/7] Determining reachability (direct vs rendezvous)..."
$AdvIp = $env:GOTHAM_ADVERTISE_IP
if (-not $AdvIp) {
    try   { $AdvIp = (Invoke-RestMethod -Uri "https://api.ipify.org" -TimeoutSec 8).ToString().Trim() }
    catch { $AdvIp = $null }
}

$CommonArgs = @()
foreach ($u in $ExtraAuthUrls) { $CommonArgs += @("--extra-authority-url", $u) }
$CommonArgs += @("--operator", $Operator)
if ($Token) { $CommonArgs += @("--enroll-token-file", "`"$TokenFile`"") }

$Rdv = if ($env:GOTHAM_RENDEZVOUS) { $env:GOTHAM_RENDEZVOUS.ToLower() } else { "auto" }
if ($Rdv -in @("on", "1", "true")) {
    $Mode = "rendezvous"
} elseif ($Rdv -in @("off", "0", "false")) {
    $Mode = "direct"
} elseif ($env:GOTHAM_ADVERTISE_IP) {
    $Mode = "direct"
} elseif ($AdvIp -and ((Get-NetIPAddress -ErrorAction SilentlyContinue).IPAddress -contains $AdvIp)) {
    $Mode = "direct"
} else {
    $Mode = "rendezvous"
}

$baseArgs = @(
    "run", "--key-file", "`"$Key`"",
    "--listen-host", "0.0.0.0", "--listen-port", $Port,
    "--authority-url", $AuthUrl, "--tier", $Tier, "--heartbeat-secs", "60",
    "--replay-cache-path", "`"$(Join-Path $DataDir "replay.bin")`"",
    "--strict-header-v3"
)
if ($Mode -eq "rendezvous") {
    Write-Host "    No reachable public address - enrolling via a RENDEZVOUS point (RFC B3, works behind CGNAT/4G-5G)."
} else {
    if (-not $AdvIp) {
        throw "Could not detect a public IP (api.ipify.org unreachable). Re-run with `$env:AMON_ADVERTISE_IP='<your.public.ip>', or `$env:AMON_RENDEZVOUS='on' to use a rendezvous point."
    }
    Write-Host "    Directly reachable - advertising $($AdvIp):$Port/udp."
    $binArgs = $baseArgs + @("--advertise-addr", "$($AdvIp):$Port") + $CommonArgs
    $AdvMsg = "$($AdvIp):$Port"
}

function Get-GothamRendezvousPoint {
    param([string]$Image)
    $authorityArgs = @($AuthoritySet -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { @("--authority", $_) })
    $quorum = if ($env:GOTHAM_QUORUM_NEEDED) { [int]$env:GOTHAM_QUORUM_NEEDED } else { 2 }
    $found = @(& $Image rendezvous-point @authorityArgs --quorum $quorum 2>$null)
    if ($LASTEXITCODE -ne 0 -or $found.Count -ne 1) {
        throw "No rendezvous point is available that the pinned authorities sign and list. An operator must run a public relay with --rendezvous-capable, or set `$env:AMON_ADVERTISE_IP='<reachable.ip>' if you can port-forward UDP $Port. On your own authorities, set `$env:AMON_AUTHORITY_SET='URL@KEY,URL@KEY'."
    }
    if ("$($found[0])" -notmatch '^([0-9a-fA-F]{64}) (\S+)$') {
        throw "The rendezvous point the relay printed is malformed: refusing to pass it to the task."
    }
    $script:RdvKey  = $Matches[1]
    $script:RdvAddr = $Matches[2]
    if ($RdvKey -notmatch '^[0-9a-fA-F]{64}$' -or $RdvAddr -notmatch '^[0-9A-Fa-f.:\[\]]{7,64}$') {
        throw "The rendezvous point the relay printed is malformed: refusing to pass it to the task."
    }
}

Write-Host "[2/7] Downloading the relay and checking its signature..."
$Asset = "gotham-relay-windows-x86_64.exe"
$Base  = "https://github.com/$Repo/releases/latest/download"
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("gotham-release-" + [guid]::NewGuid().ToString("N"))
New-GothamDirectory -Path $Tmp -Security (New-GothamDirectorySecurity -Grants @(
    @{ Sid = $SystemSid; Rights = "FullControl" },
    @{ Sid = $AdminsSid; Rights = "FullControl" }
))
try {
    if (-not (Test-GothamDirectory -Path $Tmp -Allowed @($SystemSid.Value, $AdminsSid.Value))) {
        throw "$Tmp does not carry the access list this installer gives it: refusing to download the relay there."
    }
    foreach ($f in @($Asset, "SHA256SUMS", "SHA256SUMS.sig") + $Notices) {
        try {
            Invoke-WebRequest -Uri "$Base/$f" -OutFile (Join-Path $Tmp $f) -UseBasicParsing
        } catch {
            if ($f -eq $Asset) {
                throw "$Base/$f could not be downloaded ($($_.Exception.Message)): the latest release of $Repo has no build for this system. Nothing has been installed."
            }
            if ($Notices -contains $f) {
                throw "The latest release of $Repo carries no $f, which every release ships with the relay ($Base/$f could not be downloaded: $($_.Exception.Message)). Nothing has been installed."
            }
            throw "The latest release of $Repo carries no signed SHA256SUMS ($Base/$f could not be downloaded: $($_.Exception.Message)): it was published before releases were signed. Nothing has been installed; run this again once a signed release is out."
        }
    }
    $Release = Assert-GothamRelease -Dir $Tmp -Asset $Asset
    foreach ($n in $Notices) { Assert-GothamListed -Dir $Tmp -Name $n }
    Assert-GothamRuntime -Image (Join-Path $Tmp $Asset)
    Write-Host "    $Asset of $Release, signed by the release key"

    if ($Mode -eq "rendezvous") {
        Get-GothamRendezvousPoint -Image (Join-Path $Tmp $Asset)
        Write-Host "    Rendezvous relay: $RdvAddr"
        $binArgs = $baseArgs + @("--rendezvous-key", $RdvKey, "--rendezvous-addr", $RdvAddr) + $CommonArgs
        $AdvMsg = "via rendezvous $RdvAddr (CGNAT/B3)"
    }

    Write-Host "[3/7] Stopping the running relay, installing this one in $BinDir (administrators write, users run)..."
    Stop-GothamRelay
    Initialize-GothamBinDirectory
    Copy-Item -LiteralPath (Join-Path $Tmp $Asset) -Destination $Bin -Force
    foreach ($n in $Notices) { Copy-Item -LiteralPath (Join-Path $Tmp $n) -Destination (Join-Path $BinDir $n) -Force }
} finally {
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "[4/7] Registering the boot task: LocalService under its own task SID, no privilege but traverse..."
$action    = New-ScheduledTaskAction -Execute ('"{0}"' -f $Bin) -Argument ($binArgs -join " ") -WorkingDirectory $DataDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "S-1-5-19" -LogonType ServiceAccount -ProcessTokenSidType Unrestricted -RequiredPrivilege @("SeChangeNotifyPrivilege")
$settings  = New-ScheduledTaskSettingsSet -Compatibility Win8 -Disable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description "Amon network relay - auto-starts in the background at boot" | Out-Null
$TaskSid = Get-GothamTaskSid

Write-Host "[5/7] Preparing $DataDir for administrators and the relay task only..."
Initialize-GothamDataDirectory -TaskSid $TaskSid
if (-not (Get-ExistingItem -Path $Key)) {
    & $Bin keygen --key-file $Key | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "The relay could not create its key in $DataDir (exit code $LASTEXITCODE)." }
}
$PubKey = (& $Bin pubkey --key-file $Key | Select-Object -First 1).ToString().Trim()
if ($Token) {
    [IO.File]::WriteAllText($TokenFile, $Token)
} else {
    Remove-Item -LiteralPath $TokenFile -Force -ErrorAction SilentlyContinue
}
[Environment]::SetEnvironmentVariable("GOTHAM_ENROLL_TOKEN", $null, "Machine")

Write-Host "[6/7] Firewall + start now..."
if ($Mode -eq "direct") {
    New-NetFirewallRule -DisplayName "Gotham QUIC relay (UDP $Port)" -Direction Inbound `
        -Protocol UDP -LocalPort $Port -Action Allow -ErrorAction SilentlyContinue | Out-Null
}
Enable-ScheduledTask -TaskName $TaskName | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "[7/7] Waiting for the authorities to accept enrollment..."
$QuorumNeeded = if ($env:GOTHAM_QUORUM_NEEDED) { [int]$env:GOTHAM_QUORUM_NEEDED } else { 2 }
$AllAuthorities = @($AuthUrl) + $ExtraAuthUrls

function Get-AttestationCount {
    $n = 0
    foreach ($a in $AllAuthorities) {
        try {
            $body = (Invoke-WebRequest -Uri "$a/directory" -TimeoutSec 8 -UseBasicParsing).Content
            if ($body -match $PubKey) { $n++ }
        } catch { }
    }
    $n
}

$SeenBy = 0
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Seconds 5
    $SeenBy = Get-AttestationCount
    if ($SeenBy -ge $QuorumNeeded) { break }
}

Write-Host ""
Write-Host "============================================================"
if ($SeenBy -ge $QuorumNeeded) {
    Write-Host " Amon network relay is LIVE and ENROLLED ($SeenBy authorities attest it)"
} else {
    Write-Host " Amon network relay installed - NOT usable by clients yet" -ForegroundColor Yellow
    Write-Host " Attested by $SeenBy of the $QuorumNeeded authorities required."
    if ($SeenBy -gt 0) {
        Write-Host " It IS running and one authority sees it, but clients need a quorum,"
        Write-Host " so no traffic is routed through it until the others accept it."
    }
}
Write-Host " It starts automatically at every boot, in the background, as LocalService"
Write-Host " under its own task SID (Scheduled Task: $TaskName)."
Write-Host " Binary     : $Bin"
Write-Host " Key, token : $DataDir (administrators and the relay task only)"
Write-Host " Public key : $PubKey"
Write-Host " Reachable  : $AdvMsg   (tier: $Tier, port $Port/udp)"
Write-Host " Authority  : $AuthUrl"
Write-Host " Also enrolled with: $($ExtraAuthUrls -join ' ')"
Write-Host " Operator   : $Operator   (a relay without a label is never routed)"
Write-Host " Status     : Get-ScheduledTask GothamRelay | Get-ScheduledTaskInfo"
Write-Host " Stop/Start : Stop-ScheduledTask GothamRelay  /  Start-ScheduledTask GothamRelay"
Write-Host " Uninstall  : irm https://raw.githubusercontent.com/$Repo/main/infra/scripts/uninstall-relay.ps1 | iex"
Write-Host "============================================================"
Write-Host ""
if ($Mode -eq "rendezvous") {
    Write-Host " RENDEZVOUS mode (RFC B3): outbound-only tunnel to $RdvAddr - works" -ForegroundColor Cyan
    Write-Host " behind CGNAT / 4G-5G / broken UPnP. No port-forward needed."
} else {
    Write-Host " REACHABILITY - the authority must reach you at $AdvMsg over UDP:" -ForegroundColor Cyan
    Write-Host "   * VPS / cloud:  open UDP $Port in your provider's firewall / security group."
    Write-Host "   * Home box:     forward UDP $Port on your router to this machine's LAN IP."
    Write-Host "   * Behind CGNAT / 4G-5G tethering / shared connection: re-run with"
    Write-Host "                   `$env:AMON_RENDEZVOUS='on' to enrol via a rendezvous point."
}
Write-Host ""
Write-Host " Re-check enrollment at any time (a relay can drop out later):" -ForegroundColor Cyan
Write-Host "   irm https://raw.githubusercontent.com/$Repo/main/infra/scripts/diagnose-relay.ps1 | iex"
Write-Host "============================================================"
