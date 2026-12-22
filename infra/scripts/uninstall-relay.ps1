# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"

$Task     = "GothamRelay"
$BinDir   = Join-Path $env:ProgramFiles "GothamRelay"
$Dir      = Join-Path $env:ProgramData "Gotham"
$Key      = Join-Path $Dir "relay.key"
$KeepKeys = ($env:GOTHAM_KEEP_KEYS -eq '1')

function Remove-GothamTree {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    if (-not $item.PSIsContainer) {
        [IO.File]::Delete($Path)
    } elseif ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        [IO.Directory]::Delete($Path, $false)
    } else {
        [IO.Directory]::Delete($Path, $true)
    }
}

Write-Host "[1/5] Stopping + removing the scheduled task ($Task)..."
Stop-ScheduledTask       -TaskName $Task -ErrorAction SilentlyContinue | Out-Null
Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue

Write-Host "[2/5] Killing any running relay process (releases the .exe lock)..."
Get-Process -Name "gotham-relay" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host "[3/5] Removing the firewall rule(s)..."
Get-NetFirewallRule -DisplayName "Gotham QUIC relay*" -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue

Write-Host "[4/5] Removing the machine enrollment-token env var (if any)..."
[Environment]::SetEnvironmentVariable("GOTHAM_ENROLL_TOKEN", $null, "Machine")

Write-Host "[5/5] Removing files..."
for ($i = 0; $i -lt 3; $i++) {
    try { Remove-GothamTree -Path $BinDir } catch { }
    if (-not (Test-Path -LiteralPath $BinDir)) { break }
    Start-Sleep -Seconds 1
}
if ($KeepKeys -and (Test-Path -LiteralPath $Key)) {
    for ($i = 0; $i -lt 3; $i++) {
        Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -ne $Key } |
            ForEach-Object { try { Remove-GothamTree -Path $_.FullName } catch { } }
        $rest = Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -ne $Key }
        if (-not $rest) { break }
        Start-Sleep -Seconds 1
    }
    Write-Host "    Kept identity key: $Key"
} else {
    for ($i = 0; $i -lt 3; $i++) {
        try { Remove-GothamTree -Path $Dir } catch { }
        if (-not (Test-Path -LiteralPath $Dir)) { break }
        Start-Sleep -Seconds 1
    }
}

Write-Host ""
Write-Host "============================================================"
$leftover = @()
if (Test-Path -LiteralPath $BinDir) { $leftover += $BinDir }
if (Test-Path -LiteralPath $Dir) {
    $leftover += @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($KeepKeys -and $_.FullName -eq $Key) } |
        ForEach-Object { $_.FullName })
}
if ($leftover.Count -gt 0) {
    Write-Host " Task + firewall + token removed, but some files could not be deleted"
    Write-Host " (a file may still be locked):"
    $leftover | ForEach-Object { Write-Host "   $_" }
    Write-Host " Reboot, then run this uninstaller again."
} else {
    Write-Host " Amon network relay UNINSTALLED."
    if ($KeepKeys) {
        $acl = Get-Acl -LiteralPath $Dir -ErrorAction SilentlyContinue
        if ($acl -and $acl.AreAccessRulesProtected) {
            Write-Host " Identity key kept at $Key (a reinstall reuses it)."
        } else {
            Write-Host " Identity key kept at $Key, but every local user could read it there:"
            Write-Host " a reinstall replaces it with a new one."
        }
    }
}
Write-Host "============================================================"
