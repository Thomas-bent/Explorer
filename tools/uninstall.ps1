#Requires -Version 5.1

<#
.SYNOPSIS
    Removes a per-user Blood-Explorer installation (shortcuts, user PATH entry, install directory).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -InstallRoot "$env:LOCALAPPDATA\Programs\Blood-Explorer"
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$AppName = "Blood-Explorer"
if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
    $InstallRoot = Join-Path $env:LOCALAPPDATA "Programs\$AppName"
}

function Get-NormalizedDir {
    param([string]$Path)
    $cleaned = $Path.Trim().Trim('"')
    return [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($cleaned)).TrimEnd('\')
}

$root = Get-NormalizedDir $InstallRoot
$exe = Join-Path $root "explorer.exe"

$running = @(Get-Process -Name "explorer" -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Path -and ([System.IO.Path]::GetFullPath($_.Path) -ieq $exe) } catch { $false }
})
if ($running.Count -gt 0) {
    throw "Blood-Explorer is running from $exe. Close it and run the uninstaller again."
}

# Shortcuts
$links = @(
    (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$AppName.lnk"),
    (Join-Path ([Environment]::GetFolderPath("DesktopDirectory")) "$AppName.lnk")
)
foreach ($link in $links) {
    if (Test-Path -LiteralPath $link) {
        Remove-Item -LiteralPath $link -Force
        Write-Host "Removed shortcut $link"
    }
}

# User PATH entry (preserve REG_EXPAND_SZ)
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
try {
    $raw = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $kept = @($raw -split ';' | Where-Object {
        if (-not $_.Trim()) { return $false }
        try {
            return (Get-NormalizedDir $_) -ine $root
        } catch {
            # Preserve malformed third-party PATH entries untouched.
            return $true
        }
    })
    $total = @($raw -split ';' | Where-Object { $_.Trim() })
    if ($kept.Count -ne $total.Count) {
        $key.SetValue("Path", ($kept -join ";"), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        Write-Host "Removed $root from user PATH"
    }
} finally {
    $key.Close()
}

# HKCU Windows context menu entries
foreach ($regPath in @(
    "HKCU:\Software\Classes\Directory\shell\BloodExplorer",
    "HKCU:\Software\Classes\Directory\Background\shell\BloodExplorer"
)) {
    if (Test-Path -LiteralPath $regPath) {
        Remove-Item -LiteralPath $regPath -Recurse -Force
        Write-Host "Removed registry key $regPath"
    }
}

# Install directory
if (Test-Path -LiteralPath $root) {
    Remove-Item -LiteralPath $root -Recurse -Force
    Write-Host "Removed $root"
} else {
    Write-Host "Nothing to remove at $root"
}
Write-Host "$AppName uninstalled"
