#Requires -Version 5.1

<#
.SYNOPSIS
    Builds the per-user Windows .msi installer for Blood-Explorer using WiX Toolset v6.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\build-msi.ps1 -Version 0.1.1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [string]$ExePath = "explorer.exe",
    [string]$LicensePath = "LICENSE",
    [string]$IconPath = "assets\blood-explorer.ico",
    [string]$OutPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "MSI Version '$Version' must be numeric SemVer X.Y.Z (MSI requires numeric major.minor.build)."
}

if ([string]::IsNullOrWhiteSpace($OutPath)) {
    $OutPath = "dist\Blood-Explorer-v$Version-windows-x64.msi"
}

$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path
$resolvedLicense = (Resolve-Path -LiteralPath $LicensePath).Path
$resolvedIcon = (Resolve-Path -LiteralPath $IconPath).Path
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$wxsPath = (Resolve-Path -LiteralPath (Join-Path $scriptDir "installer\BloodExplorer.wxs")).Path
$licenseRtfPath = (Resolve-Path -LiteralPath (Join-Path $scriptDir "installer\LICENSE.rtf")).Path

$outDir = Split-Path -Parent $OutPath
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
$resolvedOut = [System.IO.Path]::GetFullPath($OutPath)

# Locate wix.exe (PATH, dotnet global tools, or standard Program Files install).
$wixCmd = Get-Command wix -ErrorAction SilentlyContinue
if ($wixCmd) {
    $wixExe = $wixCmd.Source
} else {
    $candidates = @(
        (Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"),
        "C:\Program Files\WiX Toolset v6.0\bin\wix.exe"
    )
    $wixExe = $null
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { $wixExe = $c; break }
    }
    if (-not $wixExe) {
        throw "wix.exe not found. Install WiX Toolset v6 (dotnet tool install --global wix --version 6.0.1)."
    }
}

$wixVer = (& $wixExe --version) 2>&1 | Select-Object -First 1
Write-Host "Using WiX: $wixExe ($wixVer)"

# Ensure WixToolset.UI.wixext/6.0.1 is available globally.
$extList = (& $wixExe extension list -g) 2>&1 | Out-String
if ($extList -notmatch 'WixToolset\.UI\.wixext\s+6\.0\.1') {
    Write-Host "Adding WixToolset.UI.wixext/6.0.1..."
    & $wixExe extension add -g WixToolset.UI.wixext/6.0.1
    if ($LASTEXITCODE -ne 0) { throw "Failed to add WixToolset.UI.wixext/6.0.1 (exit $LASTEXITCODE)" }
}

Write-Host "Building MSI $resolvedOut (v$Version)..."
& $wixExe build `
    -arch x64 `
    -ext WixToolset.UI.wixext/6.0.1 `
    -d "ProductVersion=$Version" `
    -d "ExePath=$resolvedExe" `
    -d "LicensePath=$resolvedLicense" `
    -d "IconPath=$resolvedIcon" `
    -d "LicenseRtfPath=$licenseRtfPath" `
    -o $resolvedOut `
    $wxsPath

if ($LASTEXITCODE -ne 0) {
    throw "wix build failed with exit code $LASTEXITCODE"
}

if (-not (Test-Path -LiteralPath $resolvedOut)) {
    throw "Expected MSI not found at $resolvedOut"
}
$item = Get-Item -LiteralPath $resolvedOut
if ($item.Length -le 0) {
    throw "Built MSI at $resolvedOut is empty"
}
Write-Host "Built $($item.FullName) ($($item.Length) bytes)"
