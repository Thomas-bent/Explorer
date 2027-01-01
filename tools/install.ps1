#Requires -Version 5.1

<#
.SYNOPSIS
    Per-user, zero-UAC installer for Blood-Explorer (Windows PowerShell 5.1 and PowerShell 7).

.DESCRIPTION
    Installs Blood-Explorer into %LOCALAPPDATA%\Programs\Blood-Explorer (or -InstallRoot).
      - Resolves the release (`latest` or X.Y.Z) and downloads Blood-Explorer-v<ver>-windows-x64.zip
        plus SHA256SUMS.txt into a private temp directory, unless -ArchivePath is given (offline).
      - Verifies the archive SHA-256 against SHA256SUMS.txt BEFORE extracting any bytes (fail-closed).
      - Extracts with a Zip-Slip path guard into a staging directory.
      - Refuses to replace explorer.exe while it is running from the install root.
      - Installs explorer.exe, LICENSE and uninstall.ps1, then creates a Start Menu shortcut
        (plus a Desktop shortcut with -DesktopShortcut) unless -NoShortcuts is set.
      - With -AddToPath appends the install root to HKCU\Environment\Path (REG_EXPAND_SZ preserved, no duplicates).

.EXAMPLE
    irm https://github.com/Thomas-bent/Explorer/releases/latest/download/install.ps1 | iex

.EXAMPLE
    # Offline install from a local archive
    powershell -ExecutionPolicy Bypass -File tools\install.ps1 `
        -ArchivePath dist\Blood-Explorer-v0.1.0-windows-x64.zip -ChecksumsPath dist\SHA256SUMS.txt
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$Repo = "Thomas-bent/Explorer",
    [string]$ArchivePath = "",
    [string]$ChecksumsPath = "",
    [string]$InstallRoot = "",
    [switch]$DesktopShortcut,
    [switch]$AddToPath,
    [switch]$NoShortcuts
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
    $full = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($cleaned))
    return $full.TrimEnd('\')
}

function Read-ExpectedSha256 {
    param([string]$ChecksumsFile, [string]$FileName)
    foreach ($line in [System.IO.File]::ReadAllLines($ChecksumsFile)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -ieq $FileName) { return $Matches[1].ToLowerInvariant() }
        }
    }
    throw "No SHA-256 entry for '$FileName' in $ChecksumsFile."
}

function Assert-ArchiveHash {
    param([string]$Archive, [string]$ChecksumsFile)
    $name = [System.IO.Path]::GetFileName($Archive)
    $expected = Read-ExpectedSha256 -ChecksumsFile $ChecksumsFile -FileName $name
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for $name (expected $expected, got $actual). Nothing was extracted."
    }
    Write-Host "Verified SHA-256 for $name"
}

function Expand-ArchiveSafe {
    param([string]$Archive, [string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $root = Get-NormalizedDir $Destination
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        foreach ($entry in $zip.Entries) {
            $target = [System.IO.Path]::GetFullPath((Join-Path $root $entry.FullName))
            if (-not $target.StartsWith($root + "\", [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Blocked unsafe archive entry: $($entry.FullName)"
            }
            if ([string]::IsNullOrEmpty($entry.Name)) {
                New-Item -ItemType Directory -Path $target -Force | Out-Null
                continue
            }
            New-Item -ItemType Directory -Path ([System.IO.Path]::GetDirectoryName($target)) -Force | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
        }
    } finally {
        $zip.Dispose()
    }
}

function Get-RunningFrom {
    param([string]$ExePath)
    $full = [System.IO.Path]::GetFullPath($ExePath)
    return @(Get-Process -Name "explorer" -ErrorAction SilentlyContinue | Where-Object {
        try { $_.Path -and ([System.IO.Path]::GetFullPath($_.Path) -ieq $full) } catch { $false }
    })
}

function Add-UserPathEntry {
    param([string]$Dir)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    try {
        $raw = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $target = Get-NormalizedDir $Dir
        foreach ($part in ($raw -split ';')) {
            if (-not $part.Trim()) { continue }
            try {
                if ((Get-NormalizedDir $part) -ieq $target) { return $false }
            } catch {
                # Ignore malformed third-party PATH entries.
            }
        }
        $newValue = if ($raw.Trim()) { $raw.TrimEnd(';') + ";" + $Dir } else { $Dir }
        $key.SetValue("Path", $newValue, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        return $true
    } finally {
        $key.Close()
    }
}

function New-AppShortcut {
    param([string]$LinkPath, [string]$Target, [string]$WorkingDir)
    New-Item -ItemType Directory -Path ([System.IO.Path]::GetDirectoryName($LinkPath)) -Force | Out-Null
    $shell = New-Object -ComObject WScript.Shell
    try {
        $link = $shell.CreateShortcut($LinkPath)
        $link.TargetPath = $Target
        $link.WorkingDirectory = $WorkingDir
        $link.Description = "Native Windows Explorer built in Blood"
        $link.IconLocation = "$Target,0"
        $link.Save()
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("blood-explorer-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    # 1. Locate archive and checksums.
    if ([string]::IsNullOrWhiteSpace($ArchivePath)) {
        $headers = @{ "User-Agent" = "Blood-Explorer-Installer" }
        if ($Version -eq "latest") {
            $tag = (Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers).tag_name
        } else {
            $tag = "v" + $Version.TrimStart('v', 'V')
        }
        if ($tag -notmatch '^v\d+\.\d+\.\d+') { throw "Unexpected release tag '$tag'." }
        $assetName = "$AppName-$tag-windows-x64.zip"
        $base = "https://github.com/$Repo/releases/download/$tag"
        $ArchivePath = Join-Path $work $assetName
        $ChecksumsPath = Join-Path $work "SHA256SUMS.txt"
        Write-Host "Downloading $assetName ($tag)..."
        Invoke-WebRequest -UseBasicParsing -Headers $headers -Uri "$base/$assetName" -OutFile $ArchivePath
        Invoke-WebRequest -UseBasicParsing -Headers $headers -Uri "$base/SHA256SUMS.txt" -OutFile $ChecksumsPath
    } else {
        $ArchivePath = (Resolve-Path -LiteralPath $ArchivePath).Path
        if ([string]::IsNullOrWhiteSpace($ChecksumsPath)) {
            throw "-ChecksumsPath is required with -ArchivePath (fail-closed verification)."
        }
        $ChecksumsPath = (Resolve-Path -LiteralPath $ChecksumsPath).Path
    }

    # 2. Verify BEFORE extracting.
    Assert-ArchiveHash -Archive $ArchivePath -ChecksumsFile $ChecksumsPath

    # 3. Extract into staging.
    $stage = Join-Path $work "stage"
    Expand-ArchiveSafe -Archive $ArchivePath -Destination $stage
    $stagedExe = Join-Path $stage "explorer.exe"
    if (-not (Test-Path -LiteralPath $stagedExe)) { throw "Archive does not contain explorer.exe." }

    $installedVersion = "unknown"
    if ([System.IO.Path]::GetFileName($ArchivePath) -match '^Blood-Explorer-v(.+)-windows-x64\.zip$') {
        $installedVersion = $Matches[1]
    }

    # 4. Install (refuse to clobber a running binary).
    $root = Get-NormalizedDir $InstallRoot
    $destExe = Join-Path $root "explorer.exe"
    if ((Test-Path -LiteralPath $destExe) -and @(Get-RunningFrom $destExe).Count -gt 0) {
        throw "Blood-Explorer is running from $destExe. Close it and run the installer again."
    }
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    foreach ($file in @("explorer.exe", "LICENSE", "uninstall.ps1")) {
        $src = Join-Path $stage $file
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $dest = Join-Path $root $file
        $tmp = "$dest.new"
        try {
            Copy-Item -LiteralPath $src -Destination $tmp -Force
            Move-Item -LiteralPath $tmp -Destination $dest -Force
        } catch [System.IO.IOException] {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            throw "Could not replace $dest because it is in use. Close Blood-Explorer and retry."
        }
    }

    # 5. Shortcuts and PATH.
    $shortcuts = @()
    if (-not $NoShortcuts) {
        $startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$AppName.lnk"
        New-AppShortcut -LinkPath $startMenu -Target $destExe -WorkingDir $root
        $shortcuts += $startMenu
        if ($DesktopShortcut) {
            $desktop = Join-Path ([Environment]::GetFolderPath("DesktopDirectory")) "$AppName.lnk"
            New-AppShortcut -LinkPath $desktop -Target $destExe -WorkingDir $root
            $shortcuts += $desktop
        }
    }
    $pathNote = "not modified"
    if ($AddToPath) {
        $pathNote = if (Add-UserPathEntry -Dir $root) { "added to user PATH (open a new terminal)" } else { "already on user PATH" }
    }

    Write-Host ""
    Write-Host "$AppName $installedVersion installed"
    Write-Host "  Location:  $root"
    Write-Host ("  Shortcuts: " + $(if (@($shortcuts).Count) { $shortcuts -join ", " } else { "none" }))
    Write-Host "  PATH:      $pathNote"
    Write-Host "  Uninstall: powershell -ExecutionPolicy Bypass -File `"$(Join-Path $root 'uninstall.ps1')`""
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
