<#
.SYNOPSIS
    P2Premote Windows One-Click Installer (p2p-server.exe & p2p-cli.exe)
.DESCRIPTION
    Installs P2Premote binaries to %LOCALAPPDATA%\P2Premote\bin and adds the directory to User PATH.
    Supports either local Cargo release build (-FromSource) or downloading verified GitHub Releases.
.EXAMPLE
    .\deploy\install-windows.ps1 -FromSource
.EXAMPLE
    .\deploy\install-windows.ps1 -Repo "YzMzx/P2Premote" -Version "latest"
.EXAMPLE
    .\deploy\install-windows.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$FromSource,
    [string]$Repo = $(if ($env:P2P_REPO) { $env:P2P_REPO } else { "YzMzx/P2Premote" }),
    [string]$Version = "latest",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "P2Premote\bin"),
    [switch]$SkipPath,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Info([string]$Message) {
    Write-Host "[p2premote] $Message" -ForegroundColor Green
}

function Write-Warn([string]$Message) {
    Write-Warning "[p2premote] $Message"
}

function Add-ToUserPath([string]$Dir) {
    $normalized = $Dir.TrimEnd('\')
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($current)) {
        $entries = $current.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries)
    }
    $exists = $entries | Where-Object { $_.TrimEnd('\') -ieq $normalized }
    if (-not $exists) {
        $newPath = ($entries + $normalized) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Info "Added '$normalized' to User PATH."
    } else {
        Write-Info "'$normalized' is already in User PATH."
    }
    if (-not (($env:Path.Split(';')) | Where-Object { $_.TrimEnd('\') -ieq $normalized })) {
        $env:Path = "$normalized;$env:Path"
    }
}

function Remove-FromUserPath([string]$Dir) {
    $normalized = $Dir.TrimEnd('\')
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if ([string]::IsNullOrWhiteSpace($current)) { return }
    $filtered = $current.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries) |
        Where-Object { $_.TrimEnd('\') -ine $normalized }
    [Environment]::SetEnvironmentVariable("Path", ($filtered -join ';'), "User")
}

if ($Uninstall) {
    Write-Info "Uninstalling P2Premote from $InstallDir..."
    if (Test-Path $InstallDir) {
        Remove-Item -Recurse -Force $InstallDir
    }
    Remove-FromUserPath $InstallDir
    Write-Info "Uninstall completed."
    exit 0
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

if ($FromSource) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
    if (-not (Test-Path (Join-Path $repoRoot "Cargo.toml"))) {
        throw "Cargo.toml not found in $repoRoot. Run -FromSource inside the P2Premote repository."
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "Cargo not found in PATH. Install Rust from https://rustup.rs or download a GitHub Release."
    }

    Write-Info "Building p2p-server, p2p-cli and p2p-desktop (release) from $repoRoot..."
    Push-Location $repoRoot
    try {
        & cargo build --release -p p2p-server -p p2p-cli -p p2p-desktop
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    Copy-Item (Join-Path $repoRoot "target\release\p2p-server.exe") $InstallDir -Force
    Copy-Item (Join-Path $repoRoot "target\release\p2p-cli.exe") $InstallDir -Force
    Copy-Item (Join-Path $repoRoot "target\release\p2p-desktop.exe") $InstallDir -Force
} else {
    if ([string]::IsNullOrWhiteSpace($Repo)) {
        throw "Specify -Repo 'owner/P2Premote' (or set P2P_REPO env var), or pass -FromSource to build locally."
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $headers = @{ "User-Agent" = "P2Premote-Installer" }

    $tag = $Version
    if ($tag -eq "latest") {
        Write-Info "Resolving latest release tag from github.com/$Repo..."
        try {
            $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
            $tag = $rel.tag_name
        } catch {
            Write-Warn "No stable release found; falling back to latest pre-release..."
            $rels = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases?per_page=1" -Headers $headers
            if ($rels -and $rels.Count -gt 0) {
                $tag = $rels[0].tag_name
            }
        }
        if ([string]::IsNullOrWhiteSpace($tag)) {
            throw "Could not resolve latest release tag from $Repo."
        }
    }

    $assetName = "p2premote-$tag-windows-x86_64.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("p2premote-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

    try {
        $zipPath = Join-Path $tmpDir $assetName
        $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"

        Write-Info "Downloading $assetName..."
        Invoke-WebRequest -Uri "$baseUrl/$assetName" -OutFile $zipPath -Headers $headers -UseBasicParsing

        try {
            Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -Headers $headers -UseBasicParsing
            $line = Get-Content $sumsPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($assetName) + "$") } | Select-Object -First 1
            if (-not $line) {
                throw "Checksum entry for $assetName not found in SHA256SUMS.txt"
            }
            $expectedHash = ($line -split '\s+')[0].Trim().ToLowerInvariant()
            $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($expectedHash -ne $actualHash) {
                throw "SHA-256 mismatch for $assetName! expected=$expectedHash actual=$actualHash"
            }
            Write-Info "SHA-256 verified: $actualHash"
        } catch [System.Net.WebException] {
            Write-Warn "SHA256SUMS.txt unavailable for $tag; skipping checksum verification."
        }

        $extractDir = Join-Path $tmpDir "extracted"
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

        $serverExe = Get-ChildItem -Path $extractDir -Filter "p2p-server.exe" -Recurse | Select-Object -First 1
        $cliExe = Get-ChildItem -Path $extractDir -Filter "p2p-cli.exe" -Recurse | Select-Object -First 1
        if (-not $serverExe -or -not $cliExe) {
            throw "Archive did not contain expected p2p-server.exe and p2p-cli.exe binaries."
        }

        Copy-Item $serverExe.FullName $InstallDir -Force
        Copy-Item $cliExe.FullName $InstallDir -Force
        $desktopExe = Get-ChildItem -Path $extractDir -Filter "p2p-desktop.exe" -Recurse | Select-Object -First 1
        if ($desktopExe) {
            Copy-Item $desktopExe.FullName $InstallDir -Force
        }
    } finally {
        if (Test-Path $tmpDir) {
            Remove-Item -Recurse -Force $tmpDir
        }
    }
}

if (-not $SkipPath) {
    Add-ToUserPath $InstallDir
}

Write-Info "Installed successfully to ${InstallDir}:"
Get-ChildItem $InstallDir -Filter "p2p-*.exe" | Format-Table Name, Length, LastWriteTime -AutoSize

Write-Host ""
Write-Host "Quick start:" -ForegroundColor Cyan
Write-Host "  p2p-server --cert-dir `"$env:LOCALAPPDATA\P2Premote\certs`""
Write-Host "  p2p-cli host --peer-id host-1 --signal 127.0.0.1:7000 --probe-v4 127.0.0.1:7001 --secret my-pass"
Write-Host "  p2p-cli connect --peer-id client-1 --target host-1 --signal 127.0.0.1:7000 --probe-v4 127.0.0.1:7001 --secret my-pass"
Write-Host "  p2p-desktop    # Launch native wgpu remote-desktop GUI"
