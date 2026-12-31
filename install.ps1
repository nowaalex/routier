# Routier installer for Windows PowerShell.
# Usage:
#   irm https://raw.githubusercontent.com/nowaalex/routier/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "nowaalex/routier"
$Version = if ($env:ROUTIER_VERSION) { $env:ROUTIER_VERSION } else { "latest" }
$InstallDir = if ($env:ROUTIER_INSTALL_DIR) { $env:ROUTIER_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "routier\bin" }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
if ($Arch -ne "x64") {
    throw "Unsupported Windows architecture: $Arch (currently prebuilt binaries are provided for x64; use 'cargo install --git https://github.com/$Repo routier')"
}

$Asset = "routier-x86_64-pc-windows-msvc.zip"
$BaseUrl = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("routier-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Asset
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Asset ($Version)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Asset" -OutFile $ZipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        if ($Line -match "^([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($Asset))$") {
            $Expected = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "Checksum entry for $Asset not found in SHA256SUMS.txt"
    }

    $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "Checksum mismatch for $Asset (expected $Expected, got $Actual)"
    }

    $ExtractDir = Join-Path $TmpDir "extracted"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DestExe = Join-Path $InstallDir "routier.exe"
    Copy-Item -Path (Join-Path $ExtractDir "routier.exe") -Destination $DestExe -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = if ($UserPath) { $UserPath.Split(";") } else { @() }
    if (-not ($PathParts | Where-Object { $_.TrimEnd("\") -ieq $InstallDir.TrimEnd("\") })) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to User PATH (restart your terminal if needed)."
    }

    Write-Host "Installed routier to $DestExe"
    & $DestExe --version
    Write-Host ""
    Write-Host "Next step: run 'routier setup' to install agent skills and create config."
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
