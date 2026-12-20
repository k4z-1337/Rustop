# Rustop Quick Windows Installer (Per-User, No Admin Required)
# Usage: irm https://raw.githubusercontent.com/k4z-1337/Rustop/main/installer/windows/install.ps1 | iex

$ErrorActionPreference = "Stop"
$Repo = "k4z-1337/Rustop"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Rustop"
$ExePath = Join-Path $InstallDir "rustop.exe"

Write-Host "Fetching latest Rustop release from GitHub..." -ForegroundColor Cyan
$Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "Rustop-Installer" }
$Asset = $Release.assets | Where-Object { $_.name -eq "rustop-windows-x86_64.exe" } | Select-Object -First 1
if (-not $Asset) {
    throw "Could not find rustop-windows-x86_64.exe in release $($Release.tag_name)."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Write-Host "Downloading Rustop $($Release.tag_name)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $ExePath

# Create Start Menu shortcut
$StartMenu = Join-Path ([Environment]::GetFolderPath("Programs")) "Rustop.lnk"
$Wsh = New-Object -ComObject WScript.Shell
$Shortcut = $Wsh.CreateShortcut($StartMenu)
$Shortcut.TargetPath = $ExePath
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.Description = "Rustop — Remote Desktop Connection"
$Shortcut.Save()

# Add to user PATH if not present
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
if (($UserPath -split ";") -notcontains $InstallDir) {
    $NewPath = if ($UserPath.TrimEnd(";") -eq "") { $InstallDir } else { "$($UserPath.TrimEnd(';'));$InstallDir" }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
}

Write-Host ""
Write-Host "Rustop $($Release.tag_name) installed to $InstallDir" -ForegroundColor Green
Write-Host "Launch from Start Menu ('Rustop') or run 'rustop' in a new terminal." -ForegroundColor Green
