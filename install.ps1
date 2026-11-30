# OPOSITE one-command installer for Windows (PowerShell).
#
# What this does, in order:
#   1. Checks for Git - installs it with winget if missing (asks first).
#   2. Checks for Python - installs it with winget if missing (asks first).
#   3. Clones OPOSITE into your Documents folder (or pulls the latest
#      changes if it's already there).
#   4. Launches it.
#
# How to run this:
#   1. Download this file (install.ps1) from the OPOSITE repo.
#   2. Open PowerShell.
#   3. Go to the folder you downloaded it to, then run:
#        powershell -ExecutionPolicy Bypass -File install.ps1
#
# This never installs anything silently - it always tells you what it's
# about to do and asks before doing it, same as OPOSITE itself does for
# every security tool it uses.

$ErrorActionPreference = "Stop"

function Confirm-Step($message) {
    $answer = Read-Host "$message [y/N]"
    return ($answer -eq "y" -or $answer -eq "yes")
}

function Test-CommandExists($name) {
    return [bool](Get-Command $name -ErrorAction SilentlyContinue)
}

Write-Host ""
Write-Host "OPOSITE Installer"
Write-Host "================="
Write-Host ""

# --- Step 1: Git ---
if (-not (Test-CommandExists "git")) {
    Write-Host "Git isn't installed, and OPOSITE needs it to download."
    if (Confirm-Step "Install Git now with winget?") {
        winget install -e --id Git.Git --scope user --silent `
            --accept-package-agreements --accept-source-agreements
        Write-Host ""
        Write-Host "Git installed. Please close this PowerShell window, open a NEW one,"
        Write-Host "and run this script again (Git needs a fresh terminal to be found)."
        exit 0
    } else {
        Write-Host "Can't continue without Git. Install it manually from https://git-scm.com/"
        exit 1
    }
}

# --- Step 2: Python ---
if (-not (Test-CommandExists "python")) {
    Write-Host "Python isn't installed, and OPOSITE needs it to run."
    if (Confirm-Step "Install Python now with winget?") {
        winget install -e --id Python.Python.3.12 --scope user --silent `
            --accept-package-agreements --accept-source-agreements
        Write-Host ""
        Write-Host "Python installed. Please close this PowerShell window, open a NEW one,"
        Write-Host "and run this script again (Python needs a fresh terminal to be found)."
        exit 0
    } else {
        Write-Host "Can't continue without Python. Install it manually from https://python.org/"
        exit 1
    }
}

# --- Step 3: Get the code ---
$targetDir = Join-Path $HOME "Documents\OPOSITE"

if (Test-Path $targetDir) {
    Write-Host "OPOSITE is already downloaded. Getting the latest version..."
    Push-Location $targetDir
    git pull
    Pop-Location
} else {
    Write-Host "Downloading OPOSITE into: $targetDir"
    git clone https://github.com/zyronclipstudio-blip/OPOSITE.git $targetDir
}

# --- Step 4: Launch it ---
Write-Host ""
Write-Host "Starting OPOSITE..."
Write-Host ""
Push-Location $targetDir
python cli.py
Pop-Location
