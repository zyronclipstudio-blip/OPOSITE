# Packages OPOSITE's GUI into a standalone Windows app bundle - no Python
# install needed to RUN it afterward (Python is still needed to BUILD
# it, once, on this machine).
#
# Must be run on Windows - PyInstaller builds for whatever OS it runs
# on, it can't build a Windows .exe from Linux or Mac.
#
# How to run this:
#   1. Open PowerShell in the OPOSITE folder.
#   2. Run: powershell -ExecutionPolicy Bypass -File build_exe.ps1
#   3. The finished file appears at: dist\OPOSITE.exe
#      That one file can be copied anywhere and double-clicked - it
#      doesn't need Python installed on the machine it runs on.

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "OPOSITE .exe builder"
Write-Host "===================="
Write-Host ""

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Python is needed to build the .exe (not to run it afterward)."
    Write-Host "Install it from https://python.org/ and run this script again."
    exit 1
}

Write-Host "Installing PyInstaller (one-time)..."
python -m pip install --quiet pyinstaller

Write-Host "Building OPOSITE.exe - this can take a minute or two..."
python -m PyInstaller `
    --name OPOSITE `
    --onedir `
    --windowed `
    --icon assets\icon.ico `
    --version-file assets\\version_info.txt `
    --add-data "assets;assets" `
    --paths . `
    gui\oposite_gui.py

Write-Host ""
Write-Host "Done. Your standalone app is at: dist\OPOSITE.exe"
Write-Host "Copy that one file anywhere - it runs without Python installed."
