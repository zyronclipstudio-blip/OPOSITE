# Build OPOSITE's standalone Windows application bundle.
# The GitHub Actions workflow also creates OPOSITE-Setup.exe.
# Run on Windows: powershell -ExecutionPolicy Bypass -File build_exe.ps1
# Output: dist\OPOSITE\OPOSITE.exe and its bundled runtime files.

$ErrorActionPreference = "Stop"

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.11 or newer is required to build OPOSITE."
}

Write-Host "Installing OPOSITE runtime dependencies and PyInstaller..."
python -m pip install --quiet -r requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw "OPOSITE dependency installation failed." }

Write-Host "Building OPOSITE..."
python -m PyInstaller --clean --name OPOSITE --onedir --windowed --icon assets\icon.ico --version-file assets\version_info.txt --add-data "assets;assets" --paths . gui\oposite_gui.py
if ($LASTEXITCODE -ne 0) { throw "OPOSITE build failed." }

if (-not (Test-Path "dist\OPOSITE\OPOSITE.exe")) {
    throw "Build finished without dist\OPOSITE\OPOSITE.exe."
}

Write-Host ""
Write-Host "Build complete: dist\OPOSITE\OPOSITE.exe"
Write-Host "This folder contains the app and its bundled runtime."
