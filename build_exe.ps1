# Build OPOSITE's standalone Windows application bundle.
# The GitHub Actions workflow wraps this bundle in OPOSITE-Setup.exe.
# Run on Windows: powershell -ExecutionPolicy Bypass -File build_exe.ps1
# Output: dist\OPOSITE\OPOSITE.exe and its bundled runtime files.

$ErrorActionPreference = "Stop"

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Python is needed to build OPOSITE. Install it from https://python.org/"
    exit 1
}

Write-Host "Installing PyInstaller..."
python -m pip install --quiet pyinstaller
if ($LASTEXITCODE -ne 0) { throw "PyInstaller installation failed." }

Write-Host "Building OPOSITE..."
python -m PyInstaller --clean --name OPOSITE --onedir --windowed --icon assets\icon.ico --version-file assets\version_info.txt --add-data "assets;assets" --paths . gui\oposite_gui.py
if ($LASTEXITCODE -ne 0) { throw "OPOSITE build failed." }

Write-Host ""
Write-Host "Build complete: dist\OPOSITE\OPOSITE.exe"
Write-Host "This is the application bundle, not the installer."
Write-Host "The GitHub Actions workflow also creates OPOSITE-Setup.exe."
