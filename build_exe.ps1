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
python -m PyInstaller --clean --name OPOSITE --onedir --windowed --icon assets\icon.ico --version-file assets\version_info.txt --add-data "assets;assets" --add-data "site\data\authorized-use-terms.json;site\data" --paths . gui\oposite_gui.py
if ($LASTEXITCODE -ne 0) { throw "OPOSITE build failed." }

if (-not (Test-Path "dist\OPOSITE\OPOSITE.exe")) {
    throw "Build finished without dist\OPOSITE\OPOSITE.exe."
}

Write-Host "Building the local MCP stdio server..."
python -m PyInstaller --clean --noconfirm --name OPOSITE-MCP --onefile --console --paths . --distpath dist\OPOSITE --workpath build\pyinstaller-mcp --specpath build\spec-mcp oposite_mcp\server.py
if ($LASTEXITCODE -ne 0) { throw "OPOSITE MCP server build failed." }
if (-not (Test-Path "dist\OPOSITE\OPOSITE-MCP.exe")) { throw "OPOSITE-MCP.exe was not produced." }

Write-Host "Building the MCP pairing utility..."
python -m PyInstaller --clean --noconfirm --name OPOSITE-MCP-Pair --onefile --console --paths . --distpath dist\OPOSITE --workpath build\pyinstaller-mcp-pair --specpath build\spec-mcp-pair oposite_mcp\pairing.py
if ($LASTEXITCODE -ne 0) { throw "OPOSITE MCP pairing utility build failed." }
if (-not (Test-Path "dist\OPOSITE\OPOSITE-MCP-Pair.exe")) { throw "OPOSITE-MCP-Pair.exe was not produced." }

Write-Host ""
Write-Host "Build complete: dist\OPOSITE\OPOSITE.exe"
Write-Host "This folder contains the app and its bundled runtime."
