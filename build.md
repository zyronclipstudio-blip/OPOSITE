# Building OPOSITE for Windows

OPOSITE's supported application target is Windows 10/11 desktop. Android, iOS, macOS, Linux, and mobile-browser terminal builds are not provided.

## Requirements

- Windows 10 or Windows 11
- Python 3.11 or newer
- PowerShell
- Inno Setup 6 (only if you are building the installer manually)

## Build the desktop bundle

From the repository root, run:

```powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
```

The script creates `dist\\OPOSITE\\OPOSITE.exe` and the bundled runtime files. Keep the complete folder together.

## Build the installer

After building the bundle, compile `installer\\oposite.iss` with Inno Setup 6. The output is `dist\\OPOSITE-Setup.exe`. The installer is per-user and does not require administrator privileges.

## Automated Windows build

The `.github/workflows/build-exe.yml` workflow builds the app on GitHub's Windows runner, runs desktop/MCP smoke tests, installs and launches the generated installer, then exercises the in-app update using the same installer silently. The in-app updater verifies the release SHA-256 digest, preserves a rollback copy, and checks that the application and Inno Setup uninstaller still exist after the update. The workflow publishes only `OPOSITE-Setup.exe`.

## Offline behaviour

The app shell, parser, Guardian, local settings, authorized scope, and local history run on the Windows PC. Tools that contact remote targets, use public online data, download dependencies, or check for updates require an internet connection. The offline notice is informational; it does not make remote scanners work without a network.
