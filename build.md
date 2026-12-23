# Building OPOSITE for Windows

OPOSITE's supported application target is Windows desktop. Android, iOS, macOS, and Linux application builds are not provided.

## Requirements

- Windows 10 or Windows 11
- Python 3.11 or newer
- PowerShell

## Build the desktop executable

From the repository root, run:

```powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
```

The script installs PyInstaller when needed and packages the desktop GUI from
`gui/oposite_gui.py`. The standalone executable is written to
`dist\OPOSITE.exe`.

## Official downloadable build

The GitHub Actions workflow in `.github/workflows/build-exe.yml` builds on
`windows-latest` and publishes an `OPOSITE.zip` artifact containing the
Windows application folder. Use that artifact for the official downloadable
build.
