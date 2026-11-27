# Building a standalone OPOSITE executable

PyInstaller bundles Python itself into the output, so end users don't
need Python installed at all — they just run the one file.

**Important:** PyInstaller does NOT cross-compile. You must run this
build ON the target OS — a Windows build has to happen on Windows, a
Mac build on Mac, a Linux build on Linux. There's no way around this
without a separate CI pipeline (GitHub Actions can do this later,
running one build job per OS automatically).

## One-time setup (per machine you build on)

```bash
pip install pyinstaller
```

## Build command (same on every OS)

```bash
python -m PyInstaller --onefile --name oposite cli.py
```

Output lands in `dist/`:
- `dist/oposite` on Mac/Linux
- `dist/oposite.exe` on Windows

## What you get

A single file, no Python installation required on the machine that
runs it. Just double-click (Windows) or run it directly
(`./oposite` on Mac/Linux).

## Rebuilding after code changes

Delete `build/` and `dist/` first, then re-run the build command —
PyInstaller caches aggressively and can serve stale code otherwise:

```bash
rm -rf build dist
python -m PyInstaller --onefile --name oposite cli.py
```
