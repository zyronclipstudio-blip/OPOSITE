# OPOSITE

A plain-English interface for security testing and bug bounty work.

Describe what you want to check, in ordinary English, and OPOSITE
translates it into a real, structured operation using proven,
widely-used security tools — then shows you exactly what it's about
to do before anything runs.

## Supported platform

OPOSITE's application is the **Windows 10/11 desktop app**. The website is a download page, not the terminal. There is no Android, iOS, or mobile-browser app.

## Getting Started (Windows)

1. Open the [OPOSITE download page](https://oposite-production-390b0051.up.railway.app/download/).
2. Download and run `OPOSITE-Setup.exe`. The installer adds OPOSITE to your user profile and creates a Start Menu shortcut. The portable alternative is `OPOSITE-Portable.zip`; extract its complete folder and run `OPOSITE.exe`.
3. OPOSITE opens as a local Windows desktop terminal. It does not need the website to remain open.

The desktop app keeps its local settings, authorized scope, and history on your PC. Local commands and local-file checks can work offline. Scans, DNS/online lookups, downloading missing tools, and update checks require an internet connection. OPOSITE indicates when connectivity is unavailable.

## Building for Windows

Run `powershell -ExecutionPolicy Bypass -File build_exe.ps1` from the repository root on Windows with Python 3.11 or newer. The script creates `dist\\OPOSITE\\OPOSITE.exe` and its bundled runtime. The Windows Actions workflow also packages the app and creates the per-user `OPOSITE-Setup.exe` installer using Inno Setup.

## Why this exists

Most security tooling assumes you've already memorized dozens of
tools' individual flags and syntax before you can even start learning
the actual skill: how to think about vulnerabilities, risk, and
systems. OPOSITE removes that syntax barrier without removing you
from the loop — every action is previewed and confirmed, every result
comes with a plain-English explanation of what it means and why it
matters.

## Core principles

- **No arbitrary AI decision-making.** Commands are matched against a
  deterministic phrase dictionary — not an LLM guessing intent. If a
  command isn't recognized, OPOSITE says so and suggests what it does
  understand, rather than improvising.
- **Guardian: scope is a hard gate.** No operation runs against a
  target that isn't explicitly in your authorized scope. No override,
  no exceptions.
- **Confirm before anything risky runs.** Active and intrusive
  operations are always previewed in full before execution.
- **You stay in control.** OPOSITE never decides something is a
  confirmed vulnerability on your behalf — it runs real, trusted
  tools and shows you their real output, clearly explained.
- **Local-first desktop execution.** The Windows desktop app uses the local parser, Guardian, adapters, settings, scope, and history. Online scanners and lookups require internet access.

## Project structure

```
oposite/
├── parser/          # English phrase -> structured intent
│   ├── dictionary.py
│   └── explanations.py
├── guardian/         # Scope enforcement, confirmation gate, audit log
│   └── guardian.py
├── engine/
│   └── adapters/     # One thin wrapper per real tool (nmap, nuclei, etc.)
└── reporting/
    └── history.py    # Command history, per-tool and general
```

## Status

The supported application is the Windows 10/11 desktop app. The public
website is a download and product-information page; the browser terminal
has been retired. The website and FastAPI API are built into the same
Railway container. GitHub Actions builds and smoke-tests the Windows
installer, but individual security tools can still require installation
and tool-specific runtime prerequisites.

## Windows desktop MCP

The Windows installer includes the local MCP stdio server and pairing utility. Setup, per-client permissions, revocation, and one-time approvals for active tools are documented in [the local MCP setup guide](docs/mcp-setup.md).
