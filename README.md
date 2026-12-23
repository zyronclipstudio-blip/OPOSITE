# OPOSITE

A plain-English interface for security testing and bug bounty work.

Describe what you want to check, in ordinary English, and OPOSITE
translates it into a real, structured operation using proven,
widely-used security tools — then shows you exactly what it's about
to do before anything runs.

## Getting Started (Windows - easiest way: just download it)

No Python, no Git, no PowerShell script - like downloading any other
app:

1. Go to this repo's **Actions** tab, click the newest "Build
   OPOSITE.exe" run, and download the `OPOSITE.zip` file under
   **Artifacts** at the bottom of that page. (Once a version is
   tagged, it'll also show up on the **Releases** page instead -
   same file, easier to find.)
2. Extract `OPOSITE.zip`, then run the included executable. The exact
   executable name is shown in the artifact contents.

The Windows artifact is rebuilt automatically by the Actions workflow.

## Getting Started (running it from the source code instead)

If you'd rather run it from the code directly (for example, to make
your own changes):

1. Download `install.ps1` from this repo (the "Code" button, or
   `git clone` if you already have Git).
2. Open PowerShell, go to the folder you downloaded it to, and run:
   ```
   powershell -ExecutionPolicy Bypass -File install.ps1
   ```
3. It checks for Git and Python (installing them if you say yes),
   downloads OPOSITE, and launches it - all in one step. Running it
   again later re-downloads the newest version and starts it fresh.

OPOSITE also has its own desktop window if you're running from
source - same engine, just its own look instead of a plain console:

```
python gui/oposite_gui.py
```

(`build_exe.ps1` is the same build the Actions workflow above runs
automatically - use it if you want to build your own .exe by hand
instead of downloading the pre-built one.)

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
- **Local-first desktop execution.** The Windows desktop app runs
  security tools on the user's own computer. It ignores hosted worker
  URLs and does not upload temporary workspaces for remote execution.
  Tools must be installed locally; OPOSITE can offer to download missing
  dependencies when the user is online and approves. Local file/code
  checks can then run without internet, while live network checks still
  need access to their target.
- **The website is distribution-only.** It provides release downloads,
  setup information and the authorized-use policy. Browser-based scanning
  is unavailable. A native Android runtime and APK have not been released.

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

The Windows desktop app and CLI use the shared parser, Guardian,
tool registry and local execution engine. Tool availability depends on
the user's operating system and installed dependencies; not all
registered tools have been live-tested on every platform.

A native Android preview is built separately. It provides a
phone-sized OPOSITE terminal workspace with 11 local/offline tools and
5 network tools that connect directly from the phone. It does not run
the 106-tool desktop catalogue or use cloud execution. See
[the Android runtime guide](docs/android-offline-runtime.md) for its
compatibility boundary and installation steps. The APK is a
debug-signed GitHub Actions preview artifact, not the permanent
public release.


## Connect an AI assistant (MCP)

OPOSITE includes a local Model Context Protocol (MCP) server for compatible AI clients. Each AI client is paired separately with a short-lived one-time code and a unique revocable token. Per-client tool permissions and the local Guardian scope are enforced on every request. Active and intrusive MCP execution is disabled by default. Start with [the MCP connection guide](docs/mcp-setup.md). This local stdio integration is for clients that can launch local MCP processes; remote-only clients require a separately hosted HTTPS endpoint.
