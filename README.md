# OPOSITE

A plain-English interface for security testing and bug bounty work.

Describe what you want to check, in ordinary English, and OPOSITE
translates it into a real, structured operation using proven,
widely-used security tools — then shows you exactly what it's about
to do before anything runs.

## Supported platform

OPOSITE's supported application is the Windows desktop app. There is no Android or iOS app, APK/AAB package, or installable mobile PWA. The browser workspace remains available as a desktop companion; mobile installation and offline-app support have been retired.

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
- **Browser-first execution.** The website sends approved jobs to the
  private cloud tools service. The desktop app remains a separate local
  execution path; browser scans require network access and the hosted
  runner's installed tools.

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

Early development. Core modules (parser, Guardian, adapters, history,
explanations) are in place; the CLI entry point wiring them together
is in progress.
