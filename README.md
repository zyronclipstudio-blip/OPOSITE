# OPOSITE

A plain-English interface for security testing and bug bounty work.

Describe what you want to check, in ordinary English, and OPOSITE
translates it into a real, structured operation using proven,
widely-used security tools — then shows you exactly what it's about
to do before anything runs.

## OPOSITE's Own App Window

Besides the terminal (`python cli.py`), OPOSITE has its own desktop
window - same engine underneath, just its own look instead of a plain
console:

```
python gui/oposite_gui.py
```

To turn that into a real standalone .exe (no Python needed to run it
afterward, just double-click), run `build_exe.ps1` once on Windows -
see that file for the one command. The finished app lands at
`dist\OPOSITE.exe`.

## Getting Started (Windows - easiest way)

1. Download `install.ps1` from this repo (the "Code" button, or
   `git clone` if you already have Git).
2. Open PowerShell, go to the folder you downloaded it to, and run:
   ```
   powershell -ExecutionPolicy Bypass -File install.ps1
   ```
3. It checks for Git and Python (installing them if you say yes),
   downloads OPOSITE, and launches it - all in one step. Running it
   again later re-downloads the newest version and starts it fresh.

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
- **Runs locally, works offline.** No cloud dependency for the actual
  security work.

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
