#!/usr/bin/env python3
"""Install or remove the OPOSITE local pre-push verification hook."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK_CONTENT = """#!/bin/sh
set -eu
repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"
run_fast_checks() {
  if command -v py >/dev/null 2>&1; then
    py -3 -m unittest tests.test_tool_wiring_completeness tests.test_gui_tool_operations tests.test_tool_availability tests.test_tool_runtime_lab -v
    py -3 scripts/run_tool_runtime_lab.py --validate-only
    if [ "\${OPOSITE_FULL_LAB:-0}" = "1" ]; then
      py -3 scripts/run_tool_runtime_lab.py
    fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m unittest tests.test_tool_wiring_completeness tests.test_gui_tool_operations tests.test_tool_availability tests.test_tool_runtime_lab -v
    python3 scripts/run_tool_runtime_lab.py --validate-only
    if [ "\${OPOSITE_FULL_LAB:-0}" = "1" ]; then
      python3 scripts/run_tool_runtime_lab.py
    fi
  else
    python -m unittest tests.test_tool_wiring_completeness tests.test_gui_tool_operations tests.test_tool_availability tests.test_tool_runtime_lab -v
    python scripts/run_tool_runtime_lab.py --validate-only
    if [ "\${OPOSITE_FULL_LAB:-0}" = "1" ]; then
      python scripts/run_tool_runtime_lab.py
    fi
  fi
}
run_fast_checks
"""
 

def hook_directory() -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--git-path", "hooks"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "This folder is not a Git checkout.")
    path = Path(result.stdout.strip())
    return path if path.is_absolute() else ROOT / path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uninstall", action="store_true", help="Remove only the hook installed by this script")
    args = parser.parse_args()
    try:
        hooks = hook_directory()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    hook = hooks / "pre-push"
    if args.uninstall:
        if not hook.exists():
            print("No pre-push hook is installed.")
            return 0
        if hook.read_text(encoding="utf-8") != HOOK_CONTENT:
            print("A different pre-push hook exists; leaving it untouched.", file=sys.stderr)
            return 1
        hook.unlink()
        print("Removed OPOSITE pre-push hook.")
        return 0

    hooks.mkdir(parents=True, exist_ok=True)
    if hook.exists() and hook.read_text(encoding="utf-8") != HOOK_CONTENT:
        print(f"Existing hook was not overwritten: {hook}", file=sys.stderr)
        return 1
    hook.write_text(HOOK_CONTENT, encoding="utf-8", newline="\n")
    try:
        os.chmod(hook, 0o755)
    except OSError as exc:
        print(f"Could not mark hook executable: {exc}", file=sys.stderr)
        return 1
    print(f"Installed OPOSITE pre-push hook: {hook}")
    print("Every push runs the fast tool, wiring, availability and manifest checks.")
    print("Set OPOSITE_FULL_LAB=1 before git push to also build and run the disposable Docker lab.")
    print("Full lab testing also runs in GitHub Actions for relevant pull requests.")
    print("Uninstall with: py -3 scripts/install_pre_push_hook.py --uninstall")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
