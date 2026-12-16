"""Adapter for Firebase Scanner - misconfigured Firebase database check.

Checks whether a site's Firebase Realtime Database or Firestore is
left publicly readable/writable - a very common, very real
misconfiguration in apps built on Firebase, since the default rules
are easy to leave open by mistake.
"""

import os
import subprocess
import tempfile

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("firebase-scanner"):
        return ToolResult(
            tool="firebase-scanner", target=target, ok=False, raw_output="",
            error="Firebase Scanner is not installed. Install from: "
                  "https://github.com/arxenix/firebase-scanner",
        )

    # The real tool takes a --sites FILE argument (one firebaseio.com
    # site per line), not a single -u/target flag, so a one-line
    # temp file is how a single target gets passed through.
    site = target
    if not site.endswith(".firebaseio.com"):
        site = f"{target.rstrip('/').split('://')[-1]}.firebaseio.com" if not site.endswith(".firebaseio.com") else site

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(site + "\n")
            tmp_path = tmp.name

        proc = run(["firebase-scanner", "--sites", tmp_path], timeout=45)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="firebase-scanner", target=target, ok=False, raw_output="",
            error="The Firebase check took longer than 45 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="firebase-scanner", target=target, ok=False, raw_output="", error=str(e))
    finally:
        if tmp_path and os.path.isfile(tmp_path):
            os.remove(tmp_path)

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No publicly exposed Firebase database found for this target.")

    return ToolResult(
        tool="firebase-scanner", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
