"""Adapter for Firebase Scanner - misconfigured Firebase database check.

Checks whether a site's Firebase Realtime Database or Firestore is
left publicly readable/writable - a very common, very real
misconfiguration in apps built on Firebase, since the default rules
are easy to leave open by mistake.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("firebase-scanner") and not check_binary("Firebase-Scanner"):
        return ToolResult(
            tool="firebase-scanner", target=target, ok=False, raw_output="",
            error="Firebase Scanner is not installed. Install from: "
                  "https://github.com/MuhammadKhizerJaved/Firebase-Scanner",
        )

    binary = "firebase-scanner" if check_binary("firebase-scanner") else "Firebase-Scanner"

    try:
        proc = run([binary, "-u", target], timeout=45)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="firebase-scanner", target=target, ok=False, raw_output="",
            error="The Firebase check took longer than 45 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="firebase-scanner", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No publicly exposed Firebase database found for this target.")

    return ToolResult(
        tool="firebase-scanner", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=proc.stderr if proc.returncode != 0 else "",
    )
