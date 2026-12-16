"""Adapter for Snallygaster - exposed sensitive file check.

Checks a web server for a broad list of files that should never be
publicly accessible but often are by accident: .git folders, .env
files, backup files, core dumps, database dumps, and similar -
broader coverage than the git-specific or secret-specific scans alone.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("snallygaster"):
        return ToolResult(
            tool="snallygaster", target=target, ok=False, raw_output="",
            error="Snallygaster is not installed. Install with: pip install snallygaster",
        )

    try:
        proc = run(["snallygaster", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="snallygaster", target=target, ok=False, raw_output="",
            error="The exposed-file check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="snallygaster", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No commonly-exposed sensitive files found on this target.")

    return ToolResult(
        tool="snallygaster", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
