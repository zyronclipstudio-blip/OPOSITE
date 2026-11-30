"""Adapter for gosec - Go-specific static security analysis.

Reads Go source code on disk and flags insecure patterns specific to
Go: SQL string concatenation, weak crypto, unhandled errors on
security-relevant calls, hardcoded credentials, and similar.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a local Go project folder, not a domain."""
    if not check_binary("gosec"):
        return ToolResult(
            tool="gosec", target=target, ok=False, raw_output="",
            error="gosec is not installed. Install with: "
                  "go install github.com/securego/gosec/v2/cmd/gosec@latest",
        )

    if not os.path.isdir(target):
        return ToolResult(
            tool="gosec", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a folder I can find. Point this at a local "
                  f"Go project folder.",
        )

    try:
        proc = run(["gosec", "-fmt", "json", f"{target.rstrip('/')}/..."], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gosec", target=target, ok=False, raw_output="",
            error="The Go code scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gosec", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for issue in data.get("Issues", []):
            severity = issue.get("severity", "UNKNOWN")
            details = issue.get("details", "")
            file_path = issue.get("file", "")
            line = issue.get("line", "?")
            findings.append(f"[{severity}] {details} ({file_path}:{line})")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("No issues found in this Go code.")

    return ToolResult(
        tool="gosec",
        target=target,
        ok=True,  # gosec exits non-zero when it finds issues - not a tool failure
        raw_output=proc.stdout,
        findings=findings,
    )
