"""Adapter for Semgrep - static application security testing (SAST).

Scans a codebase (a local folder/repo path, not a website) for
dangerous coding patterns - things like unsanitized input reaching a
database query, hardcoded secrets, or unsafe deserialization - found
by reading the code itself, not by attacking a running target.
"""

import json
import os
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("semgrep"):
        return ToolResult(
            tool="semgrep", target=target, ok=False, raw_output="",
            error="semgrep is not installed. Install with: pip install semgrep",
        )

    if not os.path.exists(target):
        return ToolResult(
            tool="semgrep", target=target, ok=False, raw_output="",
            error=(f"'{target}' isn't a path semgrep can read on this machine. "
                   f"This tool scans local code, not a website - point it at a "
                   f"folder containing source code."),
        )

    try:
        proc = run(["semgrep", "--config=auto", "--json", "--quiet", target], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="semgrep", target=target, ok=False, raw_output="",
            error="The code scan took longer than 180 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="semgrep", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for result in data.get("results", []):
            path = result.get("path", "")
            line = result.get("start", {}).get("line", "?")
            message = result.get("extra", {}).get("message", "")
            findings.append(f"{path}:{line} - {message}")
    except (json.JSONDecodeError, AttributeError):
        pass

    if not findings:
        findings.append("No issues flagged by Semgrep's default rule set.")

    return ToolResult(
        tool="semgrep",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings[:50],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
