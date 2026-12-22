"""Adapter for Bandit - Python-specific static security analysis.

Reads Python source code on disk and flags insecure patterns specific
to Python: use of eval/exec on untrusted input, hardcoded passwords,
insecure deserialization, weak random number generation for security
purposes, and similar.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    """`target` is a local Python project folder, not a domain."""
    if not check_binary("bandit"):
        return ToolResult(
            tool="bandit", target=target, ok=False, raw_output="",
            error="Bandit is not installed. Install with: pip install bandit",
        )

    if not os.path.exists(target):
        return ToolResult(
            tool="bandit", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a path I can find. Point this at a local "
                  f"Python project folder or file.",
        )

    options = options or {}
    if not isinstance(options, dict) or set(options) - {"severity", "confidence"}:
        return ToolResult(tool="bandit", target=target, ok=False, raw_output="", error="Unsupported Bandit options were supplied.")
    allowed_levels = {"low", "medium", "high"}
    severity = options.get("severity")
    confidence = options.get("confidence")
    if severity is not None and severity not in allowed_levels:
        return ToolResult(tool="bandit", target=target, ok=False, raw_output="", error="Bandit severity must be low, medium, or high.")
    if confidence is not None and confidence not in allowed_levels:
        return ToolResult(tool="bandit", target=target, ok=False, raw_output="", error="Bandit confidence must be low, medium, or high.")

    command = ["bandit", "-r", target, "-f", "json"]
    if severity:
        command.extend(["--severity-level", severity])
    if confidence:
        command.extend(["--confidence-level", confidence])
    try:
        proc = run(command, timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="bandit", target=target, ok=False, raw_output="",
            error="The Python code scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="bandit", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for issue in data.get("results", []):
            severity = issue.get("issue_severity", "UNKNOWN")
            text = issue.get("issue_text", "")
            filename = issue.get("filename", "")
            line = issue.get("line_number", "?")
            findings.append(f"[{severity}] {text} ({filename}:{line})")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("No issues found in this Python code.")

    return ToolResult(
        tool="bandit",
        target=target,
        ok=True,  # bandit exits non-zero when it finds issues - not a tool failure
        raw_output=proc.stdout,
        findings=findings,
    )
