"""Adapter for gosec - Go-specific static security analysis.

Reads Go source code on disk and flags insecure patterns specific to
Go: SQL string concatenation, weak crypto, unhandled errors on
security-relevant calls, hardcoded credentials, and similar.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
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

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"severity", "confidence", "include_tests", "exclude_generated"}:
        return ToolResult(tool="gosec", target=target, ok=False, raw_output="", error="Unsupported gosec options were supplied.")
    allowed_levels = {"low", "medium", "high"}
    severity = options.get("severity")
    confidence = options.get("confidence")
    include_tests = options.get("include_tests", False)
    exclude_generated = options.get("exclude_generated", False)
    if severity is not None and (not isinstance(severity, str) or severity not in allowed_levels):
        return ToolResult(tool="gosec", target=target, ok=False, raw_output="", error="gosec severity must be low, medium, or high.")
    if confidence is not None and (not isinstance(confidence, str) or confidence not in allowed_levels):
        return ToolResult(tool="gosec", target=target, ok=False, raw_output="", error="gosec confidence must be low, medium, or high.")
    if not isinstance(include_tests, bool) or not isinstance(exclude_generated, bool):
        return ToolResult(tool="gosec", target=target, ok=False, raw_output="", error="gosec test and generated-code options must be true or false.")

    command = ["gosec", "-fmt", "json"]
    if severity:
        command.extend(["-severity", severity])
    if confidence:
        command.extend(["-confidence", confidence])
    if include_tests:
        command.append("-tests")
    if exclude_generated:
        command.append("-exclude-generated")
    command.append(f"{target.rstrip('/')}/...")
    try:
        proc = run(command, timeout=120 if include_tests else 90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gosec", target=target, ok=False, raw_output="",
            error="The Go code scan exceeded its configured time limit and was stopped.",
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
