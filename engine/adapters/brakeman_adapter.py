"""Adapter for Brakeman - Ruby on Rails static security analysis.

Reads a Ruby on Rails project on disk and flags insecure patterns
specific to Rails: SQL injection via raw queries, mass assignment
issues, unsafe deserialization, and similar.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    """`target` is a local Rails project folder, not a domain."""
    if not check_binary("brakeman"):
        return ToolResult(
            tool="brakeman", target=target, ok=False, raw_output="",
            error="Brakeman is not installed. Install with: gem install brakeman",
        )

    if not os.path.isdir(target):
        return ToolResult(
            tool="brakeman", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a folder I can find. Point this at a local "
                  f"Rails project folder.",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"confidence"}:
        return ToolResult(tool="brakeman", target=target, ok=False, raw_output="", error="Unsupported Brakeman options were supplied.")
    confidence = options.get("confidence")
    confidence_levels = {"low": "1", "medium": "2", "high": "3"}
    if confidence is not None and (not isinstance(confidence, str) or confidence not in confidence_levels):
        return ToolResult(tool="brakeman", target=target, ok=False, raw_output="", error="Brakeman confidence must be high, medium, or low.")
    command = ["brakeman", "-f", "json"]
    if confidence:
        command.extend(["-w", confidence_levels[confidence]])
    command.append(target)
    try:
        proc = run(command, timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="brakeman", target=target, ok=False, raw_output="",
            error="The Rails code scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="brakeman", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for warning in data.get("warnings", []):
            confidence = warning.get("confidence", "Unknown")
            message = warning.get("message", "")
            file_path = warning.get("file", "")
            line = warning.get("line", "?")
            findings.append(f"[{confidence}] {message} ({file_path}:{line})")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("No issues found in this Rails project.")

    return ToolResult(
        tool="brakeman", target=target,
        ok=True,  # brakeman exits non-zero when it finds issues - not a tool failure
        raw_output=proc.stdout, findings=findings,
    )
