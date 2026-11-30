"""Adapter for njsscan - Node.js-specific static security analysis.

Reads Node.js/Express source code on disk and flags insecure patterns
specific to that ecosystem: insecure use of child_process, missing
input validation on routes, hardcoded secrets, and similar.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a local Node.js project folder, not a domain."""
    if not check_binary("njsscan"):
        return ToolResult(
            tool="njsscan", target=target, ok=False, raw_output="",
            error="njsscan is not installed. Install with: pip install njsscan",
        )

    if not os.path.isdir(target):
        return ToolResult(
            tool="njsscan", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a folder I can find. Point this at a local "
                  f"Node.js project folder.",
        )

    try:
        proc = run(["njsscan", "--json", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="njsscan", target=target, ok=False, raw_output="",
            error="The Node.js code scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="njsscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for rule_id, rule_data in data.get("nodejs", {}).items():
            metadata = rule_data.get("metadata", {}) if isinstance(rule_data, dict) else {}
            description = metadata.get("description", rule_id)
            files = rule_data.get("files", []) if isinstance(rule_data, dict) else []
            findings.append(f"{description} ({len(files)} file(s))")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("No issues found in this Node.js code.")

    return ToolResult(
        tool="njsscan", target=target,
        ok=True,  # njsscan exits non-zero when it finds issues - not a tool failure
        raw_output=proc.stdout, findings=findings,
    )
