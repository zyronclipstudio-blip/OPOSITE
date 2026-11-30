"""Adapter for mobsfscan - mobile app static security analysis.

Reads an Android or iOS app's source code or package file on disk and
flags insecure coding patterns - hardcoded secrets, weak crypto,
insecure storage, and similar - without needing to install or run the
app anywhere.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """
    `target` is a local path to an app's source folder, or an .apk/.ipa
    file - not a domain. This is static analysis of files on disk.
    """
    if not check_binary("mobsfscan"):
        return ToolResult(
            tool="mobsfscan", target=target, ok=False, raw_output="",
            error="mobsfscan is not installed. Install with: pip install mobsfscan",
        )

    if not os.path.exists(target):
        return ToolResult(
            tool="mobsfscan", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a path I can find. Point this at a local "
                  f"app source folder or package file.",
        )

    try:
        proc = run(["mobsfscan", "--json", target], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="mobsfscan", target=target, ok=False, raw_output="",
            error="The mobile app scan took longer than 2 minutes and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="mobsfscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        results = data.get("results", {})
        for check_id, check_data in results.items():
            metadata = check_data.get("metadata", {}) if isinstance(check_data, dict) else {}
            description = metadata.get("description", check_id)
            files = check_data.get("files", []) if isinstance(check_data, dict) else []
            findings.append(f"{description} ({len(files)} file(s))")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("No issues found, or nothing in this path could be analyzed.")

    return ToolResult(
        tool="mobsfscan",
        target=target,
        ok=True,  # mobsfscan exits non-zero when it finds issues - not a tool failure
        raw_output=proc.stdout,
        findings=findings,
    )
