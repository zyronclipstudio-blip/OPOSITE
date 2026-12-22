"""Adapter for OSV-Scanner - dependency vulnerability scanning.

Reads a project's dependency manifest files (package.json,
requirements.txt, go.mod, and similar) on disk and checks every listed
dependency against the OSV (Open Source Vulnerabilities) database for
known, already-published vulnerabilities.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    """`target` is a local project folder, not a domain."""
    if not check_binary("osv-scanner"):
        return ToolResult(
            tool="osv-scanner", target=target, ok=False, raw_output="",
            error="OSV-Scanner is not installed. Install from: "
                  "https://github.com/google/osv-scanner (go install or binary release)",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"mode"}:
        return ToolResult(tool="osv-scanner", target=target, ok=False, raw_output="", error="Unsupported OSV-Scanner options were supplied.")
    mode = options.get("mode", "recursive")
    if not isinstance(mode, str) or mode not in {"recursive", "lockfile"}:
        return ToolResult(tool="osv-scanner", target=target, ok=False, raw_output="", error="OSV-Scanner mode must be recursive or lockfile.")
    if mode == "lockfile" and not os.path.isfile(target):
        return ToolResult(tool="osv-scanner", target=target, ok=False, raw_output="", error=f"'{target}' isn't a lockfile file I can find.")
    if mode == "recursive" and not os.path.isdir(target):
        return ToolResult(
            tool="osv-scanner", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a folder I can find. Point this at a local project folder.",
        )

    command = ["osv-scanner", "scan", "source", "--format", "json"]
    if mode == "lockfile":
        command.extend(["-L", target])
    else:
        command.extend(["-r", target])
    try:
        proc = run(command, timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="osv-scanner", target=target, ok=False, raw_output="",
            error="The dependency scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="osv-scanner", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for result_entry in data.get("results", []):
            source = result_entry.get("source", {}).get("path", "")
            for package in result_entry.get("packages", []):
                pkg_info = package.get("package", {})
                name = pkg_info.get("name", "unknown")
                version = pkg_info.get("version", "")
                for vuln in package.get("vulnerabilities", []):
                    vuln_id = vuln.get("id", "unknown")
                    findings.append(f"{vuln_id}: {name}@{version} ({source})")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("No known-vulnerable dependencies found.")

    return ToolResult(
        tool="osv-scanner",
        target=target,
        ok=True,  # osv-scanner exits non-zero when it finds issues - not a tool failure
        raw_output=proc.stdout,
        findings=findings,
    )
