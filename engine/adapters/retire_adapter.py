"""Adapter for retire.js - vulnerable JavaScript library detection.

Scans a website's loaded JavaScript libraries for known versions
with public vulnerabilities - a very common and often-overlooked
source of real client-side bugs.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("retire-site-scanner"):
        return ToolResult(
            tool="retire", target=target, ok=False, raw_output="",
            error="Retire.js site scanner is not installed. Install with: npm install -g retire-site-scanner",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"sbom"}:
        return ToolResult(tool="retire-site-scanner", target=target, ok=False, raw_output="", error="Unsupported Retire.js options were supplied.")
    sbom = options.get("sbom", False)
    if not isinstance(sbom, bool):
        return ToolResult(tool="retire-site-scanner", target=target, ok=False, raw_output="", error="Retire.js SBOM option must be true or false.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = ["retire-site-scanner"]
    if sbom:
        command.append("--sbom")
    command.append(base_url)

    try:
        proc = run(command, timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="retire", target=target, ok=False, raw_output="",
            error="The JS library scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="retire", target=target, ok=False, raw_output="", error=str(e))

    if sbom:
        try:
            report = json.loads(proc.stdout)
            components = report.get("components", [])
            vulnerabilities = report.get("vulnerabilities", [])
            findings = [
                f"Component: {item.get('name', 'unknown')}@{item.get('version', 'unknown')}"
                for item in components
            ]
            findings.append(f"SBOM summary: {len(components)} component(s), {len(vulnerabilities)} known vulnerability record(s).")
            for item in vulnerabilities:
                findings.append(f"Vulnerability: {item.get('id', 'unknown')} ({(item.get('ratings') or [{}])[0].get('severity', 'unknown')})")
        except (json.JSONDecodeError, AttributeError, TypeError):
            return ToolResult(tool="retire-site-scanner", target=target, ok=False, raw_output=proc.stdout, error="Retire.js did not return a valid CycloneDX SBOM.")
    else:
        findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if not findings:
            findings.append("No known-vulnerable JavaScript libraries found.")

    return ToolResult(
        tool="retire",
        target=target,
        ok=True,  # retire.js exits non-zero when it finds vulnerabilities - that's not a tool failure
        raw_output=proc.stdout,
        findings=findings,
        error="",
    )
