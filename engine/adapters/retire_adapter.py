"""Adapter for retire.js - vulnerable JavaScript library detection.

Scans a website's loaded JavaScript libraries for known versions
with public vulnerabilities - a very common and often-overlooked
source of real client-side bugs.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("retire-site-scanner"):
        return ToolResult(
            tool="retire", target=target, ok=False, raw_output="",
            error="Retire.js site scanner is not installed. Install with: npm install -g retire-site-scanner",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["retire-site-scanner", base_url], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="retire", target=target, ok=False, raw_output="",
            error="The JS library scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="retire", target=target, ok=False, raw_output="", error=str(e))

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
