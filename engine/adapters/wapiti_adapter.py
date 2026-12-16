"""Adapter for Wapiti - active web application vulnerability scanner.

Crawls a site and actively tests the pages it finds for a broad range
of web vulnerability classes at once (injection, XSS, file disclosure,
and more) - a deeper, slower pass than the individual single-purpose
scans, useful as a broad sweep before or after the more targeted tools.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("wapiti"):
        return ToolResult(
            tool="wapiti", target=target, ok=False, raw_output="",
            error="Wapiti is not installed. Install with: pip install wapiti3",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["wapiti", "-u", url, "--scope", "domain", "-m", "all"], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="wapiti", target=target, ok=False, raw_output="",
            error="The full web app scan took longer than 3 minutes and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="wapiti", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith("-") or "vulnerability" in line.lower()
    ]
    if not findings:
        findings.append("No vulnerabilities flagged across the tested pages.")

    return ToolResult(
        tool="wapiti", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
