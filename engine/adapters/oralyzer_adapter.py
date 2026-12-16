"""Adapter for Oralyzer - open redirect testing.

Checks whether a target's redirect parameters (like ?next=... or
?return_url=...) can be hijacked to send a user somewhere the site
never intended - often used to make phishing links look trustworthy.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("oralyzer"):
        return ToolResult(
            tool="oralyzer", target=target, ok=False, raw_output="",
            error="oralyzer is not installed. Install with: pip install oralyzer",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["oralyzer", "-u", base_url], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="oralyzer", target=target, ok=False, raw_output="",
            error="The open redirect check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="oralyzer", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerable" in line.lower() or "redirect" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No open redirect found.")

    return ToolResult(
        tool="oralyzer",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
