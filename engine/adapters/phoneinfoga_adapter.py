"""Adapter for PhoneInfoga - phone number OSINT.

Looks up publicly available information about a phone number: carrier,
country, line type, and whether it shows up in public sources - useful
for verifying a target organization's published contact numbers are
what they claim to be, not for tracking a private individual.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a phone number in international format, e.g. +15551234567."""
    if not check_binary("phoneinfoga"):
        return ToolResult(
            tool="phoneinfoga", target=target, ok=False, raw_output="",
            error="PhoneInfoga is not installed. Install from: "
                  "https://github.com/sundowndev/phoneinfoga",
        )

    try:
        proc = run(["phoneinfoga", "scan", "-n", target], timeout=45)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="phoneinfoga", target=target, ok=False, raw_output="",
            error="The phone number lookup took longer than 45 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="phoneinfoga", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No public information found for this number.")

    return ToolResult(
        tool="phoneinfoga", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
