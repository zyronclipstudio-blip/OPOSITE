"""Adapter for holehe - email account existence check.

Checks whether an email address is registered on dozens of popular
websites and services, without needing a password - useful for
building a picture of someone's footprint during recon.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("holehe"):
        return ToolResult(
            tool="holehe", target=target, ok=False, raw_output="",
            error="holehe is not installed. Install with: pip install holehe",
        )

    try:
        proc = run(["holehe", target, "--only-used"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="holehe", target=target, ok=False, raw_output="",
            error="The email check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="holehe", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("[+]" in line):
            findings.append(line)

    if not findings:
        findings.append("No accounts found registered to this email on checked services.")

    return ToolResult(
        tool="holehe",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
