"""Adapter for sslscan - quick SSL/TLS cipher and certificate check.

A faster, lighter alternative to testssl.sh - good for a quick look
at supported ciphers and certificate details when a full audit isn't
needed.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("sslscan"):
        return ToolResult(
            tool="sslscan", target=target, ok=False, raw_output="",
            error="sslscan is not installed. Install with: sudo apt install sslscan",
        )

    try:
        proc = run(["sslscan", "--no-colour", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="sslscan", target=target, ok=False, raw_output="",
            error="The quick TLS check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="sslscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("accepted" in line.lower() or "expir" in line.lower() or "subject:" in line.lower()):
            findings.append(line)

    return ToolResult(
        tool="sslscan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
