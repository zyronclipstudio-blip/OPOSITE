"""Adapter for Dirhunt - smart directory discovery.

Finds hidden directories by following real links, analyzing responses,
and inferring structure from what it already found - instead of pure
wordlist brute forcing, this adapts as it goes, often finding things
a fixed wordlist never would.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("dirhunt"):
        return ToolResult(
            tool="dirhunt", target=target, ok=False, raw_output="",
            error="Dirhunt is not installed. Install with: pip install dirhunt",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["dirhunt", url], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="dirhunt", target=target, ok=False, raw_output="",
            error="The smart directory search took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No additional directories found on this site.")

    return ToolResult(
        tool="dirhunt", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
