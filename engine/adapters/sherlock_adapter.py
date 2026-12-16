"""Adapter for Sherlock - username OSINT across platforms.

Checks a given username against hundreds of websites to see where an
account with that name exists publicly - useful for mapping a target
organization's public footprint (official accounts, abandoned
accounts, impersonation risk), not for attacking anything.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a username to check, not a domain."""
    if not check_binary("sherlock"):
        return ToolResult(
            tool="sherlock", target=target, ok=False, raw_output="",
            error="Sherlock is not installed. Install with: pip install sherlock-project",
        )

    try:
        proc = run(["sherlock", target, "--print-found", "--timeout", "10"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="sherlock", target=target, ok=False, raw_output="",
            error="The username search took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="sherlock", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("[+]")]
    if not findings:
        findings.append(f"No public accounts found under the username '{target}'.")

    return ToolResult(
        tool="sherlock", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
