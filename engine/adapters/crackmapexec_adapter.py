"""Adapter for CrackMapExec - Active Directory/SMB enumeration.

Reads what a Windows/AD network will reveal to an authenticated or
anonymous connection: shares, logged-in sessions, domain info, and
other read-only reconnaissance - not an exploitation tool, just a
faster, more thorough enumeration pass than checking manually.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("crackmapexec", "cme", "netexec", "nxc"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="crackmapexec", target=target, ok=False, raw_output="",
            error="NetExec (the maintained CrackMapExec successor) is not installed. Follow the official setup guide: https://www.netexec.wiki/getting-started/installation/installation-on-windows (source: https://github.com/Pennyw0rth/NetExec).",
        )

    try:
        proc = run([binary, "smb", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="crackmapexec", target=target, ok=False, raw_output="",
            error="The AD/SMB enumeration took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="crackmapexec", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No SMB/AD information could be retrieved from this target.")

    return ToolResult(
        tool="crackmapexec",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
