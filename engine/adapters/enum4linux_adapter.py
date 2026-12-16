"""Adapter for enum4linux-ng - SMB/Windows network enumeration.

Pulls information from a Windows/Samba (SMB) service: user lists,
shared folders, password policy, and other details a misconfigured
SMB service can leak to anyone who asks.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("enum4linux-ng", "enum4linux-ng.py"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="enum4linux-ng", target=target, ok=False, raw_output="",
            error=("enum4linux-ng is not installed. Install from: "
                   "https://github.com/cddmp/enum4linux-ng"),
        )

    try:
        proc = run([binary, "-A", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="enum4linux-ng", target=target, ok=False, raw_output="",
            error="The SMB enumeration check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="enum4linux-ng", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and (":" in line) and not line.startswith(("=", "-")):
            findings.append(line)

    if not findings:
        findings.append("No SMB information could be retrieved from this target.")

    return ToolResult(
        tool="enum4linux-ng",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
