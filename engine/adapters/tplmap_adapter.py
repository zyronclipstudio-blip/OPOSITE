"""Adapter for tplmap - Server-Side Template Injection (SSTI) testing.

Tests whether a target's input gets passed into a template engine
unsafely, which can let an attacker run code on the server. This is
an ACTIVE, intrusive test - Guardian always requires confirmation
and scope authorization.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("tplmap", "tplmap.py"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="tplmap", target=target, ok=False, raw_output="",
            error="tplmap is not installed. Install from: https://github.com/epinna/tplmap",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run([binary, "-u", base_url], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="tplmap", target=target, ok=False, raw_output="",
            error="The SSTI test took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="tplmap", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("injectable" in line.lower() or "engine" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No server-side template injection found.")

    return ToolResult(
        tool="tplmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
