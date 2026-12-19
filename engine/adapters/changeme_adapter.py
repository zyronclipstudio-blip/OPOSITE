"""Adapter for Changeme - default credential scanning.

Checks a target against a huge database of known default
username/password combos (admin:admin, the factory defaults for
routers, dashboards, and devices) - these get left unchanged far
more often than people expect.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("changeme"):
        return ToolResult(
            tool="changeme", target=target, ok=False, raw_output="",
            error=("Changeme is deferred from OPOSITE cloud workers because its upstream "
                   "runtime needs a maintenance and isolation review. Do not test credentials "
                   "unless you own the service or have explicit written permission."),
        )

    try:
        proc = run(["changeme", target], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="changeme", target=target, ok=False, raw_output="",
            error="The default credentials check took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="changeme", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("success" in line.lower() or "found" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No default credentials found.")

    return ToolResult(
        tool="changeme",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
