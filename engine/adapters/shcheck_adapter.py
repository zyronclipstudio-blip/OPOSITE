"""Adapter for shcheck - HTTP security headers check.

Checks whether a site sends the security headers it should
(Content-Security-Policy, HSTS, X-Frame-Options, and others) and
flags the ones that are missing.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("shcheck", "shcheck.py"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="shcheck", target=target, ok=False, raw_output="",
            error="shcheck is not installed. Install from: https://github.com/santoru/shcheck",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run([binary, base_url], timeout=30)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="shcheck", target=target, ok=False, raw_output="",
            error="The security headers check took longer than 30 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="shcheck", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="shcheck",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
