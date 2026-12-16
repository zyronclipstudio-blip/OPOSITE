"""Adapter for jwt_tool - JWT (JSON Web Token) security testing.

Checks a JSON Web Token for common weaknesses: weak signing secrets,
algorithm confusion ("none" algorithm bypass), and other classic
JWT implementation mistakes.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("jwt_tool", "jwt_tool.py"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="jwt_tool", target=target, ok=False, raw_output="",
            error="jwt_tool is not installed. Install from: https://github.com/ticarpi/jwt_tool",
        )

    # target here is expected to be the JWT string itself, not a domain
    try:
        proc = run([binary, target, "-M", "at"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="jwt_tool", target=target, ok=False, raw_output="",
            error="The JWT check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="jwt_tool", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerab" in line.lower() or "weak" in line.lower() or "alg" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No obvious JWT weaknesses found with the standard checks.")

    return ToolResult(
        tool="jwt_tool",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
