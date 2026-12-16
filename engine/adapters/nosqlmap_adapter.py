"""Adapter for NoSQLMap - NoSQL injection testing.

Like sqlmap, but for NoSQL databases (MongoDB and similar) - tests
whether a target's input can manipulate NoSQL queries in ways it
shouldn't. This is an ACTIVE, intrusive test - Guardian always
requires confirmation and scope authorization.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("nosqlmap"):
        return ToolResult(
            tool="nosqlmap", target=target, ok=False, raw_output="",
            error="NoSQLMap is not installed. Install from: https://github.com/codingo/NoSQLMap",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["nosqlmap", "-u", base_url], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="nosqlmap", target=target, ok=False, raw_output="",
            error="The NoSQL injection test took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="nosqlmap", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerab" in line.lower() or "injection" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No NoSQL injection found with default settings.")

    return ToolResult(
        tool="nosqlmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
