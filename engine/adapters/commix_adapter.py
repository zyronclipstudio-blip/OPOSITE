"""Adapter for commix - command injection testing.

Tests whether a target's input can be used to run operating-system
commands on the server behind it. This is an ACTIVE, intrusive test
- Guardian always requires confirmation and scope authorization.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("commix"):
        return ToolResult(
            tool="commix", target=target, ok=False, raw_output="",
            error="commix is not installed. Install with: pip install commix",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["commix", "--url", base_url, "--batch"], timeout=150)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="commix", target=target, ok=False, raw_output="",
            error="The command injection test took longer than 150 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="commix", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    vulnerable = False
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        lowered = line.lower()
        if "vulnerable" in lowered or "injection point" in lowered or "payload:" in lowered:
            vulnerable = True
            findings.append(line)

    if not vulnerable:
        findings.append("No command injection found with default settings.")

    return ToolResult(
        tool="commix",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
