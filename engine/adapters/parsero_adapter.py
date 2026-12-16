"""Adapter for Parsero - robots.txt analysis.

Reads a site's robots.txt and checks each disallowed path to see
which ones are still actually reachable - "don't look here" is
often exactly where something interesting is hidden.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("parsero"):
        return ToolResult(
            tool="parsero", target=target, ok=False, raw_output="",
            error="Parsero is not installed. Install from: https://github.com/behindthefirewalls/Parsero",
        )

    try:
        proc = run(["parsero", "-u", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="parsero", target=target, ok=False, raw_output="",
            error="The robots.txt check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="parsero", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No robots.txt found, or it has nothing disallowed.")

    return ToolResult(
        tool="parsero",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
