"""Adapter for kiterunner - API endpoint discovery.

Brute-forces likely API routes (things like /api/v1/users or
/internal/debug) using real-world API route wordlists, instead of
generic web wordlists - built specifically for modern API surfaces.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("kr"):
        return ToolResult(
            tool="kiterunner", target=target, ok=False, raw_output="",
            error="kiterunner is not installed. Install from: https://github.com/assetnote/kiterunner",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["kr", "scan", base_url, "-A", "apiroutes-210228"], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="kiterunner", target=target, ok=False, raw_output="",
            error="The API route scan took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="kiterunner", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and (line.startswith(("GET", "POST", "PUT", "DELETE", "PATCH"))):
            findings.append(line)

    return ToolResult(
        tool="kiterunner",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
