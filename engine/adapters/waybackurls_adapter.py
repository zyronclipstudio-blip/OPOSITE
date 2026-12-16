"""Adapter for waybackurls - historical URL discovery.

Pulls every URL the Wayback Machine has ever archived for a domain -
old pages, forgotten API endpoints, parameters that may still work
even if nothing links to them anymore.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("waybackurls"):
        return ToolResult(
            tool="waybackurls", target=target, ok=False, raw_output="",
            error=("waybackurls is not installed. Install with: go install -v "
                   "github.com/tomnomnom/waybackurls@latest"),
        )

    try:
        proc = run(["waybackurls", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="waybackurls", target=target, ok=False, raw_output="",
            error="The historical URL search took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="waybackurls", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()][:200]

    return ToolResult(
        tool="waybackurls",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
