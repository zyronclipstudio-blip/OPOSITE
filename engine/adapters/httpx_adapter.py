"""Adapter for httpx - live host probing.

Checks whether a host is actually serving HTTP/HTTPS and pulls back
basics: status code, page title, server header, redirect chain.
Often the step right after a subdomain scan, to see what's alive.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("httpx"):
        return ToolResult(
            tool="httpx", target=target, ok=False, raw_output="",
            error=("httpx is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
        )

    try:
        proc = run(
            ["httpx", "-u", target, "-silent", "-status-code", "-title", "-tech-detect"],
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="httpx", target=target, ok=False, raw_output="",
            error="The live host probe took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="httpx", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="httpx",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
