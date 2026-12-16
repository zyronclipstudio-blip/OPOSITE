"""Adapter for naabu - fast port scanning.

A much faster alternative to nmap for the initial "what ports are
open" question, trading deep service detection for speed - good as
a quick first pass before a full nmap scan.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("naabu"):
        return ToolResult(
            tool="naabu", target=target, ok=False, raw_output="",
            error=("naabu is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
        )

    try:
        # Same issue nmap had: naabu does its own ping-based "is this host
        # up" check before scanning by default, and silently scans
        # nothing if that's blocked - which looks identical to a real
        # clean scan. -skip-host-discovery scans the ports directly
        # instead of gating on a check that a firewall can just ignore.
        proc = run(
            ["naabu", "-host", target, "-top-ports", "100", "-silent",
             "-skip-host-discovery"],
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="naabu", target=target, ok=False, raw_output="",
            error="The fast port scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="naabu",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
