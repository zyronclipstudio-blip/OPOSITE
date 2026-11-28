"""Adapter for nmap - port/service scanning."""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("nmap"):
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output="",
            error="nmap is not installed. Install it with: sudo apt install nmap",
        )

    # Default scan favors speed over depth: fewer ports, no slow version
    # probing by default. A real scan against a live internet host can
    # legitimately take a long time with -sV across many ports, especially
    # on filtered/rate-limited targets - this keeps the common case fast
    # and honest rather than silently timing out.
    try:
        proc = run(["nmap", "-T4", "--top-ports", "20", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output="",
            error=(
                "The scan took longer than 90 seconds and was stopped. This "
                "can happen on targets that filter or rate-limit scan "
                "traffic. Try again, or scan a smaller, known-reachable "
                "target first to confirm things are working."
            ),
        )
    except Exception as e:
        return ToolResult(tool="nmap", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if "/tcp" in line or "/udp" in line:
            findings.append(line)

    return ToolResult(
        tool="nmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=proc.stderr if proc.returncode != 0 else "",
    )
