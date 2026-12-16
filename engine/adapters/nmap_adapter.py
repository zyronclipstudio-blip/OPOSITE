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
        # -Pn: skip the ping-based "is this host even up" check and scan
        # anyway. Without it, any target that blocks ICMP (common on real
        # websites, firewalls, and cloud hosts) makes nmap report "Host
        # seems down" and skip scanning entirely - exit code 0, zero
        # findings, which looked exactly like a real clean scan instead
        # of a scan that never actually ran.
        proc = run(["nmap", "-T4", "-Pn", "--top-ports", "20", target], timeout=90)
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

    # Belt and suspenders on top of -Pn above: if nmap still couldn't
    # reach the host at all, say so plainly instead of reporting a
    # "clean" scan that never actually happened.
    lowered_output = proc.stdout.lower()
    if "0 hosts up" in lowered_output or "host seems down" in lowered_output:
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output=proc.stdout,
            error=(
                "nmap couldn't reach this target at all (it looked offline "
                "or unreachable from here) - this is not a clean scan, it's "
                "no scan. Double-check the target is right and reachable, "
                "then try again."
            ),
        )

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
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
