"""Adapter for RustScan - very fast port scanner.

A different, extremely fast scanning engine than the existing nmap
and naabu port scans - useful when speed matters more than the depth
of detail nmap provides, especially on a target with a very large
port range to check.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("rustscan"):
        return ToolResult(
            tool="rustscan", target=target, ok=False, raw_output="",
            error="RustScan is not installed. Install from: "
                  "https://github.com/RustScan/RustScan",
        )

    try:
        # RustScan itself finds the open ports first without any ping
        # gate, but then hands them to nmap (everything after "--") for
        # version detection - and that inner nmap call can still skip
        # itself the same way the standalone nmap adapter could, if a
        # ping gets blocked. -Pn keeps that consistent everywhere.
        proc = run(["rustscan", "-a", target, "-b", "500", "--", "-Pn", "-sV"], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="rustscan", target=target, ok=False, raw_output="",
            error="The fast port scan took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if "/tcp" in line or "/udp" in line]
    if not findings:
        findings.append("No open ports found.")

    return ToolResult(
        tool="rustscan", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
