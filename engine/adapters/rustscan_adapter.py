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
        proc = run(["rustscan", "-a", target, "--", "-sV"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="rustscan", target=target, ok=False, raw_output="",
            error="The fast port scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if "/tcp" in line or "/udp" in line]
    if not findings:
        findings.append("No open ports found.")

    return ToolResult(
        tool="rustscan", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=proc.stderr if proc.returncode != 0 else "",
    )
