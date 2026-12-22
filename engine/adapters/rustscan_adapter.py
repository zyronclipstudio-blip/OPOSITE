"""Adapter for RustScan - very fast port scanner.

A different, extremely fast scanning engine than the existing nmap
and naabu port scans - useful when speed matters more than the depth
of detail nmap provides, especially on a target with a very large
port range to check.
"""

import re
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("rustscan"):
        return ToolResult(
            tool="rustscan", target=target, ok=False, raw_output="",
            error="RustScan is not installed. Install from: "
                  "https://github.com/RustScan/RustScan",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"ports", "range", "batch_size", "ports_only"}:
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="Unsupported RustScan options were supplied.")

    ports = options.get("ports")
    port_range = options.get("range")
    batch_size = options.get("batch_size", 500)
    ports_only = options.get("ports_only", False)
    if ports is not None and port_range is not None:
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="Choose explicit ports or a port range, not both.")
    if ports is not None:
        if not isinstance(ports, str) or not re.fullmatch(r"\d{1,5}(?:,\d{1,5})*", ports):
            return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="RustScan ports must be comma-separated numbers between 1 and 65535.")
        values = [int(value) for value in ports.split(",")]
        if any(value < 1 or value > 65535 for value in values) or len(values) != len(set(values)):
            return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="RustScan ports must be unique values between 1 and 65535.")
    if port_range is not None:
        if not isinstance(port_range, str) or not re.fullmatch(r"\d{1,5}-\d{1,5}", port_range):
            return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="RustScan range must look like 80-443.")
        start, end = [int(value) for value in port_range.split("-")]
        if not 1 <= start < end <= 65535 or end - start > 5000:
            return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="RustScan range must be ascending, within 1-65535, and no wider than 5,000 ports.")
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size not in {100, 250, 500}:
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="RustScan batch size must be 100, 250, or 500.")
    if not isinstance(ports_only, bool):
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error="RustScan ports-only mode must be true or false.")

    command = ["rustscan", "-a", target, "-b", str(batch_size)]
    if ports is not None:
        command.extend(["-p", ports])
    elif port_range is not None:
        command.extend(["-r", port_range])
    if ports_only:
        # Greppable mode prints discovered ports directly and does not
        # invoke the secondary Nmap version-detection process.
        command.append("-g")
    else:
        # Keep the inner Nmap ping check disabled for the detailed profile.
        command.extend(["--", "-Pn", "-sV"])

    timeout = 120 if not options or batch_size == 500 else 180
    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="rustscan", target=target, ok=False, raw_output="",
            error="The fast port scan took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="rustscan", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if "/tcp" in line or "/udp" in line or (ports_only and re.search(r"\bopen\b.*:\d+\b", line, re.IGNORECASE))
    ]
    if not findings:
        findings.append("No open ports found.")

    return ToolResult(
        tool="rustscan", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
