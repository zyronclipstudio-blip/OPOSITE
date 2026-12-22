"""Adapter for dnsrecon - DNS reconnaissance.

Pulls DNS records (A, MX, TXT, NS, etc.) for a domain and checks for
common DNS misconfigurations like zone transfer being left open.
"""

import ipaddress
import json
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("dnsrecon"):
        return ToolResult(
            tool="dnsrecon", target=target, ok=False, raw_output="",
            error="dnsrecon is not installed. Install with: pip install dnsrecon",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"type", "name_server", "tcp", "lifetime", "threads"}:
        return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="Unsupported DNSRecon options were supplied.")
    scan_type = options.get("type", "std")
    name_server = options.get("name_server")
    tcp = options.get("tcp", False)
    lifetime = options.get("lifetime")
    threads = options.get("threads")
    if not isinstance(scan_type, str) or scan_type not in {"std", "srv", "crt"}:
        return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="Choose a DNSRecon scan type from standard records, SRV records, or certificate-transparency discovery.")
    if name_server is not None:
        if not isinstance(name_server, str):
            return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="DNS server must be an IPv4 or IPv6 address.")
        try:
            ipaddress.ip_address(name_server)
        except ValueError:
            return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="DNS server must be a valid IPv4 or IPv6 address.")
    if not isinstance(tcp, bool):
        return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="DNS-over-TCP option must be true or false.")
    if lifetime is not None and (isinstance(lifetime, bool) or not isinstance(lifetime, int) or not 1 <= lifetime <= 5):
        return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="DNS query lifetime must be between 1 and 5 seconds.")
    if threads is not None and (isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 3):
        return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error="DNSRecon concurrency must be between 1 and 3 threads.")

    output_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_path = tmp.name

        try:
            command = ["dnsrecon", "-d", target, "-t", scan_type, "-j", output_path]
            if name_server is not None:
                command.extend(["-n", name_server])
            if tcp:
                command.append("--tcp")
            if lifetime is not None:
                command.extend(["--lifetime", str(lifetime)])
            if threads is not None:
                command.extend(["--threads", str(threads)])
            timeout = 90 if scan_type == "std" else 120
            proc = run(command, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="dnsrecon", target=target, ok=False, raw_output="",
                error="The DNSRecon check exceeded its configured time limit and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="dnsrecon", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        try:
            with open(output_path) as f:
                data = json.load(f)
                for entry in data:
                    if isinstance(entry, dict):
                        record_type = entry.get("type", "record")
                        name = entry.get("name", entry.get("domain", ""))
                        value = entry.get("address", entry.get("target", entry.get("data", "")))
                        findings.append(f"{record_type}: {name} -> {value}".strip())
        except (FileNotFoundError, json.JSONDecodeError):
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line:
                    findings.append(line)

        return ToolResult(
            tool="dnsrecon",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        if output_path and os.path.exists(output_path):
            try:
                os.remove(output_path)
            except OSError:
                pass
