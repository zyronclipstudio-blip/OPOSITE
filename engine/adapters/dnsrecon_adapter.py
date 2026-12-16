"""Adapter for dnsrecon - DNS reconnaissance.

Pulls DNS records (A, MX, TXT, NS, etc.) for a domain and checks for
common DNS misconfigurations like zone transfer being left open.
"""

import json
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("dnsrecon"):
        return ToolResult(
            tool="dnsrecon", target=target, ok=False, raw_output="",
            error="dnsrecon is not installed. Install with: pip install dnsrecon",
        )

    output_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_path = tmp.name

        try:
            proc = run(
                ["dnsrecon", "-d", target, "-j", output_path],
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="dnsrecon", target=target, ok=False, raw_output="",
                error="The DNS recon check took longer than 90 seconds and was stopped.",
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
