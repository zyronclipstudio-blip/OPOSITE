"""Adapter for sslscan - quick SSL/TLS cipher and certificate check.

A faster, lighter alternative to testssl.sh - good for a quick look
at supported ciphers and certificate details when a full audit isn't
needed.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("sslscan"):
        return ToolResult(
            tool="sslscan", target=target, ok=False, raw_output="",
            error="sslscan is not installed. Install with: sudo apt install sslscan",
        )

    options = {} if options is None else options
    allowed_flags = {
        "full_certificate_chain": "--show-certificates",
        "show_rejected_ciphers": "--failed",
        "iana_cipher_names": "--iana-names",
        "force_ipv6": "--ipv6",
        "show_client_cas": "--show-client-cas",
        "cipher_details": "--cipher-details",
        "rdp": "--rdp",
    }
    if (
        not isinstance(options, dict)
        or set(options) - set(allowed_flags)
        or any(not isinstance(value, bool) for value in options.values())
    ):
        return ToolResult(tool="sslscan", target=target, ok=False, raw_output="", error="Choose supported SSLScan display/connection options only.")

    command = ["sslscan", "--no-colour"]
    command.extend(flag for key, flag in allowed_flags.items() if options.get(key))
    command.append(target)
    try:
        proc = run(command, timeout=90 if options.get("full_certificate_chain") or options.get("show_rejected_ciphers") else 60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="sslscan", target=target, ok=False, raw_output="",
            error="The SSLScan check exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="sslscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("accepted" in line.lower() or "expir" in line.lower() or "subject:" in line.lower()):
            findings.append(line)

    return ToolResult(
        tool="sslscan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
