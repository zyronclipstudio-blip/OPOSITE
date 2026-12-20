"""Adapter for DNSSEC checking (via dig)."""

import subprocess
from urllib.parse import urlparse

from .base import ToolResult, check_binary, run

_TOOL = "dig-dnssec"


def _hostname(target: str) -> str:
    value = target.strip()
    if "://" in value:
        value = urlparse(value).hostname or value
    return value.split("/")[0].split(":")[0].rstrip(".")


def scan(target: str) -> ToolResult:
    host = _hostname(target)
    if not host:
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output="",
                          error="No domain name was given to check.")

    if not check_binary("dig"):
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output="",
                          error="'dig' is not installed. Install with: apt install dnsutils.")

    try:
        proc = run(["dig", "+dnssec", "+time=5", "+tries=2", host, "DNSKEY"], timeout=25)
    except subprocess.TimeoutExpired:
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output="",
                          error="The DNSSEC check took longer than 25 seconds and was stopped.")
    except Exception as e:
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output="", error=str(e))

    output = proc.stdout or ""

    if proc.returncode != 0:
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output=output,
                          error=(proc.stderr.strip() or output.strip()[-300:]
                                 or f"dig exited with code {proc.returncode} and produced no output."))

    status = None
    for line in output.splitlines():
        if "status:" in line:
            status = line.split("status:", 1)[1].split(",")[0].strip()
            break

    if status is None:
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output=output,
                          error="dig returned no DNS response, so DNSSEC status could not be determined.")
    if status == "NXDOMAIN":
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output=output,
                          error=f"{host} does not exist (DNS status NXDOMAIN).")
    if status != "NOERROR":
        return ToolResult(tool=_TOOL, target=target, ok=False, raw_output=output,
                          error=f"DNS lookup for {host} returned status {status}, so the DNSSEC result is inconclusive.")

    dnskeys = [l for l in output.splitlines() if l and not l.startswith(";") and " DNSKEY " in l]
    if dnskeys:
        findings = [f"{host} publishes DNSSEC keys: {len(dnskeys)} DNSKEY record(s) returned (DNS status NOERROR)."]
    else:
        findings = [f"{host} returned a valid DNS answer (status NOERROR) with no DNSKEY records - DNSSEC is not published at this name. If this is a subdomain, check the parent domain."]

    return ToolResult(tool=_TOOL, target=target, ok=True, raw_output=output, findings=findings)
