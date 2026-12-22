"""Adapter for httpx - live host probing.

Checks whether a host is actually serving HTTP/HTTPS and pulls back
basics: status code, page title, server header, redirect chain.
Often the step right after a subdomain scan, to see what's alive.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("httpx"):
        return ToolResult(
            tool="httpx", target=target, ok=False, raw_output="",
            error=("httpx is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
        )

    options = options or {}
    if not isinstance(options, dict) or set(options) - {"probes"}:
        return ToolResult(tool="httpx", target=target, ok=False, raw_output="", error="Unsupported httpx options were supplied.")
    probes = options.get("probes", [])
    allowed_probes = {
        "content_length": "-content-length",
        "content_type": "-content-type",
        "response_time": "-response-time",
        "redirect_location": "-location",
    }
    if not isinstance(probes, list) or any(probe not in allowed_probes for probe in probes) or len(probes) != len(set(probes)):
        return ToolResult(tool="httpx", target=target, ok=False, raw_output="", error="Choose additional httpx probes from content length, content type, response time, or redirect location.")

    command = ["httpx", "-u", target, "-silent", "-status-code", "-title", "-tech-detect"]
    command.extend(allowed_probes[probe] for probe in probes)
    try:
        proc = run(command, timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="httpx", target=target, ok=False, raw_output="",
            error="The live host probe took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="httpx", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="httpx",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
