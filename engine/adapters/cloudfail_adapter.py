"""Adapter for CloudFail - origin IP discovery behind a CDN.

Tries to find a site's real server IP address even when it's
hidden behind Cloudflare or a similar CDN - often through old DNS
records or misconfigured subdomains that still point directly at it.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("cloudfail"):
        return ToolResult(
            tool="cloudfail", target=target, ok=False, raw_output="",
            error="CloudFail is not installed. Install from: https://github.com/m0rtem/CloudFail",
        )

    try:
        proc = run(["cloudfail", "-t", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="cloudfail", target=target, ok=False, raw_output="",
            error="The origin IP check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="cloudfail", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("found" in line.lower() or "ip" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No origin IP candidates found behind the CDN.")

    return ToolResult(
        tool="cloudfail",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
