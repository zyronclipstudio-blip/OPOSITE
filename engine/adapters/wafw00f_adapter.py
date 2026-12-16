"""Adapter for wafw00f - Web Application Firewall (WAF) detection.

Figures out if a site is sitting behind a WAF (like Cloudflare,
Akamai, Imperva) and which one - useful to know before running any
active tests, since a WAF changes what you'll actually see happen.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("wafw00f"):
        return ToolResult(
            tool="wafw00f", target=target, ok=False, raw_output="",
            error="wafw00f is not installed. Install with: pip install wafw00f",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["wafw00f", base_url], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="wafw00f", target=target, ok=False, raw_output="",
            error="The WAF detection check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="wafw00f", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("is behind" in line.lower() or "detected" in line.lower() or "no waf" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No clear WAF signature detected.")

    return ToolResult(
        tool="wafw00f",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
