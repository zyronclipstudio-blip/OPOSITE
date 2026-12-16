"""Adapter for ssllabs-scan - Qualys SSL Labs grade lookup.

Gets the widely-recognized A-F SSL Labs grade for a site's TLS
configuration - the same grading system used industry-wide as a quick,
authoritative reference point, distinct from the detailed cipher-level
output of the existing TLS scans.
"""

import json
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("ssllabs-scan"):
        return ToolResult(
            tool="ssllabs-scan", target=target, ok=False, raw_output="",
            error="ssllabs-scan is not installed. Install from: "
                  "https://github.com/ssllabs/ssllabs-scan",
        )

    try:
        proc = run(["ssllabs-scan", "-usecache=true", "-quiet", target], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="ssllabs-scan", target=target, ok=False, raw_output="",
            error="The SSL Labs grading can take a few minutes on a first-time "
                  "scan and this one took longer than 3 minutes - try again, "
                  "SSL Labs caches results for a while after the first run.",
        )
    except Exception as e:
        return ToolResult(tool="ssllabs-scan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for host_result in data:
            host = host_result.get("host", target)
            for endpoint in host_result.get("endpoints", []):
                ip = endpoint.get("ipAddress", "")
                grade = endpoint.get("grade", "unknown")
                findings.append(f"{host} ({ip}): grade {grade}")
    except Exception:
        findings = [line.strip() for line in proc.stdout.splitlines() if "grade" in line.lower()]

    if not findings:
        findings.append("Could not read a grade from the SSL Labs result.")

    return ToolResult(
        tool="ssllabs-scan", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
