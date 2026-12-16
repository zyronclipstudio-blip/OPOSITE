"""Adapter for ike-scan - VPN/IPSec endpoint fingerprinting.

Checks a VPN gateway's IKE (IPSec key exchange) service and reports
what it reveals: vendor, supported encryption/hash algorithms, and
whether it accepts weak/legacy configurations - a protocol most
general-purpose scanners don't look at, but VPN gateways are a
common real-world target.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a VPN gateway hostname or IP, not a general domain."""
    if not check_binary("ike-scan"):
        return ToolResult(
            tool="ike-scan", target=target, ok=False, raw_output="",
            error="ike-scan is not installed. Install with: apt install ike-scan "
                  "(or 'brew install ike-scan' on Mac).",
        )

    try:
        proc = run(["ike-scan", target], timeout=30)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="ike-scan", target=target, ok=False, raw_output="",
            error="The VPN gateway check took longer than 30 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="ike-scan", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No IKE/IPSec service detected on this target.")

    return ToolResult(
        tool="ike-scan", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
