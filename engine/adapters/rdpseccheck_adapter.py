"""Adapter for rdp-sec-check - RDP server configuration check.

Checks a Windows Remote Desktop (RDP) server's security settings:
whether Network Level Authentication is required, which encryption
level is in use, and whether weak/legacy configurations are accepted -
a protocol most general-purpose scanners don't look at, but RDP
exposure is a very common real-world finding.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("rdp-sec-check.pl") and not check_binary("rdp-sec-check"):
        return ToolResult(
            tool="rdp-sec-check", target=target, ok=False, raw_output="",
            error="rdp-sec-check is not installed. Install from: "
                  "https://github.com/portcullislabs/rdp-sec-check",
        )

    binary = "rdp-sec-check" if check_binary("rdp-sec-check") else "rdp-sec-check.pl"

    try:
        proc = run([binary, target], timeout=30)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="rdp-sec-check", target=target, ok=False, raw_output="",
            error="The RDP configuration check took longer than 30 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="rdp-sec-check", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No RDP service detected, or no configuration details could be read.")

    return ToolResult(
        tool="rdp-sec-check", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
