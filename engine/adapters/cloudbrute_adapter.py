"""Adapter for CloudBrute - multi-cloud storage discovery.

Given a company or project name, checks for publicly exposed cloud
storage across multiple providers (AWS S3, Azure Blob, Google Cloud
Storage, DigitalOcean Spaces) using common naming patterns - broader
provider coverage than the S3-only bucket scan.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a company/project/keyword to try as a storage name, not a domain."""
    if not check_binary("cloudbrute"):
        return ToolResult(
            tool="cloudbrute", target=target, ok=False, raw_output="",
            error="CloudBrute is not installed. Install from: "
                  "https://github.com/0xsha/CloudBrute",
        )

    try:
        proc = run(["cloudbrute", "-d", target, "-k", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="cloudbrute", target=target, ok=False, raw_output="",
            error="The cloud storage search took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="cloudbrute", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append(f"No exposed cloud storage found matching '{target}' across the checked providers.")

    return ToolResult(
        tool="cloudbrute", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
