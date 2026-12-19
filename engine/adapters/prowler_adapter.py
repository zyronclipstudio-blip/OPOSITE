"""Adapter for Prowler - cloud security auditing (AWS/Azure/GCP).

Audits a connected cloud account against security best practices:
public S3 buckets, overly broad IAM permissions, unencrypted
storage, and dozens of other common cloud misconfigurations.

Note: this reads whatever cloud credentials are already configured
on this machine (AWS CLI profile, etc.) - "target" here is a label
for the audit, not a domain to scan.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("prowler"):
        return ToolResult(
            tool="prowler", target=target, ok=False, raw_output="",
            error=("Prowler is local-only in OPOSITE because it needs your own AWS CLI credentials. "
                   "Install it on your computer and configure your AWS profile there; the shared cloud worker will not use personal credentials."),
        )

    try:
        proc = run(["prowler", "aws", "--output-formats", "json-ocsf", "--quiet"], timeout=240)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="prowler", target=target, ok=False, raw_output="",
            error="The cloud audit took longer than 240 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="prowler", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            status = entry.get("status_code", "")
            if status and status.upper() == "FAIL":
                findings.append(entry.get("finding_info", {}).get("title", "Unnamed finding"))
    except (json.JSONDecodeError, AttributeError):
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line and "FAIL" in line.upper():
                findings.append(line)

    if not findings:
        findings.append(
            "No failed checks found, or no cloud credentials were configured on this "
            "machine for Prowler to audit."
        )

    return ToolResult(
        tool="prowler",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings[:50],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
