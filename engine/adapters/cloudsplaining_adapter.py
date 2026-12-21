"""Adapter for Cloudsplaining - AWS IAM privilege escalation risk scan.

Reads an AWS account's own IAM policies (using whatever AWS
credentials are already configured on this machine) and flags
permissions that could let an account escalate its own privileges or
reach further than intended - a focused complement to Prowler's
broader AWS checks.
"""

import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """
    `target` should be "aws" - this reads whatever AWS credentials are
    already configured on this machine, it doesn't scan a website.
    """
    if target.strip().lower() != "aws":
        return ToolResult(
            tool="cloudsplaining", target=target, ok=False, raw_output="",
            error="This only checks AWS right now - say 'aws' as the target.",
        )

    if not check_binary("cloudsplaining"):
        return ToolResult(
            tool="cloudsplaining", target=target, ok=False, raw_output="",
            error="Cloudsplaining is local-only because it needs your own AWS credentials. It cannot run on OPOSITE hosted workers.",
        )

    output_dir = os.path.join(os.getcwd(), "cloudsplaining-report")

    try:
        proc = run(
            ["cloudsplaining", "download", "--output", output_dir], timeout=90,
        )
        if proc.returncode == 0:
            proc = run(
                ["cloudsplaining", "scan",
                 "--input-file", os.path.join(output_dir, "default.json"),
                 "--output", output_dir],
                timeout=90,
            )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="cloudsplaining", target=target, ok=False, raw_output="",
            error="The IAM risk scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="cloudsplaining", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append(
            "Scan completed. A full HTML report was written to the "
            "cloudsplaining-report folder - open it for the detailed findings."
        )

    return ToolResult(
        tool="cloudsplaining", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
