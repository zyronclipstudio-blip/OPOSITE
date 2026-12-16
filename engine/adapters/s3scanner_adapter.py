"""Adapter for S3Scanner - cloud storage bucket scanning.

Checks whether a cloud storage bucket (S3, and similar) tied to a
name or domain exists, and whether it's publicly readable or
writable when it shouldn't be.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("s3scanner"):
        return ToolResult(
            tool="s3scanner", target=target, ok=False, raw_output="",
            error="s3scanner is not installed. Install from: https://github.com/sa7mon/S3Scanner",
        )

    try:
        proc = run(["s3scanner", "scan", "--bucket", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="s3scanner", target=target, ok=False, raw_output="",
            error="The bucket scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="s3scanner", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No matching bucket found, or it's not publicly accessible.")

    return ToolResult(
        tool="s3scanner",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
