"""Adapter for droopescan - Drupal (and other CMS) security scanning.

Like wpscan/joomscan but for Drupal: checks for outdated core and
module versions with known vulnerabilities.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("droopescan"):
        return ToolResult(
            tool="droopescan", target=target, ok=False, raw_output="",
            error="droopescan is not installed. Install with: pip install droopescan",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["droopescan", "scan", "drupal", "-u", base_url], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="droopescan", target=target, ok=False, raw_output="",
            error="The Drupal scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="droopescan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("version" in line.lower() or "plugin" in line.lower() or "theme" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No Drupal-specific issues found, or target isn't running Drupal.")

    return ToolResult(
        tool="droopescan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
