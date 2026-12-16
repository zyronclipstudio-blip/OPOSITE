"""Adapter for CMSeeK - CMS detection and version fingerprinting.

Identifies which content management system (WordPress, Joomla,
Drupal, and 170+ others) a site is running, plus its version and
any detected vulnerabilities for that version.
"""

import json
import os
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("cmseek") and not check_binary("cmseek.py"):
        return ToolResult(
            tool="cmseek", target=target, ok=False, raw_output="",
            error="CMSeeK is not installed. Install from: https://github.com/Tuhinshubhra/CMSeeK",
        )

    binary = "cmseek" if check_binary("cmseek") else "cmseek.py"
    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run([binary, "-u", base_url, "--batch"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="cmseek", target=target, ok=False, raw_output="",
            error="The CMS detection check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="cmseek", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("cms" in line.lower() or "version" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No CMS detected.")

    return ToolResult(
        tool="cmseek",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
