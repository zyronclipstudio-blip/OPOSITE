"""Adapter for JoomScan - Joomla-specific security scanning.

Like wpscan but for Joomla: checks for outdated core/component
versions with known vulnerabilities and common Joomla
misconfigurations.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("joomscan", "joomscan.pl"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="joomscan", target=target, ok=False, raw_output="",
            error="JoomScan is not installed. Install from: https://github.com/OWASP/joomscan",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run([binary, "-u", base_url], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="joomscan", target=target, ok=False, raw_output="",
            error="The Joomla scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="joomscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerab" in line.lower() or "version" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No Joomla-specific issues found, or target isn't running Joomla.")

    return ToolResult(
        tool="joomscan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
