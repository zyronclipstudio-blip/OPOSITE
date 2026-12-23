"""Adapter for JoomScan - Joomla-specific security scanning.

Like wpscan but for Joomla: checks for outdated core/component
versions with known vulnerabilities and common Joomla
misconfigurations.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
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

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"enumerate_components", "timeout_seconds"}:
        return ToolResult(tool="joomscan", target=target, ok=False, raw_output="", error="Unsupported JoomScan options were supplied.")
    enumerate_components = options.get("enumerate_components", False)
    timeout_seconds = options.get("timeout_seconds")
    if not isinstance(enumerate_components, bool):
        return ToolResult(tool="joomscan", target=target, ok=False, raw_output="", error="Joomla component enumeration must be true or false.")
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 5 <= timeout_seconds <= 30
    ):
        return ToolResult(tool="joomscan", target=target, ok=False, raw_output="", error="JoomScan request timeout must be between 5 and 30 seconds.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = [binary, "-u", base_url]
    if enumerate_components:
        command.append("--enumerate-components")
    if timeout_seconds is not None:
        command.extend(["--timeout", str(timeout_seconds)])

    try:
        proc = run(command, timeout=120 if enumerate_components else 90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="joomscan", target=target, ok=False, raw_output="",
            error="The Joomla scan exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="joomscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerab" in line.lower() or "version" in line.lower() or "component" in line.lower()):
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
