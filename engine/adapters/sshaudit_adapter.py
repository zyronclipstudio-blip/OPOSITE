"""Adapter for ssh-audit - SSH server configuration check.

Checks an SSH server's configuration for weak ciphers, outdated key
exchange algorithms, and an outdated SSH version - the SSH equivalent
of the TLS scans, for a protocol those don't cover.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("ssh-audit"):
        return ToolResult(
            tool="ssh-audit", target=target, ok=False, raw_output="",
            error="ssh-audit is not installed. Install with: pip install ssh-audit",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"level", "port"}:
        return ToolResult(tool="ssh-audit", target=target, ok=False, raw_output="", error="Unsupported ssh-audit options were supplied.")
    level = options.get("level")
    port = options.get("port")
    if level is not None and (not isinstance(level, str) or level not in {"info", "warn", "fail"}):
        return ToolResult(tool="ssh-audit", target=target, ok=False, raw_output="", error="SSH audit level must be info, warn, or fail.")
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535):
        return ToolResult(tool="ssh-audit", target=target, ok=False, raw_output="", error="SSH port must be an integer from 1 to 65535.")

    command = ["ssh-audit"]
    if level is not None:
        command.extend(["--level", level])
    if port is not None:
        command.extend(["--port", str(port)])
    command.append(target)
    try:
        proc = run(command, timeout=30)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="ssh-audit", target=target, ok=False, raw_output="",
            error="The SSH configuration check took longer than 30 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="ssh-audit", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith(("(", "#"))
    ]
    if not findings:
        findings.append("No flagged issues in this SSH server's configuration.")

    return ToolResult(
        tool="ssh-audit", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
