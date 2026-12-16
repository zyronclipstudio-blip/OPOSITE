"""Adapter for ssh-audit - SSH server configuration check.

Checks an SSH server's configuration for weak ciphers, outdated key
exchange algorithms, and an outdated SSH version - the SSH equivalent
of the TLS scans, for a protocol those don't cover.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("ssh-audit"):
        return ToolResult(
            tool="ssh-audit", target=target, ok=False, raw_output="",
            error="ssh-audit is not installed. Install with: pip install ssh-audit",
        )

    try:
        proc = run(["ssh-audit", target], timeout=30)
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
