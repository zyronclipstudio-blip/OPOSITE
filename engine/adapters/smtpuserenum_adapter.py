"""Adapter for smtp-user-enum - mail server user enumeration.

Checks a mail server to see which usernames/email addresses it will
confirm as existing (many mail servers reveal this through their SMTP
VRFY/EXPN/RCPT commands) - useful for mapping how much a company's
mail server leaks about valid accounts to anyone who asks.
"""

import subprocess
from .base import ToolResult, check_binary, run

_COMMON_USERS = [
    "admin", "administrator", "root", "info", "support", "sales",
    "contact", "webmaster", "postmaster", "test",
]


def scan(target: str) -> ToolResult:
    """`target` is a mail server hostname or IP, not a general domain."""
    if not check_binary("smtp-user-enum"):
        return ToolResult(
            tool="smtp-user-enum", target=target, ok=False, raw_output="",
            error="smtp-user-enum is not installed. Install with: "
                  "pip install smtp-user-enum (or apt install smtp-user-enum)",
        )

    import tempfile
    import os

    user_file = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(_COMMON_USERS))
            user_file = f.name

        try:
            proc = run(
                ["smtp-user-enum", "-M", "VRFY", "-U", user_file, "-t", target],
                timeout=45,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="smtp-user-enum", target=target, ok=False, raw_output="",
                error="The mail server check took longer than 45 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="smtp-user-enum", target=target, ok=False, raw_output="", error=str(e))
    finally:
        if user_file and os.path.exists(user_file):
            try:
                os.remove(user_file)
            except OSError:
                pass

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if "exists" in line.lower()
    ]
    if not findings:
        findings.append("No usernames were confirmed as existing by this mail server.")

    return ToolResult(
        tool="smtp-user-enum", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
