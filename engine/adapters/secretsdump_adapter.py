"""Adapter for Impacket's secretsdump - credential auditing.

Using credentials the tester already has for an authorized Windows
machine, reads what secrets that account can access - local password
hashes, cached domain credentials. This is a credential AUDIT: it
shows a client what an already-compromised or already-authorized
account could see, it doesn't gain access on its own.
"""

import re
import subprocess

from .base import ToolResult, check_binary, run

# Expected target format: "user:password@host", same convention as
# ldapdomaindump and the other authenticated AD/network tools.
_TARGET_PATTERN = re.compile(r"^(?P<user>[^:]+):(?P<password>[^@]+)@(?P<host>\S+)$")


def scan(target: str) -> ToolResult:
    if not check_binary("secretsdump.py"):
        return ToolResult(
            tool="secretsdump", target=target, ok=False, raw_output="",
            error="Impacket secretsdump is local-only. Use a local OPOSITE installation with an authorized account; hosted mode does not accept embedded credentials.",
        )

    m = _TARGET_PATTERN.match(target)
    if not m:
        return ToolResult(
            tool="secretsdump", target=target, ok=False, raw_output="",
            error="This needs an authorized account to log in with. Give it as "
                  "'username:password@host', for example "
                  "'auditor:Secret123@192.168.1.10'.",
        )

    user, password, host = m.group("user"), m.group("password"), m.group("host")

    try:
        proc = run(
            ["secretsdump.py", f"{user}:{password}@{host}"],
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="secretsdump", target=target, ok=False, raw_output="",
            error="The credential audit took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="secretsdump", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip() and ":::" in line  # secretsdump's hash-line format
    ]
    if not findings:
        findings.append("No secrets could be read with this account, or the host did not respond.")

    return ToolResult(
        tool="secretsdump",
        target=host,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
