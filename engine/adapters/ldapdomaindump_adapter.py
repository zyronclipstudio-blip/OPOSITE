"""Adapter for ldapdomaindump - Active Directory/LDAP enumeration.

Using credentials the tester already has for an authorized network,
dumps the readable parts of a domain's LDAP directory - user accounts,
groups, computers, policies - into a plain report. Read-only: it
doesn't change anything in the directory, it only reads what the
given account can already see.
"""

import re
import subprocess

from .base import ToolResult, check_binary, run

# Expected target format: "user:password@host", matching the same
# credential convention used by the other authenticated AD tools.
_TARGET_PATTERN = re.compile(r"^(?P<user>[^:]+):(?P<password>[^@]+)@(?P<host>\S+)$")


def scan(target: str) -> ToolResult:
    if not check_binary("ldapdomaindump"):
        return ToolResult(
            tool="ldapdomaindump", target=target, ok=False, raw_output="",
            error="LDAP directory dumping is local-only. Use a local OPOSITE installation with an authorized directory account; hosted mode does not accept embedded credentials.",
        )

    m = _TARGET_PATTERN.match(target)
    if not m:
        return ToolResult(
            tool="ldapdomaindump", target=target, ok=False, raw_output="",
            error="This needs an authorized account to log in with. Give it as "
                  "'username:password@host', for example "
                  "'auditor:Secret123@dc.example.com'.",
        )

    user, password, host = m.group("user"), m.group("password"), m.group("host")

    try:
        proc = run(
            ["ldapdomaindump", "-u", user, "-p", password, host],
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="ldapdomaindump", target=target, ok=False, raw_output="",
            error="The directory dump took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="ldapdomaindump", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append(
            "Dump completed. Output files (users, groups, computers, policy) "
            "were written to the current folder."
        )

    return ToolResult(
        tool="ldapdomaindump",
        target=host,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
