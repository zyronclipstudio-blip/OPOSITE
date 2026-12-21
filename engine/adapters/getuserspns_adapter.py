"""Adapter for Impacket's GetUserSPNs - Kerberoasting audit.

Using credentials the tester already has for an authorized Active
Directory account, requests service tickets for every account that
has a Service Principal Name set, and prints the crackable hash for
each one. This is a credential AUDIT of what an already-authorized
domain account can request - it doesn't crack anything itself or
gain new access on its own; cracking the printed hash is a separate,
explicit step (hash_crack_scan).
"""

import re
import subprocess

from .base import ToolResult, check_binary, run

# Same "user:password@host" convention as secretsdump and the other
# authenticated AD/network tools in OPOSITE.
_TARGET_PATTERN = re.compile(r"^(?P<user>[^:]+):(?P<password>[^@]+)@(?P<host>\S+)$")


def scan(target: str) -> ToolResult:
    if not check_binary("GetUserSPNs.py"):
        return ToolResult(
            tool="GetUserSPNs", target=target, ok=False, raw_output="",
            error="GetUserSPNs is local-only. Use a local OPOSITE installation with an authorized domain account; hosted mode does not accept embedded credentials.",
        )

    m = _TARGET_PATTERN.match(target)
    if not m:
        return ToolResult(
            tool="GetUserSPNs", target=target, ok=False, raw_output="",
            error="This needs an authorized domain account to log in with. Give it as "
                  "'username:password@domain', for example "
                  "'auditor:Secret123@corp.local'.",
        )

    user, password, domain = m.group("user"), m.group("password"), m.group("host")

    try:
        proc = run(
            ["GetUserSPNs.py", f"{domain}/{user}:{password}", "-request"],
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="GetUserSPNs", target=target, ok=False, raw_output="",
            error="The Kerberoasting check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="GetUserSPNs", target=target, ok=False, raw_output="", error=str(e))

    # GetUserSPNs prints crackable Kerberos ticket hashes starting with
    # "$krb5tgs$" - that's the real, verifiable signal to pull out.
    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith("$krb5tgs$")
    ]
    if not findings:
        findings.append("No SPN accounts found to request tickets for, or the domain did not respond.")

    return ToolResult(
        tool="GetUserSPNs",
        target=domain,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
