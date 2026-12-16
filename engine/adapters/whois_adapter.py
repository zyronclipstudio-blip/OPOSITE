"""Adapter for whois - domain registration lookup.

Reads a domain's public registration record: who it's registered to
(when not privacy-protected), which registrar, when it was created
and when it expires. Useful for verifying a domain is genuinely owned
by the organization you're testing for, and for catching a domain
that's about to expire (a real, common takeover risk).
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("whois"):
        return ToolResult(
            tool="whois", target=target, ok=False, raw_output="",
            error="whois is not installed. Install with: apt install whois "
                  "(or 'brew install whois' on Mac).",
        )

    try:
        proc = run(["whois", target], timeout=30)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="whois", target=target, ok=False, raw_output="",
            error="The whois lookup took longer than 30 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="whois", target=target, ok=False, raw_output="", error=str(e))

    interesting_fields = (
        "registrar", "creation date", "expiry date", "expiration date",
        "updated date", "name server", "domain status", "registrant",
    )
    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip() and line.strip().lower().startswith(interesting_fields)
    ]
    if not findings:
        findings.append("No registration details could be read for this domain.")

    return ToolResult(
        tool="whois", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
