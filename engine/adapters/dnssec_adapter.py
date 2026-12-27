"""Adapter for DNSSEC checking (via dig - a standard, real DNS tool).

Checks whether a domain has DNSSEC set up - the mechanism that lets a
resolver verify DNS answers haven't been tampered with. A domain
without it is vulnerable to DNS spoofing/cache poisoning in a way
DNSSEC specifically prevents; this just reports whether the
protection is in place, not full validation of the chain.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("dig"):
        return ToolResult(
            tool="dig-dnssec", target=target, ok=False, raw_output="",
            error="'dig' is not installed. Install with: apt install dnsutils "
                  "(or 'brew install bind' on Mac).",
        )

    try:
        proc = run(["dig", "+dnssec", "+short", target, "DNSKEY"], timeout=20)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="dig-dnssec", target=target, ok=False, raw_output="",
            error="The DNSSEC check took longer than 20 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="dig-dnssec", target=target, ok=False, raw_output="", error=str(e))

    if proc.returncode != 0:
        detail = (proc.stderr or "").strip() or f"'dig' exited with status {proc.returncode}."
        return ToolResult(
            tool="dig-dnssec", target=target, ok=False,
            raw_output=proc.stdout, error=detail,
        )

    has_dnskey = bool(proc.stdout.strip())
    findings = (
        [f"{target} has DNSSEC records (DNSKEY) published."]
        if has_dnskey
        else [f"{target} has no DNSSEC records - DNS answers for this domain "
              f"aren't cryptographically verifiable."]
    )

    return ToolResult(
        tool="dig-dnssec", target=target, ok=True,
        raw_output=proc.stdout, findings=findings,
    )
