"""Adapter for dnsx (ProjectDiscovery) - fast, flexible DNS record lookup.

Queries a domain's DNS records (A, AAAA, CNAME, MX, TXT, NS) and flags
wildcard DNS - useful for confirming what a domain actually resolves
to and for spotting records that are easy to miss by hand.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("dnsx"):
        return ToolResult(
            tool="dnsx", target=target, ok=False, raw_output="",
            error=("dnsx is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"record_types", "rate_limit"}:
        return ToolResult(tool="dnsx", target=target, ok=False, raw_output="", error="Unsupported dnsx options were supplied.")
    allowed_types = {
        "a": "-a", "aaaa": "-aaaa", "cname": "-cname", "mx": "-mx",
        "txt": "-txt", "ns": "-ns", "srv": "-srv", "ptr": "-ptr",
        "soa": "-soa", "caa": "-caa",
    }
    record_types = options.get("record_types", ["a", "aaaa", "cname", "mx", "txt", "ns"])
    rate_limit = options.get("rate_limit")
    if (
        not isinstance(record_types, list) or not record_types
        or any(not isinstance(item, str) or item not in allowed_types for item in record_types)
        or len(record_types) != len(set(record_types))
    ):
        return ToolResult(tool="dnsx", target=target, ok=False, raw_output="", error="Choose DNS record types from A, AAAA, CNAME, MX, TXT, NS, SRV, PTR, SOA, or CAA.")
    if rate_limit is not None and (isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= 100):
        return ToolResult(tool="dnsx", target=target, ok=False, raw_output="", error="DNS query rate must be between 1 and 100 queries per second.")

    command = ["dnsx"]
    command.extend(allowed_types[item] for item in record_types)
    command.extend(["-resp", "-silent"])
    if rate_limit is not None:
        command.extend(["-rl", str(rate_limit)])

    try:
        # Feed the single target on stdin. This is dnsx's documented
        # single-input path and avoids requiring an input wordlist.
        proc = run(
            command,
            timeout=60 if rate_limit and rate_limit <= 10 else 30,
            input_text=f"{target}\n",
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="dnsx", target=target, ok=False, raw_output="",
            error="The DNS record lookup took longer than 30 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="dnsx", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append(f"No DNS records resolved for {target}.")

    return ToolResult(
        tool="dnsx",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
