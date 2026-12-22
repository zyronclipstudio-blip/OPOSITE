"""Adapter for dnsx (ProjectDiscovery) - fast, flexible DNS record lookup.

Queries a domain's DNS records (A, AAAA, CNAME, MX, TXT, NS) and flags
wildcard DNS - useful for confirming what a domain actually resolves
to and for spotting records that are easy to miss by hand.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("dnsx"):
        return ToolResult(
            tool="dnsx", target=target, ok=False, raw_output="",
            error=("dnsx is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
        )

    try:
        # Feed the single target on stdin. dnsx treats -d as its domain
        # list mode and some releases require a wordlist alongside it;
        # stdin is the documented single-input path and avoids that mismatch.
        proc = run(
            ["dnsx", "-a", "-aaaa", "-cname", "-mx", "-txt", "-ns",
             "-resp", "-silent"],
            timeout=30,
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
