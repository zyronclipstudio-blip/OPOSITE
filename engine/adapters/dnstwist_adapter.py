"""Adapter for dnstwist - typosquatting/phishing domain detection.

Generates likely typo, homograph, and lookalike variations of a
domain and checks which ones are actually registered - the same
technique attackers use to set up phishing domains, run defensively.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("dnstwist"):
        return ToolResult(
            tool="dnstwist", target=target, ok=False, raw_output="",
            error="dnstwist is not installed. Install with: pip install dnstwist",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"whois"}:
        return ToolResult(tool="dnstwist", target=target, ok=False, raw_output="", error="Unsupported dnstwist options were supplied.")
    whois = options.get("whois", False)
    if not isinstance(whois, bool):
        return ToolResult(tool="dnstwist", target=target, ok=False, raw_output="", error="WHOIS option must be true or false.")

    command = ["dnstwist", "--format", "json", "--registered"]
    if whois:
        command.append("--whois")
    command.append(target)
    try:
        proc = run(command, timeout=180 if whois else 90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="dnstwist", target=target, ok=False, raw_output="",
            error="The typosquatting check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="dnstwist", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for entry in data:
            domain = entry.get("domain", "")
            fuzzer = entry.get("fuzzer", "")
            details = []
            if entry.get("whois_registrar"):
                details.append(f"registrar: {entry['whois_registrar']}")
            if entry.get("whois_created"):
                details.append(f"created: {entry['whois_created']}")
            suffix = f" | {', '.join(details)}" if details else ""
            findings.append(f"{domain} ({fuzzer}){suffix}")
    except (json.JSONDecodeError, TypeError):
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line:
                findings.append(line)

    if not findings:
        findings.append("No registered lookalike domains found.")

    return ToolResult(
        tool="dnstwist",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
