"""Adapter for dnstwist - typosquatting/phishing domain detection.

Generates likely typo, homograph, and lookalike variations of a
domain and checks which ones are actually registered - the same
technique attackers use to set up phishing domains, run defensively.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("dnstwist"):
        return ToolResult(
            tool="dnstwist", target=target, ok=False, raw_output="",
            error="dnstwist is not installed. Install with: pip install dnstwist",
        )

    try:
        proc = run(["dnstwist", "--format", "json", "--registered", target], timeout=90)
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
            findings.append(f"{domain} ({fuzzer})")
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
