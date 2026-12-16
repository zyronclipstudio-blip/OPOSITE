"""Adapter for subzy - subdomain takeover detection.

Checks a domain's subdomains for the classic "dangling DNS" bug:
a subdomain still points to a service (like a deleted Heroku app or
S3 bucket) that someone else can now claim and serve content from.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("subzy"):
        return ToolResult(
            tool="subzy", target=target, ok=False, raw_output="",
            error=("subzy is not installed. Install with: go install -v "
                   "github.com/PentestPad/subzy@latest"),
        )

    try:
        proc = run(["subzy", "run", "--target", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="subzy", target=target, ok=False, raw_output="",
            error="The takeover check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="subzy", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerable" in line.lower() or "[" in line):
            findings.append(line)

    if not findings:
        findings.append("No subdomain takeover candidates found.")

    return ToolResult(
        tool="subzy",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
