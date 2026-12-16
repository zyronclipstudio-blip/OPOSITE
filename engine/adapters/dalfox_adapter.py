"""Adapter for dalfox - XSS (cross-site scripting) testing.

Tests a page's inputs to see if attacker-controlled script can get
reflected back and run in a visitor's browser. This is an ACTIVE
test - Guardian always requires confirmation and scope authorization.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("dalfox"):
        return ToolResult(
            tool="dalfox", target=target, ok=False, raw_output="",
            error=("dalfox is not installed. Install with: go install -v "
                   "github.com/hahwul/dalfox/v2@latest"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["dalfox", "url", base_url, "--silence"], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="dalfox", target=target, ok=False, raw_output="",
            error="The XSS test took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="dalfox", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("POC" in line or "[V]" in line or "vuln" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No reflected XSS found with default settings.")

    return ToolResult(
        tool="dalfox",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
