"""Adapter for OWASP ZAP (baseline scan).

Runs ZAP's baseline scan: spiders a site and passively checks
everything it finds against ZAP's full vulnerability rule set - a
broader, more thorough pass than a single templated scanner.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("zap-baseline.py"):
        return ToolResult(
            tool="zap", target=target, ok=False, raw_output="",
            error=("OWASP ZAP is not installed. Install from: "
                   "https://www.zaproxy.org/download/"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["zap-baseline.py", "-t", base_url, "-j"], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="zap", target=target, ok=False, raw_output="",
            error="The ZAP baseline scan took longer than 180 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="zap", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("WARN" in line or "FAIL" in line):
            findings.append(line)

    if not findings:
        findings.append("No issues flagged by ZAP's baseline rule set.")

    completed = proc.returncode in (0, 1, 2)
    error = "" if completed else (
        proc.stderr.strip() or proc.stdout.strip()[-500:]
        or f"ZAP Baseline exited with code {proc.returncode}."
    )
    return ToolResult(
        tool="zap",
        target=target,
        ok=completed,
        raw_output=proc.stdout,
        findings=findings,
        error=error,
    )
