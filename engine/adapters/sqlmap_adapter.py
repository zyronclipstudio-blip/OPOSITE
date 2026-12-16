"""Adapter for sqlmap - SQL injection testing.

Tests whether a target's input (URL parameters, forms) can be used
to talk directly to its database in ways it shouldn't. This is an
ACTIVE, intrusive test - Guardian always requires confirmation and
scope authorization before it runs.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("sqlmap"):
        return ToolResult(
            tool="sqlmap", target=target, ok=False, raw_output="",
            error="sqlmap is not installed. Install with: pip install sqlmap",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(
            ["sqlmap", "-u", base_url, "--batch", "--level=1", "--risk=1",
             "--random-agent"],
            timeout=150,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="sqlmap", target=target, ok=False, raw_output="",
            error="The SQL injection test took longer than 150 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="sqlmap", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    vulnerable = False
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        lowered = line.lower()
        if "is vulnerable" in lowered or "parameter" in lowered and "injectable" in lowered:
            vulnerable = True
            findings.append(line)
        elif "type:" in lowered or "title:" in lowered or "payload:" in lowered:
            findings.append(line)

    if not vulnerable and not findings:
        findings.append("No SQL injection found with these settings (level=1, risk=1).")

    return ToolResult(
        tool="sqlmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
