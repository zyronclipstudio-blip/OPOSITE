"""OWASP ZAP Full Scan adapter replacing the archived Arachni scanner.

This performs active checks. The parser classifies the intent as intrusive,
so the backend's explicit permission and verified-domain gates run first.
"""

import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("zap-full-scan.py"):
        return ToolResult(
            tool="zap-full-scan", target=target, ok=False, raw_output="",
            error="OWASP ZAP Full Scan is unavailable. Check the dedicated ZAP worker.",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = ["zap-full-scan.py", "-t", url, "-m", "2", "-T", "3", "-s"]

    try:
        proc = run(command, timeout=360)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="zap-full-scan", target=target, ok=False, raw_output="",
            error="The ZAP active scan exceeded its six-minute limit and was stopped.",
        )
    except Exception as exc:
        return ToolResult(tool="zap-full-scan", target=target, ok=False, raw_output="", error=str(exc))

    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    findings = [
        line for line in lines
        if any(token in line.upper() for token in ("WARN", "FAIL", "ALERT", "RISK", "ISSUE"))
    ]
    if not findings:
        findings = lines[-30:] or ["ZAP completed without console findings."]

    # ZAP uses exit codes 1 and 2 to report FAIL/WARN alerts. Those mean
    # the scan completed and found issues, not that the tool itself failed.
    completed = proc.returncode in (0, 1, 2)
    error = "" if completed else (
        proc.stderr.strip() or f"ZAP exited with code {proc.returncode}."
    )
    return ToolResult(
        tool="zap-full-scan",
        target=target,
        ok=completed,
        raw_output=proc.stdout,
        findings=findings,
        error=error,
    )
