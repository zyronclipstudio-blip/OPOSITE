"""Adapter for Arachni - DOM-aware active web app scanner.

Like the full web app scan, but with real browser/JavaScript
awareness - follows JS-driven navigation and tests dynamically
rendered pages the way a real browser would, catching issues a
non-JS-aware crawler misses on modern single-page apps.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("arachni"):
        return ToolResult(
            tool="arachni", target=target, ok=False, raw_output="",
            error="Arachni is not installed. Install from: "
                  "https://github.com/Arachni/arachni (binary release)",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["arachni", url], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="arachni", target=target, ok=False, raw_output="",
            error="The DOM-aware scan took longer than 3 minutes and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="arachni", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith("-") or "issue" in line.lower()
    ]
    if not findings:
        findings.append("No issues flagged across the tested pages.")

    return ToolResult(
        tool="arachni", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
