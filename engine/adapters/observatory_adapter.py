"""Adapter for Mozilla Observatory - web security configuration grade.

Gets Mozilla's A-F security grade for a site's HTTP security
configuration (CSP, cookie flags, HSTS, and similar) - a well-known
authoritative reference, distinct from the raw header listing of the
existing headers check.
"""

import json
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("observatory"):
        return ToolResult(
            tool="observatory", target=target, ok=False, raw_output="",
            error="Mozilla Observatory CLI is not installed. Install with: "
                  "npm install -g @mdn/mdn-http-observatory",
        )

    try:
        proc = run(["observatory", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="observatory", target=target, ok=False, raw_output="",
            error="The security grade check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="observatory", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        # Current MDN CLI nests grade/score under "scan"; retain support
        # for older flat responses so stored worker images remain compatible.
        scan = data.get("scan", data)
        grade = scan.get("grade", "unknown")
        score = scan.get("score", "?")
        findings.append(f"Grade: {grade} (score: {score})")
        for test_name, test_data in data.get("tests", {}).items():
            if isinstance(test_data, dict) and not test_data.get("pass", True):
                findings.append(f"Failed: {test_name}")
    except Exception:
        findings = ["Scan completed, but the output could not be parsed automatically."]

    if not findings:
        findings.append("Could not read a grade from the Observatory result.")

    return ToolResult(
        tool="observatory", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
