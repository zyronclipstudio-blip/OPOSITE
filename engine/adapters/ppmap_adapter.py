"""Adapter for ppmap - prototype pollution scanner.

Checks a web page for client-side JavaScript prototype pollution - a
real, increasingly common vulnerability class that most other
scanners in OPOSITE don't look for at all, since it's specific to how
JS objects are merged rather than a classic injection point.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("ppmap"):
        return ToolResult(
            tool="ppmap", target=target, ok=False, raw_output="",
            error=("ppmap is not installed. Install from: "
                   "https://github.com/kleiton0x7e/ppmap"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["ppmap", "-u", base_url], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="ppmap", target=target, ok=False, raw_output="",
            error="The prototype pollution check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="ppmap", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip() and "vulnerable" in line.lower()
    ]
    if not findings:
        findings.append(f"No client-side prototype pollution found on {target}.")

    return ToolResult(
        tool="ppmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=proc.stderr if proc.returncode != 0 else "",
    )
