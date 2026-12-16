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
                   "https://github.com/kleiton0x00/ppmap"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        # ppmap takes its target piped in on stdin (echo url | ppmap),
        # not as a command-line flag. It also needs Chromium installed
        # on this machine to drive a headless browser - if that's
        # missing, ppmap itself will report that, not OPOSITE.
        proc = run(["ppmap"], timeout=60, input_text=base_url + "\n")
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
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
