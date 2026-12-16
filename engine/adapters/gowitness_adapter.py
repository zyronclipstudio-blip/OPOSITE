"""Adapter for gowitness - website screenshotting.

Takes a screenshot of a target so you can see what's actually
there at a glance, instead of reading raw HTML - useful for quickly
scanning a long list of hosts for anything unusual.
"""

import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("gowitness"):
        return ToolResult(
            tool="gowitness", target=target, ok=False, raw_output="",
            error=("gowitness is not installed. Install with: go install -v "
                   "github.com/sensepost/gowitness@latest"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    out_dir = tempfile.mkdtemp(prefix="oposite_gowitness_")

    try:
        proc = run(
            ["gowitness", "single", base_url, "--screenshot-path", out_dir],
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gowitness", target=target, ok=False, raw_output="",
            error="The screenshot took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gowitness", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        for name in os.listdir(out_dir):
            findings.append(f"Screenshot saved: {os.path.join(out_dir, name)}")
    except OSError:
        pass

    if not findings:
        findings.append("No screenshot was produced - the target may not have responded.")

    return ToolResult(
        tool="gowitness",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
