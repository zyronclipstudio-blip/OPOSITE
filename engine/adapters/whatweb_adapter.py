"""Adapter for whatweb - website technology fingerprinting.

Identifies what a website is built with: CMS, server software,
JavaScript libraries, analytics tools, frameworks, and more - all
from the outside, without touching anything.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("whatweb"):
        return ToolResult(
            tool="whatweb", target=target, ok=False, raw_output="",
            error="whatweb is not installed. Install with: sudo apt install whatweb",
        )

    options = options or {}
    if not isinstance(options, dict) or set(options) - {"aggression"}:
        return ToolResult(tool="whatweb", target=target, ok=False, raw_output="", error="Unsupported WhatWeb options were supplied.")
    aggression = options.get("aggression", 3)
    if isinstance(aggression, bool) or not isinstance(aggression, int) or aggression not in {1, 3}:
        return ToolResult(tool="whatweb", target=target, ok=False, raw_output="", error="Choose WhatWeb aggression 1 (one-request, low-impact) or 3 (more thorough).")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["whatweb", "--color=never", "-a", str(aggression), base_url], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="whatweb", target=target, ok=False, raw_output="",
            error="The fingerprint scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="whatweb", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            findings.append(line)

    return ToolResult(
        tool="whatweb",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
