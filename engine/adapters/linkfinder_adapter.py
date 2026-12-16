"""Adapter for LinkFinder - hidden endpoint discovery in JavaScript.

Reads a site's loaded JavaScript files and pulls out URLs and API
paths written into the code - endpoints that were never meant to be
browsed to directly and don't show up in a normal crawl.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("linkfinder"):
        return ToolResult(
            tool="linkfinder", target=target, ok=False, raw_output="",
            error="LinkFinder is not installed. Install from: "
                  "https://github.com/GerbenJavado/LinkFinder",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["linkfinder", "-i", url, "-o", "cli"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="linkfinder", target=target, ok=False, raw_output="",
            error="The JavaScript endpoint scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="linkfinder", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No endpoints found in this site's loaded JavaScript.")

    return ToolResult(
        tool="linkfinder", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
