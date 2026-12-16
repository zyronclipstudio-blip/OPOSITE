"""Adapter for gau (GetAllUrls) - multi-source historical URL collection.

Pulls every URL multiple public archives have ever recorded for a
domain - Wayback Machine, Common Crawl, AlienVault OTX, and urlscan.io
all at once. Complements waybackurls (which only covers the Wayback
Machine) with a wider net of sources, so URLs one archive missed can
still turn up here.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("gau"):
        return ToolResult(
            tool="gau", target=target, ok=False, raw_output="",
            error=("gau is not installed. Install with: go install -v "
                   "github.com/lc/gau/v2/cmd/gau@latest"),
        )

    try:
        proc = run(["gau", "--subs", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gau", target=target, ok=False, raw_output="",
            error="The archive URL search took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()][:200]
    if not findings:
        findings.append(f"No archived URLs found across sources for {target}.")

    return ToolResult(
        tool="gau",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
