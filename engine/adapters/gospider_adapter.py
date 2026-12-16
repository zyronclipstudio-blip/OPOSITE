"""Adapter for GoSpider - fast web crawler.

A second, independent crawler alongside katana - different crawling
logic can turn up different links, forms, and JS files on the same
site, so running both is more thorough than either alone.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("gospider"):
        return ToolResult(
            tool="gospider", target=target, ok=False, raw_output="",
            error=("gospider is not installed. Install with: go install -v "
                   "github.com/jaeles-project/gospider@latest"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        # -d 2 limits crawl depth, -q keeps output to just the found links.
        proc = run(["gospider", "-s", base_url, "-d", "2", "-q"], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gospider", target=target, ok=False, raw_output="",
            error="The crawl took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gospider", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()][:200]
    if not findings:
        findings.append(f"No links found crawling {target}.")

    return ToolResult(
        tool="gospider",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
