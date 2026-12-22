"""Adapter for katana - web crawler (ProjectDiscovery), used to map a
site's reachable pages and endpoints before deeper testing."""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("katana"):
        return ToolResult(
            tool="katana", target=target, ok=False, raw_output="",
            error=(
                "katana is not installed. See: "
                "github.com/projectdiscovery/katana"
            ),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        # -silent keeps output clean, -d 2 limits crawl depth so this
        # stays a quick everyday check rather than an exhaustive crawl.
        proc = run(["katana", "-u", base_url, "-silent", "-d", "2"], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="katana", target=target, ok=False, raw_output="",
            error="The crawl took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="katana", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="katana",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
