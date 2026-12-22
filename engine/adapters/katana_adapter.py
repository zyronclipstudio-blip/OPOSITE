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

    options = options or {}
    if not isinstance(options, dict) or set(options) - {"depth", "javascript", "known_files"}:
        return ToolResult(tool="katana", target=target, ok=False, raw_output="", error="Unsupported Katana options were supplied.")
    depth = options.get("depth", 2)
    javascript = options.get("javascript", False)
    known_files = options.get("known_files", False)
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 4:
        return ToolResult(tool="katana", target=target, ok=False, raw_output="", error="Katana crawl depth must be between 1 and 4.")
    if not isinstance(javascript, bool) or not isinstance(known_files, bool):
        return ToolResult(tool="katana", target=target, ok=False, raw_output="", error="Katana JavaScript and known-files options must be true or false.")

    command = ["katana", "-u", base_url, "-silent", "-d", str(depth)]
    if javascript:
        command.append("-jc")
    if known_files:
        command.extend(["-kf", "robotstxt,sitemapxml"])
    timeout = 90 + max(0, depth - 2) * 30

    try:
        # Output stays within the requested origin scope. No no-scope or
        # headless-browser mode is exposed through this operation profile.
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="katana", target=target, ok=False, raw_output="",
            error="The crawl exceeded its configured time limit and was stopped.",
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
