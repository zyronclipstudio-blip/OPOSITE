"""Adapter for Dirhunt - smart directory discovery.

Finds hidden directories by following real links, analyzing responses,
and inferring structure from what it already found - instead of pure
wordlist brute forcing, this adapts as it goes, often finding things
a fixed wordlist never would.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("dirhunt"):
        return ToolResult(
            tool="dirhunt", target=target, ok=False, raw_output="",
            error="Dirhunt is not installed. Install with: pip install dirhunt",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"max_depth", "page_limit", "delay_seconds", "same_site_only"}:
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error="Unsupported Dirhunt options were supplied.")
    max_depth = options.get("max_depth")
    page_limit = options.get("page_limit")
    delay_seconds = options.get("delay_seconds")
    same_site_only = options.get("same_site_only", False)
    if max_depth is not None and (
        isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 4
    ):
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error="Dirhunt maximum depth must be between 1 and 4.")
    if page_limit is not None and (
        isinstance(page_limit, bool) or not isinstance(page_limit, int) or not 10 <= page_limit <= 500
    ):
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error="Dirhunt page limit must be between 10 and 500.")
    if delay_seconds is not None and (
        isinstance(delay_seconds, bool) or not isinstance(delay_seconds, int) or not 1 <= delay_seconds <= 3
    ):
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error="Dirhunt request delay must be between 1 and 3 seconds.")
    if not isinstance(same_site_only, bool):
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error="Dirhunt same-site-only option must be true or false.")

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = ["dirhunt", url]
    if max_depth is not None:
        command.extend(["--max-depth", str(max_depth)])
    if page_limit is not None:
        command.extend(["--limit", str(page_limit)])
    if delay_seconds is not None:
        command.extend(["--delay", str(delay_seconds)])
    if same_site_only:
        command.append("--not-follow-subdomains")
    timeout = 90 if not options else min(240, 90 + (max_depth or 2) * 20 + (page_limit or 100) // 10)

    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="dirhunt", target=target, ok=False, raw_output="",
            error="The smart directory search exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="dirhunt", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No additional directories found on this site.")

    return ToolResult(
        tool="dirhunt", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
