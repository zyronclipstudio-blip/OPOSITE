"""Adapter for droopescan - Drupal (and other CMS) security scanning.

Like wpscan/joomscan but for Drupal: checks for outdated core and
module versions with known vulnerabilities.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("droopescan"):
        return ToolResult(
            tool="droopescan", target=target, ok=False, raw_output="",
            error="droopescan is not installed. Install with: pip install droopescan",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"enumerate", "threads"}:
        return ToolResult(tool="droopescan", target=target, ok=False, raw_output="", error="Unsupported droopescan options were supplied.")
    allowed_checks = {"plugins": "p", "themes": "t", "versions": "v", "interesting_urls": "i"}
    enumerate_items = options.get("enumerate", [])
    threads = options.get("threads")
    if (
        not isinstance(enumerate_items, list)
        or any(not isinstance(item, str) or item not in allowed_checks for item in enumerate_items)
        or len(enumerate_items) != len(set(enumerate_items))
    ):
        return ToolResult(tool="droopescan", target=target, ok=False, raw_output="", error="Choose Drupal checks from plugins, themes, versions, or interesting URLs.")
    if threads is not None and (isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 4):
        return ToolResult(tool="droopescan", target=target, ok=False, raw_output="", error="Droopescan concurrency must be between 1 and 4 threads.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = ["droopescan", "scan", "drupal", "-u", base_url]
    if enumerate_items:
        command.extend(["-e", ",".join(allowed_checks[item] for item in enumerate_items)])
    if threads is not None:
        command.extend(["-t", str(threads)])

    try:
        proc = run(command, timeout=90 if not enumerate_items else 150)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="droopescan", target=target, ok=False, raw_output="",
            error="The Drupal scan exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="droopescan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("version" in line.lower() or "plugin" in line.lower() or "theme" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No Drupal-specific issues found, or target isn't running Drupal.")

    return ToolResult(
        tool="droopescan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
