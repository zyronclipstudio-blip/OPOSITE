"""Adapter for wpscan - WordPress-specific security scanning.

Checks a WordPress site for outdated plugins, themes, and core
versions with known vulnerabilities, exposed usernames, and other
WordPress-specific misconfigurations.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("wpscan"):
        return ToolResult(
            tool="wpscan", target=target, ok=False, raw_output="",
            error="wpscan is not installed. Install with: sudo gem install wpscan",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(
            ["wpscan", "--url", base_url, "--no-banner", "--format", "json",
             "--random-user-agent"],
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="wpscan", target=target, ok=False, raw_output="",
            error="The WordPress scan took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="wpscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        version = data.get("version", {})
        if isinstance(version, dict) and version.get("number"):
            findings.append(f"WordPress version: {version['number']}")
        plugins = data.get("plugins", {})
        for name, info in plugins.items():
            vulns = info.get("vulnerabilities", [])
            if vulns:
                findings.append(f"Plugin '{name}' has {len(vulns)} known vulnerability record(s)")
            else:
                findings.append(f"Plugin found: {name}")
        users = data.get("users", {})
        for username in users:
            findings.append(f"Username found: {username}")
    except (json.JSONDecodeError, AttributeError):
        # wpscan may not produce clean JSON (e.g. target isn't WordPress at all)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line:
                findings.append(line)

    return ToolResult(
        tool="wpscan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
