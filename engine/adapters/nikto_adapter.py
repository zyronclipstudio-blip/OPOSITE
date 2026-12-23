"""Adapter for nikto - classic web server vulnerability scanner.

Checks a web server for thousands of known issues: dangerous files,
outdated server software, misconfigurations, and default content
that shouldn't still be there.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("nikto"):
        return ToolResult(
            tool="nikto", target=target, ok=False, raw_output="",
            error="nikto is not installed. Install with: sudo apt install nikto",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"profile"}:
        return ToolResult(tool="nikto", target=target, ok=False, raw_output="", error="Unsupported Nikto options were supplied.")
    profiles = {
        "safe_baseline": "123b",
        "interesting_files": "1",
        "misconfiguration": "2",
        "information_disclosure": "3",
        "software_identification": "b",
    }
    profile = options.get("profile")
    if profile is not None and (not isinstance(profile, str) or profile not in profiles):
        return ToolResult(tool="nikto", target=target, ok=False, raw_output="", error="Choose a Nikto profile from safe baseline, interesting files, misconfiguration, information disclosure, or software identification.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = ["nikto", "-h", base_url, "-ask", "no"]
    if profile:
        # These profiles deliberately omit file-upload, DoS, command
        # execution, authentication-bypass and remote-file-retrieval tests.
        command.extend(["-T", profiles[profile]])

    try:
        proc = run(command, timeout=150)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="nikto", target=target, ok=False, raw_output="",
            error="The web server scan took longer than 150 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="nikto", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("+") and "Target" not in line and "Start Time" not in line:
            findings.append(line.lstrip("+ ").strip())

    return ToolResult(
        tool="nikto",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
