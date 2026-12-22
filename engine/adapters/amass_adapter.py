"""Adapter for amass - deep subdomain and asset discovery.

Goes further than a quick subfinder pass: combines many more data
sources to map a much bigger slice of an organization's internet
footprint. Slower, but finds more.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("amass"):
        return ToolResult(
            tool="amass", target=target, ok=False, raw_output="",
            error=("amass is not installed. Install with: go install -v "
                   "github.com/owasp-amass/amass/v4/...@master"),
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"show_sources", "timeout_minutes"}:
        return ToolResult(tool="amass", target=target, ok=False, raw_output="", error="Unsupported Amass options were supplied.")
    show_sources = options.get("show_sources", False)
    timeout_minutes = options.get("timeout_minutes")
    if not isinstance(show_sources, bool):
        return ToolResult(tool="amass", target=target, ok=False, raw_output="", error="Amass source details must be true or false.")
    if timeout_minutes is not None and (
        isinstance(timeout_minutes, bool)
        or not isinstance(timeout_minutes, int)
        or not 2 <= timeout_minutes <= 5
    ):
        return ToolResult(tool="amass", target=target, ok=False, raw_output="", error="Amass enumeration time must be between 2 and 5 minutes.")

    command = ["amass", "enum", "-passive"]
    if show_sources:
        command.append("-src")
    if timeout_minutes is not None:
        command.extend(["-timeout", str(timeout_minutes)])
    command.extend(["-d", target])
    timeout = 180 if timeout_minutes is None else max(180, timeout_minutes * 60 + 30)

    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="amass", target=target, ok=False, raw_output="",
            error="The deep subdomain scan exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="amass", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            findings.append(line)

    return ToolResult(
        tool="amass",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
