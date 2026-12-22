"""Adapter for subfinder — passive subdomain enumeration."""

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("subfinder"):
        return ToolResult(
            tool="subfinder", target=target, ok=False, raw_output="",
            error="subfinder is not installed. See: github.com/projectdiscovery/subfinder",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"recursive", "all_sources"}:
        return ToolResult(tool="subfinder", target=target, ok=False, raw_output="", error="Unsupported Subfinder options were supplied.")
    recursive = options.get("recursive", False)
    all_sources = options.get("all_sources", False)
    if not isinstance(recursive, bool) or not isinstance(all_sources, bool):
        return ToolResult(tool="subfinder", target=target, ok=False, raw_output="", error="Subfinder profile options must be true or false.")

    command = ["subfinder", "-d", target, "-silent"]
    if recursive:
        command.append("-recursive")
    if all_sources:
        command.append("-all")

    try:
        proc = run(command, timeout=240 if all_sources else 180 if recursive else 120)
    except Exception as e:
        return ToolResult(tool="subfinder", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="subfinder",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
