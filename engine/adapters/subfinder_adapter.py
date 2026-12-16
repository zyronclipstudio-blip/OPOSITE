"""Adapter for subfinder — passive subdomain enumeration."""

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("subfinder"):
        return ToolResult(
            tool="subfinder", target=target, ok=False, raw_output="",
            error="subfinder is not installed. See: github.com/projectdiscovery/subfinder",
        )

    try:
        proc = run(["subfinder", "-d", target, "-silent"], timeout=120)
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
