"""Adapter for nmap — port/service scanning."""

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("nmap"):
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output="",
            error="nmap is not installed. Install it with: sudo apt install nmap",
        )

    try:
        proc = run(["nmap", "-sV", "-T4", "--top-ports", "100", target], timeout=180)
    except Exception as e:
        return ToolResult(tool="nmap", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if "/tcp" in line or "/udp" in line:
            findings.append(line)

    return ToolResult(
        tool="nmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=proc.stderr if proc.returncode != 0 else "",
    )
