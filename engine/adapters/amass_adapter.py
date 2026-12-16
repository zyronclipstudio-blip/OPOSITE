"""Adapter for amass - deep subdomain and asset discovery.

Goes further than a quick subfinder pass: combines many more data
sources to map a much bigger slice of an organization's internet
footprint. Slower, but finds more.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("amass"):
        return ToolResult(
            tool="amass", target=target, ok=False, raw_output="",
            error=("amass is not installed. Install with: go install -v "
                   "github.com/owasp-amass/amass/v4/...@master"),
        )

    try:
        proc = run(["amass", "enum", "-passive", "-d", target], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="amass", target=target, ok=False, raw_output="",
            error="The deep subdomain scan took longer than 180 seconds and was stopped.",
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
