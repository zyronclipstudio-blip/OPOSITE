"""Adapter for graphql-cop - GraphQL API security testing.

Checks a GraphQL endpoint for common misconfigurations: introspection
left enabled (which exposes the entire API schema), missing query
depth limits, and other GraphQL-specific weaknesses.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("graphql-cop"):
        return ToolResult(
            tool="graphql-cop", target=target, ok=False, raw_output="",
            error="graphql-cop is not installed. Install from: https://github.com/dolevf/graphql-cop",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["graphql-cop", "-t", base_url], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="graphql-cop", target=target, ok=False, raw_output="",
            error="The GraphQL check took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="graphql-cop", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and ("vulnerable" in line.lower() or "introspection" in line.lower()):
            findings.append(line)

    if not findings:
        findings.append("No GraphQL-specific issues found, or target isn't running GraphQL.")

    return ToolResult(
        tool="graphql-cop",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
