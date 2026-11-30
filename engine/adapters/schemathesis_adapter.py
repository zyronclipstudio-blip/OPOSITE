"""Adapter for Schemathesis - API schema-based security testing.

Reads an API's own schema (OpenAPI/Swagger) and automatically generates
test requests from it - edge cases, bad input, boundary values - to
find crashes and broken validation an API spec claims to handle but
doesn't.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """
    `target` is the URL of an OpenAPI/Swagger schema (for example,
    https://example.com/openapi.json), not the API's base URL.
    """
    if not check_binary("schemathesis"):
        return ToolResult(
            tool="schemathesis", target=target, ok=False, raw_output="",
            error="Schemathesis is not installed. Install with: pip install schemathesis",
        )

    try:
        proc = run(
            ["schemathesis", "run", "--checks", "all", "--max-examples", "20", target],
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="schemathesis", target=target, ok=False, raw_output="",
            error="The API schema test took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="schemathesis", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith(("FAILED", "- ", "E "))
    ]
    if not findings:
        findings.append("No failing checks found against this API schema.")

    return ToolResult(
        tool="schemathesis",
        target=target,
        ok=True,  # schemathesis exits non-zero when checks fail - not a tool error
        raw_output=proc.stdout,
        findings=findings,
    )
