"""Adapter for SecretFinder - leaked secrets in live JavaScript.

Reads a site's loaded JavaScript files and flags patterns that look
like API keys, tokens, or other secrets left in the code that actually
ships to visitors' browsers - different from a git-history secret
scan, since this checks what's live right now, not old commits.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("secretfinder"):
        return ToolResult(
            tool="secretfinder", target=target, ok=False, raw_output="",
            error="SecretFinder is not installed. Install from: "
                  "https://github.com/m4ll0k/SecretFinder",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["secretfinder", "-i", url, "-o", "cli"], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="secretfinder", target=target, ok=False, raw_output="",
            error="The live-JavaScript secret scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="secretfinder", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No likely secrets found in this site's loaded JavaScript.")

    return ToolResult(
        tool="secretfinder", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
