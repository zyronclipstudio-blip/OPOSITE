"""Adapter for kxss - reflected parameter discovery.

Checks a URL's query parameters to see which ones get reflected back
unescaped in the page - a narrower, faster first pass than a full XSS
scan, useful for quickly spotting which parameters are worth testing
further.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("kxss"):
        return ToolResult(
            tool="kxss", target=target, ok=False, raw_output="",
            error="kxss is not installed. Install with: "
                  "go install github.com/Emoe/kxss@latest",
        )

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["kxss"], timeout=45, input_text=url + "\n")
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="kxss", target=target, ok=False, raw_output="",
            error="The reflected-parameter check took longer than 45 seconds and was stopped.",
        )
    except Exception:
        return ToolResult(tool="kxss", target=target, ok=False, raw_output="", error="The reflected-parameter check could not be completed.")

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No reflected parameters found on this URL.")

    return ToolResult(
        tool="kxss", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
