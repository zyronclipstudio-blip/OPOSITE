"""Adapter for WSHawk's bounded WebSocket compatibility scan.

Only the documented endpoint scan is exposed here. The adapter never
forwards arbitrary user-supplied CLI flags or shell text.
"""

import subprocess
from urllib.parse import urlsplit

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    endpoint = str(target or "").strip()
    parsed = urlsplit(endpoint)
    if parsed.scheme not in {"ws", "wss"} or not parsed.hostname:
        return ToolResult(
            tool="wshawk", target=endpoint, ok=False, raw_output="",
            error="Enter a WebSocket URL beginning with ws:// or wss://.",
        )
    if parsed.username or parsed.password or parsed.fragment:
        return ToolResult(
            tool="wshawk", target=endpoint, ok=False, raw_output="",
            error="Credentials and URL fragments are not accepted in a WebSocket target.",
        )
    if not check_binary("wshawk"):
        return ToolResult(
            tool="wshawk", target=endpoint, ok=False, raw_output="",
            error="WSHawk is not installed. Install it with: python -m pip install wshawk",
        )
    try:
        proc = run(["wshawk", endpoint], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="wshawk", target=endpoint, ok=False, raw_output="",
            error="The WebSocket assessment exceeded 90 seconds and was stopped.",
        )
    except Exception:
        return ToolResult(
            tool="wshawk", target=endpoint, ok=False, raw_output="",
            error="WSHawk could not be started. Check the local installation.",
        )
    output = proc.stdout or ""
    findings = [line.strip() for line in output.splitlines() if line.strip()]
    return ToolResult(
        tool="wshawk", target=endpoint, ok=proc.returncode == 0,
        raw_output=output, findings=findings,
        error=(proc.stderr.strip() or f"WSHawk exited with code {proc.returncode}.")
        if proc.returncode != 0 else "",
    )
