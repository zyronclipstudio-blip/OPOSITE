"""Adapter for ParamSpider - passive parameter discovery.

Finds URLs with query parameters for a domain by mining public
archives (Wayback Machine, Common Crawl) instead of actively crawling
the live site - a passive way to find parameters, including ones on
pages that no longer exist live but are still worth checking for how
the app used to handle them.
"""

import json
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("paramspider-isolated"):
        return ToolResult(
            tool="paramspider", target=target, ok=False, raw_output="",
            error="The isolated ParamSpider worker is unavailable (paramspider-isolated). Install from: "
                  "https://github.com/devanshbatham/ParamSpider",
        )

    try:
        proc = run(["paramspider-isolated", "-d", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="paramspider", target=target, ok=False, raw_output="",
            error="The passive parameter search took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output="", error=str(e))

    try:
        report = json.loads(proc.stdout)
        findings = report.get("findings", [])
        tool_stdout = report.get("stdout", "")
        tool_stderr = report.get("stderr", "")
        timed_out = report.get("timed_out") is True
        returncode = report.get("returncode", proc.returncode)
    except (json.JSONDecodeError, AttributeError, TypeError):
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output=proc.stdout, error="ParamSpider worker returned an invalid isolated result.")

    if timed_out:
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output=tool_stdout, error="The passive parameter search took longer than 50 seconds and was stopped.")
    if not findings:
        findings = [f"No archived URLs with parameters found for {target}."]

    return ToolResult(
        tool="paramspider", target=target, ok=returncode == 0,
        raw_output=tool_stdout, findings=findings[:200],
        error=(tool_stderr.strip() or f"ParamSpider exited with code {returncode}.") if returncode != 0 else "",
    )
