"""Adapter for ParamSpider - passive parameter discovery.

Finds URLs with query parameters for a domain by mining public
archives (Wayback Machine, Common Crawl) instead of actively crawling
the live site - a passive way to find parameters, including ones on
pages that no longer exist live but are still worth checking for how
the app used to handle them.
"""

import glob
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("paramspider"):
        return ToolResult(
            tool="paramspider", target=target, ok=False, raw_output="",
            error="ParamSpider is not installed. Install from: "
                  "https://github.com/devanshbatham/ParamSpider",
        )

    try:
        proc = run(["paramspider", "-d", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="paramspider", target=target, ok=False, raw_output="",
            error="The passive parameter search took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    result_files = glob.glob(os.path.join("results", f"{target}*.txt"))
    for rf in result_files:
        try:
            with open(rf, "r", errors="replace") as f:
                findings.extend(line.strip() for line in f if line.strip())
        except OSError:
            pass

    if not findings:
        findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append(f"No archived URLs with parameters found for {target}.")

    return ToolResult(
        tool="paramspider", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings[:200],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
