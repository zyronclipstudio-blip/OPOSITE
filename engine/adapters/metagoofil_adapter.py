"""Adapter for metagoofil - public document metadata harvesting.

Finds public documents (PDFs, Word files, spreadsheets) tied to a
domain and pulls their hidden metadata - usernames, software
versions, internal paths - info that's rarely meant to be public.
"""

import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("metagoofil"):
        return ToolResult(
            tool="metagoofil", target=target, ok=False, raw_output="",
            error="metagoofil is not installed. Install from: https://github.com/laramies/metagoofil",
        )

    out_dir = tempfile.mkdtemp(prefix="oposite_metagoofil_")

    try:
        proc = run(
            ["metagoofil", "-d", target, "-t", "pdf,doc,docx,xls,xlsx,ppt,pptx",
             "-l", "20", "-o", out_dir],
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="metagoofil", target=target, ok=False, raw_output="",
            error="The metadata harvest took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="metagoofil", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append("No public documents with usable metadata were found.")

    return ToolResult(
        tool="metagoofil",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
