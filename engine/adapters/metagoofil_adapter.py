"""Adapter for metagoofil - public document metadata harvesting.

Finds public documents (PDFs, Word files, spreadsheets) tied to a
domain and pulls their hidden metadata - usernames, software
versions, internal paths - info that's rarely meant to be public.
"""

import os
import shutil
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("metagoofil"):
        return ToolResult(
            tool="metagoofil", target=target, ok=False, raw_output="",
            error="Metadata harvesting is paused in the hosted worker until Metagoofil has a reliable, maintained search provider.",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"file_types", "limit"}:
        return ToolResult(tool="metagoofil", target=target, ok=False, raw_output="", error="Unsupported Metagoofil options were supplied.")
    allowed_types = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"}
    file_types = options.get("file_types", ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"])
    limit = options.get("limit", 20)
    if not isinstance(file_types, list) or not file_types or any(not isinstance(item, str) or item not in allowed_types for item in file_types) or len(file_types) != len(set(file_types)):
        return ToolResult(tool="metagoofil", target=target, ok=False, raw_output="", error="Choose supported document types: PDF, DOC, DOCX, XLS, XLSX, PPT, or PPTX.")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit not in {10, 20, 50}:
        return ToolResult(tool="metagoofil", target=target, ok=False, raw_output="", error="Metagoofil result limit must be 10, 20, or 50.")

    out_dir = tempfile.mkdtemp(prefix="oposite_metagoofil_")

    try:
        proc = run(
            ["metagoofil", "-d", target, "-t", ",".join(file_types),
             "-l", str(limit), "-o", out_dir],
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="metagoofil", target=target, ok=False, raw_output="",
            error="The metadata harvest took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="metagoofil", target=target, ok=False, raw_output="", error=str(e))
    finally:
        # Harvested documents may contain personal metadata. Never retain them
        # in the shared worker's temporary filesystem after the scan.
        shutil.rmtree(out_dir, ignore_errors=True)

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
