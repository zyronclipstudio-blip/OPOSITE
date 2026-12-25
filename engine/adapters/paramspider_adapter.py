"""ParamSpider adapter with a private per-run workspace.

The desktop path runs ParamSpider locally in a temporary directory. Hosted
backend compatibility retains the existing isolated worker wrapper, but
local desktop and MCP sessions never transfer the target or workspace.
"""
from __future__ import annotations

import glob
import os
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

from . import base
from .base import ToolResult, check_binary, run


def _normalize_domain(value: str) -> str:
    candidate = str(value or "").strip()
    if "://" in candidate:
        candidate = urlsplit(candidate).hostname or ""
    candidate = candidate.lower().rstrip(".")
    if (
        not candidate
        or len(candidate) > 253
        or not re.fullmatch(r"[a-z0-9.-]+", candidate)
        or candidate.startswith(".")
        or candidate.endswith(".")
        or ".." in candidate
    ):
        raise ValueError("Provide a valid domain name.")
    return candidate


def _run_local(target: str) -> ToolResult:
    try:
        domain = _normalize_domain(target)
    except ValueError as exc:
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output="", error=str(exc))

    if not check_binary("paramspider"):
        return ToolResult(
            tool="paramspider",
            target=target,
            ok=False,
            raw_output="",
            error=(
                "ParamSpider is not installed on this PC. Install it through OPOSITE "
                "or use the official project: https://github.com/devanshbatham/ParamSpider"
            ),
        )

    try:
        from engine.installer import RESOLVED_COMMANDS

        command = RESOLVED_COMMANDS.get("paramspider") or ["paramspider"]
    except Exception:
        command = ["paramspider"]

    with tempfile.TemporaryDirectory(prefix="oposite-paramspider-") as workdir:
        try:
            proc = subprocess.run(
                list(command) + ["-d", domain],
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=50,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return ToolResult(
                tool="paramspider",
                target=target,
                ok=False,
                raw_output=stdout,
                error=(stderr + "\n" if stderr else "") + "The passive parameter search took longer than 50 seconds and was stopped.",
            )
        except Exception as exc:
            return ToolResult(tool="paramspider", target=target, ok=False, raw_output="", error=str(exc))

        findings = []
        result_files = sorted(glob.glob(os.path.join(workdir, "results", f"{domain}*.txt")))
        for result_file in result_files:
            try:
                with open(result_file, "r", encoding="utf-8", errors="replace") as handle:
                    findings.extend(line.strip() for line in handle if line.strip())
            except OSError:
                continue

        raw_output = proc.stdout
        if proc.stderr.strip():
            raw_output = (raw_output + "\n" + proc.stderr.strip()).strip()
        if not findings and proc.returncode == 0:
            findings = [f"No archived URLs with parameters found for {domain}."]

        return ToolResult(
            tool="paramspider",
            target=target,
            ok=proc.returncode == 0,
            raw_output=raw_output,
            findings=findings[:200],
            error="" if proc.returncode == 0 else (proc.stderr.strip() or f"ParamSpider exited with code {proc.returncode}."),
        )


def _run_hosted(target: str) -> ToolResult:
    if not check_binary("paramspider-isolated"):
        return ToolResult(
            tool="paramspider",
            target=target,
            ok=False,
            raw_output="",
            error="The isolated ParamSpider worker is unavailable. Check the hosted worker inventory.",
        )

    try:
        proc = run(["paramspider-isolated", "-d", target], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="paramspider",
            target=target,
            ok=False,
            raw_output="",
            error="The passive parameter search took longer than 60 seconds and was stopped.",
        )
    except Exception as exc:
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output="", error=str(exc))

    try:
        import json

        report = json.loads(proc.stdout)
        findings = report.get("findings", [])
        tool_stdout = report.get("stdout", "")
        tool_stderr = report.get("stderr", "")
        timed_out = report.get("timed_out") is True
        returncode = report.get("returncode", proc.returncode)
    except (ValueError, AttributeError, TypeError):
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output=proc.stdout, error="ParamSpider worker returned an invalid isolated result.")

    if timed_out:
        return ToolResult(tool="paramspider", target=target, ok=False, raw_output=tool_stdout, error="The passive parameter search took longer than 50 seconds and was stopped.")
    if not findings:
        findings = [f"No archived URLs with parameters found for {target}."]

    return ToolResult(
        tool="paramspider",
        target=target,
        ok=returncode == 0,
        raw_output=tool_stdout,
        findings=findings[:200],
        error=(tool_stderr.strip() or f"ParamSpider exited with code {returncode}.") if returncode != 0 else "",
    )


def scan(target: str) -> ToolResult:
    if base._LOCAL_ONLY_MODE:
        return _run_local(target)
    return _run_hosted(target)
