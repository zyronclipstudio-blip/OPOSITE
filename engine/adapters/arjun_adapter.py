"""Adapter for arjun - hidden HTTP parameter discovery.

Finds parameters a web app accepts (like ?debug=true or ?user_id=1)
that aren't visible anywhere in the page itself - often where bugs
like IDOR or injection end up hiding.
"""

import json
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("arjun"):
        return ToolResult(
            tool="arjun", target=target, ok=False, raw_output="",
            error="arjun is not installed. Install with: pip install arjun",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"method", "chunk_size", "rate_limit", "delay_seconds", "stable", "passive_sources"}:
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Unsupported Arjun options were supplied.")

    method = options.get("method", "GET")
    chunk_size = options.get("chunk_size")
    rate_limit = options.get("rate_limit")
    delay_seconds = options.get("delay_seconds")
    stable = options.get("stable", False)
    passive_sources = options.get("passive_sources", False)
    if not isinstance(method, str) or method not in {"GET", "POST", "JSON", "XML"}:
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Arjun method must be GET, POST, JSON, or XML.")
    if chunk_size is not None and (
        isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not 25 <= chunk_size <= 500
    ):
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Arjun chunk size must be between 25 and 500 parameters.")
    if rate_limit is not None and (
        isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= 5
    ):
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Arjun request rate must be between 1 and 5 requests per second.")
    if delay_seconds is not None and (
        isinstance(delay_seconds, bool) or not isinstance(delay_seconds, int) or not 1 <= delay_seconds <= 3
    ):
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Arjun delay must be between 1 and 3 seconds.")
    if not isinstance(stable, bool) or not isinstance(passive_sources, bool):
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Arjun stable and passive-source options must be true or false.")
    if stable and (rate_limit is not None or delay_seconds is not None):
        return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error="Choose Arjun's stable mode or an explicit request rate/delay, not both.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    output_path = None

    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_path = tmp.name

        try:
            command = ["arjun", "-u", base_url, "-oJ", output_path, "-q"]
            if method != "GET":
                command.extend(["-m", method])
            if chunk_size is not None:
                command.extend(["-c", str(chunk_size)])
            if rate_limit is not None:
                command.extend(["--ratelimit", str(rate_limit)])
            if delay_seconds is not None:
                command.extend(["-d", str(delay_seconds)])
            if stable:
                command.append("--stable")
            if passive_sources:
                # "-" tells Arjun to derive the domain from the supplied
                # endpoint URL while using its passive source collectors.
                command.extend(["--passive", "-"])
            timeout = 240 if passive_sources else 180 if method != "GET" else 120
            proc = run(command, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="arjun", target=target, ok=False, raw_output="",
                error="The parameter scan exceeded its configured time limit and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="arjun", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        try:
            with open(output_path) as f:
                data = json.load(f)
                for url, params in data.items():
                    for p in params:
                        findings.append(f"{url} -> parameter: {p}")
        except (FileNotFoundError, json.JSONDecodeError):
            pass

        return ToolResult(
            tool="arjun",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        if output_path and os.path.exists(output_path):
            try:
                os.remove(output_path)
            except OSError:
                pass
