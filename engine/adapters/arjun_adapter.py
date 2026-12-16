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


def scan(target: str) -> ToolResult:
    if not check_binary("arjun"):
        return ToolResult(
            tool="arjun", target=target, ok=False, raw_output="",
            error="arjun is not installed. Install with: pip install arjun",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    output_path = None

    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_path = tmp.name

        try:
            proc = run(
                ["arjun", "-u", base_url, "-oJ", output_path, "-q"],
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="arjun", target=target, ok=False, raw_output="",
                error="The parameter scan took longer than 120 seconds and was stopped.",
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
