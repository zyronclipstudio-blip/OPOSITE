"""Adapter for Corsy - CORS misconfiguration scanning.

Checks whether a site's Cross-Origin Resource Sharing settings are
too permissive - the kind of mistake that can let an attacker's
website read data it shouldn't be able to.
"""

import json
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("corsy"):
        return ToolResult(
            tool="corsy", target=target, ok=False, raw_output="",
            error="corsy is not installed. Install from: https://github.com/s0md3v/Corsy",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    output_path = None

    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_path = tmp.name

        try:
            proc = run(["corsy", "-u", base_url, "-o", output_path], timeout=60)
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="corsy", target=target, ok=False, raw_output="",
                error="The CORS check took longer than 60 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="corsy", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        try:
            with open(output_path) as f:
                data = json.load(f)
                for url, info in data.items():
                    issues = info.get("issues", []) if isinstance(info, dict) else []
                    for issue in issues:
                        findings.append(f"{url}: {issue}")
        except (FileNotFoundError, json.JSONDecodeError):
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line:
                    findings.append(line)

        if not findings:
            findings.append("No CORS misconfigurations found.")

        return ToolResult(
            tool="corsy",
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
