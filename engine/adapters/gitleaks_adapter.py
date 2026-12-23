"""Adapter for gitleaks — secret/credential scanning in git repos."""

import json
import os
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """target: path to an uploaded local Git repository folder."""
    if not check_binary("gitleaks"):
        return ToolResult(
            tool="gitleaks", target=target, ok=False, raw_output="",
            error="gitleaks is not installed. See: github.com/gitleaks/gitleaks",
        )

    if not os.path.isdir(target):
        return ToolResult(
            tool="gitleaks", target=target, ok=False, raw_output="",
            error="Attach a local Git repository folder and select its path. Gitleaks does not scan a website domain.",
        )

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name

    try:
        command = [
            "gitleaks", "detect", "--source", target,
            "--report-format", "json", "--report-path", report_path, "--redact=100",
        ]
        if not os.path.isdir(os.path.join(target, ".git")):
            command.append("--no-git")
        proc = run(command, timeout=120)
    except Exception as e:
        try:
            os.unlink(report_path)
        except OSError:
            pass
        return ToolResult(tool="gitleaks", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        with open(report_path, encoding="utf-8") as f:
            data = json.load(f)
            for item in data:
                findings.append({
                    "rule": item.get("RuleID", "unknown"),
                    "file": item.get("File", "unknown"),
                    "line": item.get("StartLine", ""),
                })
    except (FileNotFoundError, json.JSONDecodeError):
        pass  # no findings is a valid, good outcome
    finally:
        try:
            os.unlink(report_path)
        except OSError:
            pass

    # gitleaks exits 1 when leaks are found — that's not a tool failure
    ok = proc.returncode in (0, 1)

    return ToolResult(
        tool="gitleaks",
        target=target,
        ok=ok,
        raw_output=f"Scan completed. {len(findings)} finding(s); secret values are withheld.",
        findings=findings,
        error=proc.stderr if not ok else "",
    )
