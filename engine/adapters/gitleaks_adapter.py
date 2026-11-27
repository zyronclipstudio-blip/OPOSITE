"""Adapter for gitleaks — secret/credential scanning in git repos."""

import json
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """target: path to a local git repo, or a git URL already cloned locally."""
    if not check_binary("gitleaks"):
        return ToolResult(
            tool="gitleaks", target=target, ok=False, raw_output="",
            error="gitleaks is not installed. See: github.com/gitleaks/gitleaks",
        )

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name

    try:
        proc = run(
            ["gitleaks", "detect", "--source", target, "--report-format", "json",
             "--report-path", report_path, "--no-git" if not target.endswith(".git") else "-v"],
            timeout=120,
        )
    except Exception as e:
        return ToolResult(tool="gitleaks", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        with open(report_path) as f:
            data = json.load(f)
            for item in data:
                findings.append({
                    "rule": item.get("RuleID", "unknown"),
                    "file": item.get("File", "unknown"),
                    "line": item.get(" StartLine", item.get("StartLine", "")),
                })
    except (FileNotFoundError, json.JSONDecodeError):
        pass  # no findings is a valid, good outcome

    # gitleaks exits 1 when leaks are found — that's not a tool failure
    ok = proc.returncode in (0, 1)

    return ToolResult(
        tool="gitleaks",
        target=target,
        ok=ok,
        raw_output=proc.stdout,
        findings=findings,
        error=proc.stderr if not ok else "",
    )
