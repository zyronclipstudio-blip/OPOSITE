"""Adapter for Semgrep - static application security testing (SAST).

Scans a codebase (a local folder/repo path, not a website) for
dangerous coding patterns - things like unsanitized input reaching a
database query, hardcoded secrets, or unsafe deserialization - found
by reading the code itself, not by attacking a running target.
"""

import json
import os
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("semgrep"):
        return ToolResult(
            tool="semgrep", target=target, ok=False, raw_output="",
            error="semgrep is not installed. Install with: pip install semgrep",
        )

    if not os.path.exists(target):
        return ToolResult(
            tool="semgrep", target=target, ok=False, raw_output="",
            error=(f"'{target}' isn't a path semgrep can read on this machine. "
                   f"This tool scans local code, not a website - point it at a "
                   f"folder containing source code."),
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"rule_sets"}:
        return ToolResult(tool="semgrep", target=target, ok=False, raw_output="", error="Unsupported Semgrep options were supplied.")
    allowed_rule_sets = {
        "security-audit": "p/security-audit",
        "owasp-top-ten": "p/owasp-top-ten",
        "secrets": "p/secrets",
        "default": "p/default",
    }
    rule_sets = options.get("rule_sets")
    if (
        rule_sets is not None
        and (
            not isinstance(rule_sets, list) or not rule_sets
            or any(not isinstance(item, str) or item not in allowed_rule_sets for item in rule_sets)
            or len(rule_sets) != len(set(rule_sets))
        )
    ):
        return ToolResult(tool="semgrep", target=target, ok=False, raw_output="", error="Choose Semgrep rulesets from security audit, OWASP Top 10, secrets, or default.")
    command = ["semgrep"]
    if rule_sets:
        for rule_set in rule_sets:
            command.extend(["--config", allowed_rule_sets[rule_set]])
    else:
        command.append("--config=auto")
    command.extend(["--json", "--quiet", target])
    try:
        proc = run(command, timeout=240 if rule_sets else 180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="semgrep", target=target, ok=False, raw_output="",
            error="The code scan took longer than 180 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="semgrep", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for result in data.get("results", []):
            path = result.get("path", "")
            line = result.get("start", {}).get("line", "?")
            message = result.get("extra", {}).get("message", "")
            findings.append(f"{path}:{line} - {message}")
    except (json.JSONDecodeError, AttributeError):
        pass

    if not findings:
        findings.append("No issues flagged by Semgrep's default rule set.")

    return ToolResult(
        tool="semgrep",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings[:50],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
