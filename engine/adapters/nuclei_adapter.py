"""Adapter for nuclei — templated vulnerability scanning (ProjectDiscovery)."""

import json
from .base import ToolResult, check_binary, run


def scan(target: str, templates: str = "") -> ToolResult:
    if not check_binary("nuclei"):
        return ToolResult(
            tool="nuclei", target=target, ok=False, raw_output="",
            error="nuclei is not installed. See: github.com/projectdiscovery/nuclei",
        )

    url = target if target.startswith("http") else f"https://{target}"
    cmd = ["nuclei", "-u", url, "-silent", "-jsonl"]
    if templates:
        cmd += ["-tags", templates]

    try:
        proc = run(cmd, timeout=240)
    except Exception as e:
        return ToolResult(tool="nuclei", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            findings.append({
                "template": record.get("template-id", "unknown"),
                "severity": record.get("info", {}).get("severity", "unknown"),
                "matched_at": record.get("matched-at", target),
                "name": record.get("info", {}).get("name", ""),
            })
        except json.JSONDecodeError:
            continue

    return ToolResult(
        tool="nuclei",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
