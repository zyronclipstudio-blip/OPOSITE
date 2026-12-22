"""Adapter for nuclei — templated vulnerability scanning (ProjectDiscovery)."""

import json
from .base import ToolResult, check_binary, run


def scan(target: str, templates: str = "", options: dict | None = None) -> ToolResult:
    if not check_binary("nuclei"):
        return ToolResult(
            tool="nuclei", target=target, ok=False, raw_output="",
            error="nuclei is not installed. See: github.com/projectdiscovery/nuclei",
        )

    options = {} if options is None else options
    allowed = {"tags", "severity"}
    if not isinstance(options, dict) or set(options) - allowed:
        return ToolResult(tool="nuclei", target=target, ok=False, raw_output="", error="Unsupported Nuclei options were supplied.")

    allowed_tags = {"cve", "cves", "misconfig", "exposure", "tech", "ssl", "dns"}
    tags = options.get("tags", templates)
    if isinstance(tags, str) and tags:
        # Preserve the legacy comma-separated templates argument.
        tags = [part.strip().lower() for part in tags.split(",") if part.strip()]
    if tags:
        if not isinstance(tags, list) or not tags or any(not isinstance(tag, str) or tag not in allowed_tags for tag in tags):
            return ToolResult(tool="nuclei", target=target, ok=False, raw_output="", error="Choose supported Nuclei tags: cve, cves, misconfig, exposure, tech, ssl, or dns.")
    severity = options.get("severity")
    if severity is not None and (
        not isinstance(severity, str)
        or severity not in {"info", "low", "medium", "high", "critical"}
    ):
        return ToolResult(tool="nuclei", target=target, ok=False, raw_output="", error="Nuclei severity must be info, low, medium, high, or critical.")

    url = target if target.startswith("http") else f"https://{target}"
    cmd = ["nuclei", "-u", url, "-silent", "-jsonl"]
    if tags:
        cmd += ["-tags", ",".join(tags) if isinstance(tags, list) else tags]
    if severity:
        cmd += ["-severity", severity]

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
