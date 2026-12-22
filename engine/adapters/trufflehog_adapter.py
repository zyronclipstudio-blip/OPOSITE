"""Adapter for TruffleHog - secret/credential scanning that verifies
many secret types live (e.g. checks if an exposed AWS key still
works), which reduces false positives compared to pattern-only
scanners."""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """target: path to a local git repo, or a git URL."""
    if not check_binary("trufflehog"):
        return ToolResult(
            tool="trufflehog", target=target, ok=False, raw_output="",
            error=(
                "trufflehog is not installed. See: "
                "github.com/trufflesecurity/trufflehog"
            ),
        )

    is_url = target.startswith(("http://", "https://", "git@"))
    source_flag = "git" if is_url else "filesystem"

    try:
        proc = run(
            ["trufflehog", source_flag, target, "--json", "--no-update"],
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="trufflehog", target=target, ok=False, raw_output="",
            error="The secret scan took longer than 180 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="trufflehog", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            findings.append({
                "rule": record.get("DetectorName", "unknown"),
                "file": record.get("SourceMetadata", {}).get("Data", {}).get(
                    "Filesystem", {}).get("file", "unknown"),
                "verified": record.get("Verified", False),
            })
        except json.JSONDecodeError:
            continue

    # trufflehog exits non-zero when it finds verified secrets - that's
    # a successful, meaningful result, not a tool failure.
    ok = proc.returncode in (0, 1, 183)

    return ToolResult(
        tool="trufflehog",
        target=target,
        ok=ok,
        raw_output=f"Scan completed. {len(findings)} finding(s); secret values are withheld.",
        findings=findings,
        error=proc.stderr if not ok else "",
    )
