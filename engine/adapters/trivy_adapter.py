"""Adapter for Trivy - container/image vulnerability scanning.

Scans a container image (or filesystem) for known vulnerabilities in
its OS packages and application dependencies - the standard way to
check "is this Docker image safe to ship" before it goes anywhere.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("trivy"):
        return ToolResult(
            tool="trivy", target=target, ok=False, raw_output="",
            error="trivy is not installed. Install from: https://github.com/aquasecurity/trivy/releases",
        )

    try:
        proc = run(["trivy", "image", "--format", "json", "--quiet", target], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="trivy", target=target, ok=False, raw_output="",
            error="The image scan took longer than 180 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="trivy", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                findings.append(
                    f"{vuln.get('VulnerabilityID')} ({vuln.get('Severity')}): "
                    f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}"
                )
    except (json.JSONDecodeError, AttributeError):
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line:
                findings.append(line)

    if not findings:
        findings.append("No known vulnerabilities found in this image.")

    return ToolResult(
        tool="trivy",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings[:50],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
