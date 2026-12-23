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

    options = options or {}
    if not isinstance(options, dict) or set(options) - {"scanners"}:
        return ToolResult(tool="trivy", target=target, ok=False, raw_output="", error="Unsupported Trivy options were supplied.")
    scanners = options.get("scanners")
    allowed_scanners = {"vuln", "misconfig", "secret", "license"}
    if scanners is not None and (
        not isinstance(scanners, list)
        or not scanners
        or any(scanner not in allowed_scanners for scanner in scanners)
        or len(scanners) != len(set(scanners))
    ):
        return ToolResult(tool="trivy", target=target, ok=False, raw_output="", error="Choose Trivy scanners from vulnerabilities, misconfigurations, secrets, and licenses.")

    command = ["trivy", "image", "--format", "json", "--quiet"]
    if scanners:
        command.extend(["--scanners", ",".join(scanners)])
    command.append(target)

    try:
        proc = run(command, timeout=240 if scanners and "misconfig" in scanners else 180)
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
                    f"[VULNERABILITY] {vuln.get('VulnerabilityID')} ({vuln.get('Severity')}): "
                    f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}"
                )
            for issue in result.get("Misconfigurations", []) or []:
                findings.append(
                    f"[MISCONFIGURATION] {issue.get('ID', 'unknown')} ({issue.get('Severity', 'UNKNOWN')}): "
                    f"{issue.get('Title', issue.get('Message', 'Configuration issue'))}"
                )
            for secret in result.get("Secrets", []) or []:
                # Never include the detected secret value or matched source text.
                findings.append(
                    f"[SECRET] {secret.get('RuleID', 'unknown')} ({secret.get('Severity', 'UNKNOWN')}): "
                    f"{secret.get('Title', secret.get('Category', 'Potential secret'))}"
                )
            for license in result.get("Licenses", []) or []:
                findings.append(
                    f"[LICENSE] {license.get('Name', 'unknown')}: "
                    f"{license.get('Category', license.get('Severity', 'review'))}"
                )
    except (json.JSONDecodeError, AttributeError, TypeError):
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line:
                findings.append(line)

    if not findings:
        findings.append("No findings were returned for the selected Trivy scanner types.")

    return ToolResult(
        tool="trivy",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings[:50],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
