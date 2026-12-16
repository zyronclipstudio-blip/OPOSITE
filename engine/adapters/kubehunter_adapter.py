"""Adapter for kube-hunter - Kubernetes security testing.

Hunts for security weaknesses in a Kubernetes cluster: exposed
dashboards, open API servers, weak RBAC, and other
Kubernetes-specific misconfigurations.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("kube-hunter"):
        return ToolResult(
            tool="kube-hunter", target=target, ok=False, raw_output="",
            error="kube-hunter is not installed. Install with: pip install kube-hunter",
        )

    try:
        proc = run(["kube-hunter", "--remote", target, "--report", "json"], timeout=150)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="kube-hunter", target=target, ok=False, raw_output="",
            error="The Kubernetes scan took longer than 150 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="kube-hunter", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        for vuln in data.get("vulnerabilities", []):
            findings.append(f"{vuln.get('vulnerability')}: {vuln.get('description', '')}")
        for service in data.get("services", []):
            findings.append(f"Exposed service: {service.get('service')} on {service.get('location')}")
    except (json.JSONDecodeError, AttributeError):
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line:
                findings.append(line)

    if not findings:
        findings.append("No Kubernetes-specific issues found.")

    return ToolResult(
        tool="kube-hunter",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings[:50],
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
