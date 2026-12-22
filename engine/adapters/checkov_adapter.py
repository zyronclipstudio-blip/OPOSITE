"""Adapter for Checkov - Infrastructure-as-Code security scanning.

Reads infrastructure definition files (Terraform, CloudFormation,
Kubernetes manifests, Dockerfiles, and similar) sitting on disk and
flags insecure settings before anything is ever deployed - open
security groups, unencrypted storage, overly broad permissions, and
other misconfigurations baked into the config itself.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    """
    `target` is a local folder or file path containing infrastructure
    config - not a domain. This reads config on disk, it doesn't touch
    anything live.
    """
    if not check_binary("checkov"):
        return ToolResult(
            tool="checkov", target=target, ok=False, raw_output="",
            error="Checkov is not installed. Install with: pip install checkov",
        )

    if not os.path.exists(target):
        return ToolResult(
            tool="checkov", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a path I can find. Point this at a local "
                  f"folder or file with your infrastructure config in it.",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"frameworks", "minimum_severity"}:
        return ToolResult(tool="checkov", target=target, ok=False, raw_output="", error="Unsupported Checkov options were supplied.")
    allowed_frameworks = {
        "terraform", "terraform_plan", "cloudformation", "kubernetes",
        "dockerfile", "helm", "serverless", "openapi", "secrets",
        "arm", "bicep", "argo_workflows", "github_actions", "gitlab_ci",
    }
    frameworks = options.get("frameworks")
    if frameworks is not None and (
        not isinstance(frameworks, list)
        or not frameworks
        or any(not isinstance(item, str) or item not in allowed_frameworks for item in frameworks)
        or len(frameworks) != len(set(frameworks))
    ):
        return ToolResult(tool="checkov", target=target, ok=False, raw_output="", error="Choose supported Checkov frameworks from Terraform, CloudFormation, Kubernetes, Dockerfile, Helm, Serverless, OpenAPI, Secrets, ARM, Bicep, Argo Workflows, GitHub Actions, or GitLab CI.")
    minimum_severity = options.get("minimum_severity")
    if minimum_severity is not None and minimum_severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        return ToolResult(tool="checkov", target=target, ok=False, raw_output="", error="Checkov minimum severity must be LOW, MEDIUM, HIGH, or CRITICAL.")

    command = ["checkov", "-d", target, "-o", "json", "--compact"]
    if frameworks:
        command.extend(["--framework", *frameworks])
    if minimum_severity:
        command.extend(["--check", minimum_severity])
    try:
        proc = run(command, timeout=120 if frameworks else 90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="checkov", target=target, ok=False, raw_output="",
            error="The config scan took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="checkov", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        # Checkov emits either one object or a list of objects (one per
        # framework it detected, e.g. terraform + dockerfile together).
        reports = data if isinstance(data, list) else [data]
        for report in reports:
            failed = report.get("results", {}).get("failed_checks", [])
            for check in failed:
                check_id = check.get("check_id", "unknown")
                name = check.get("check_name", "")
                file_path = check.get("file_path", "")
                findings.append(f"[{check_id}] {name} ({file_path})")
    except Exception:
        findings = [
            line.strip() for line in proc.stdout.splitlines()
            if "FAILED" in line.upper()
        ]

    if not findings:
        findings.append("No failed checks found, or the output could not be parsed.")

    return ToolResult(
        tool="checkov",
        target=target,
        ok=True,  # checkov exits non-zero when it finds issues - that's not a tool failure
        raw_output=proc.stdout,
        findings=findings,
    )
