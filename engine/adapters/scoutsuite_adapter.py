"""Adapter for ScoutSuite - multi-cloud security configuration audit.

Reads a cloud account's own configuration (AWS, Azure, or GCP,
whichever credentials are already set up on this machine) and flags
common misconfigurations - the same kind of checks as Prowler, but
covering more providers than just AWS.
"""

import json
import os
import subprocess

from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """
    `target` is the cloud provider to audit: "aws", "azure", or "gcp".
    This reads whatever credentials are already configured for that
    provider - it doesn't scan a website.
    """
    provider = target.strip().lower()
    if provider not in ("aws", "azure", "gcp"):
        return ToolResult(
            tool="scoutsuite", target=target, ok=False, raw_output="",
            error="Tell me which cloud provider to audit: aws, azure, or gcp.",
        )

    if not check_binary("scout"):
        return ToolResult(
            tool="scoutsuite", target=target, ok=False, raw_output="",
            error=("ScoutSuite is local-only in OPOSITE because it needs your own AWS, Azure, or GCP credentials. "
                   "Install it on your computer and configure that provider CLI there; the shared cloud worker will not use personal credentials."),
        )

    report_dir = os.path.join(os.getcwd(), f"scoutsuite-report-{provider}")

    try:
        proc = run(
            ["scout", provider, "--no-browser", "--report-dir", report_dir],
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="scoutsuite", target=target, ok=False, raw_output="",
            error="The cloud audit took longer than 3 minutes and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="scoutsuite", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    results_file = None
    if os.path.isdir(report_dir):
        for root, _dirs, files in os.walk(report_dir):
            for fname in files:
                if fname.endswith(".js") and "scoutsuite_results" in fname:
                    results_file = os.path.join(root, fname)
                    break

    if results_file and os.path.exists(results_file):
        try:
            with open(results_file, "r", errors="replace") as f:
                raw = f.read()
            # The results file is JS ("scoutsuite_results = {...}"), not pure
            # JSON - strip the assignment prefix before parsing.
            json_start = raw.find("{")
            data = json.loads(raw[json_start:]) if json_start != -1 else {}
            services = data.get("services", {})
            for service_name, service_data in services.items():
                findings_dict = service_data.get("findings", {}) if isinstance(service_data, dict) else {}
                for finding_name, finding_data in findings_dict.items():
                    if isinstance(finding_data, dict) and finding_data.get("items"):
                        level = finding_data.get("level", "unknown")
                        findings.append(f"[{level}] {service_name}: {finding_name}")
        except Exception:
            findings = ["Audit completed, but the results file couldn't be parsed automatically."]

    if not findings:
        findings.append(f"No flagged misconfigurations found, or the {provider} report could not be read.")

    return ToolResult(
        tool="scoutsuite",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
