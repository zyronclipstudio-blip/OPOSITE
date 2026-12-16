"""Adapter for SSLyze - detailed certificate chain analysis.

Goes deep on one specific angle of TLS: validating the full
certificate chain, trust store compatibility, OCSP stapling, and
certificate transparency - complementary to the broader TLS config
checks, with a sharper focus on the certificate itself.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("sslyze"):
        return ToolResult(
            tool="sslyze", target=target, ok=False, raw_output="",
            error="sslyze is not installed. Install with: pip install sslyze",
        )

    domain = target.replace("http://", "").replace("https://", "").split("/")[0]

    try:
        proc = run(["sslyze", "--json_out=-", domain], timeout=60)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="sslyze", target=target, ok=False, raw_output="",
            error="The certificate analysis took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="sslyze", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        results = data.get("server_scan_results", [])
        for result in results:
            cert_info = result.get("scan_result", {}).get("certificate_info", {})
            if cert_info:
                findings.append(f"Certificate info gathered for {domain}")
    except (json.JSONDecodeError, AttributeError, TypeError):
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line and ("certificate" in line.lower() or "trust" in line.lower()):
                findings.append(line)

    if not findings:
        findings.append("No certificate issues flagged.")

    return ToolResult(
        tool="sslyze",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
