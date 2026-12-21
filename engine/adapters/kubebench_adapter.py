"""Adapter for kube-bench - Kubernetes CIS compliance check.

Checks a Kubernetes cluster's configuration against the CIS (Center
for Internet Security) Kubernetes Benchmark - a published checklist
of recommended, security-relevant settings. This is a compliance
check (is the cluster configured the recommended way), different
from kube-hunter's attack-style checks (can this cluster actually be
broken into).
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """
    `target` is the cluster context name to check (as shown by
    'kubectl config get-contexts'), not a domain. This reads the
    currently configured cluster's settings - it doesn't scan a website.
    """
    if not check_binary("kube-bench"):
        return ToolResult(
            tool="kube-bench", target=target, ok=False, raw_output="",
            error="kube-bench is local-only because it needs your own kubeconfig and cluster context. It cannot run on OPOSITE hosted workers.",
        )

    try:
        proc = run(["kube-bench", "run", "--targets", "node,policies"], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="kube-bench", target=target, ok=False, raw_output="",
            error="The compliance check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="kube-bench", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith(("[FAIL]", "[WARN]"))
    ]
    if not findings:
        findings.append("No failed or warned checks found, or the cluster could not be reached.")

    return ToolResult(
        tool="kube-bench", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
