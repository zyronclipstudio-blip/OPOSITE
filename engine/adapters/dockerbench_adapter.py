"""Adapter for Docker Bench for Security - Docker host CIS compliance.

Checks the Docker daemon and host configuration on this machine
against the CIS Docker Benchmark - host-level settings like daemon
configuration and file permissions, different from Trivy's job
(scanning a specific image's contents for known-vulnerable packages).
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """
    `target` should be "docker" - this checks the local Docker host's
    configuration, it doesn't scan a website or a specific image.
    """
    if target.strip().lower() != "docker":
        return ToolResult(
            tool="docker-bench", target=target, ok=False, raw_output="",
            error="This checks the local Docker host's own configuration - say "
                  "'docker' as the target.",
        )

    if not check_binary("docker-bench-security.sh"):
        return ToolResult(
            tool="docker-bench", target=target, ok=False, raw_output="",
            error=("Docker Bench is local-only. OPOSITE's cloud worker cannot access "
                   "your Docker daemon or socket. Install Docker Bench on the "
                   "same machine as your Docker Engine: "
                   "https://github.com/docker/docker-bench-security"),
        )

    try:
        proc = run(["docker-bench-security.sh"], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="docker-bench", target=target, ok=False, raw_output="",
            error="The Docker host check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="docker-bench", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip().startswith(("[WARN]", "[NOTE]"))
    ]
    if not findings:
        findings.append("No warned checks found, or the Docker daemon could not be reached.")

    return ToolResult(
        tool="docker-bench", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
