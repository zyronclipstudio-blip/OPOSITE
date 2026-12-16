"""Adapter for GitGraber - GitHub secret/leak monitoring.

Searches public GitHub repositories for a company name or keyword and
flags commits that look like they contain leaked secrets - catches
credentials an employee accidentally pushed to a personal or
unofficial public repo, which never shows up in a scan of the
company's own code or git history.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    """`target` is a company name or keyword to search GitHub for, not a domain."""
    if not check_binary("gitGraber.py") and not check_binary("gitgraber"):
        return ToolResult(
            tool="gitgraber", target=target, ok=False, raw_output="",
            error="GitGraber is not installed. Install from: "
                  "https://github.com/hisxo/gitGraber",
        )

    binary = "gitgraber" if check_binary("gitgraber") else "gitGraber.py"

    try:
        proc = run([binary, "-k", target], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gitgraber", target=target, ok=False, raw_output="",
            error="The GitHub leak search took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gitgraber", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not findings:
        findings.append(f"No likely leaks found on public GitHub for '{target}'.")

    return ToolResult(
        tool="gitgraber", target=target, ok=proc.returncode == 0,
        raw_output=proc.stdout, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
