"""Adapter for git-dumper - exposed .git repository dumping.

Checks whether a site has accidentally left its .git folder
publicly accessible, and if so, reconstructs the source code and
history from it - a surprisingly common and serious leak.
"""

import os
import shutil
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("git-dumper") and not check_binary("git_dumper.py"):
        return ToolResult(
            tool="git-dumper", target=target, ok=False, raw_output="",
            error="git-dumper is not installed. Install from: https://github.com/arthaud/git-dumper",
        )

    binary = "git-dumper" if check_binary("git-dumper") else "git_dumper.py"
    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    git_url = base_url.rstrip("/") + "/.git/"
    out_dir = tempfile.mkdtemp(prefix="oposite_gitdumper_")

    try:
        proc = run([binary, git_url, out_dir], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="git-dumper", target=target, ok=False, raw_output="",
            error="The .git dump check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="git-dumper", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        file_count = sum(len(files) for _, _, files in os.walk(out_dir))
        if file_count > 0:
            findings.append(
                f"Exposed .git folder found - {file_count} file(s) recovered to {out_dir}"
            )
        else:
            findings.append("No exposed .git folder found.")
    except OSError:
        findings.append("No exposed .git folder found.")
    finally:
        if not findings or "No exposed" in findings[0]:
            shutil.rmtree(out_dir, ignore_errors=True)

    return ToolResult(
        tool="git-dumper",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
