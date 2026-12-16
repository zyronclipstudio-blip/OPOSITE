"""Adapter for Photon - deep OSINT-aware web crawler.

Crawls a site like the basic crawler, but while doing so also pulls
out emails, other domains, JS files, and form fields it comes
across - a richer pass for when you want more than just a list of
pages.
"""

import json
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("photon", "photon.py"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="photon", target=target, ok=False, raw_output="",
            error="Photon is not installed. Install from: https://github.com/s0md3v/Photon",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    out_dir = tempfile.mkdtemp(prefix="oposite_photon_")

    try:
        proc = run([binary, "-u", base_url, "-l", "2", "--output", out_dir], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="photon", target=target, ok=False, raw_output="",
            error="The deep crawl took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="photon", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        for name in os.listdir(out_dir):
            path = os.path.join(out_dir, name)
            if name.endswith(".json") or name in ("emails.txt", "js.txt", "forms.txt"):
                try:
                    with open(path) as f:
                        for line in f.readlines()[:20]:
                            line = line.strip()
                            if line:
                                findings.append(f"{name}: {line}")
                except OSError:
                    pass
    except OSError:
        pass

    if not findings:
        findings.append("Crawl completed, but no extra artifacts (emails/JS/forms) were found.")

    return ToolResult(
        tool="photon",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
