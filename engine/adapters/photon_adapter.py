"""Adapter for Photon - deep OSINT-aware web crawler.

Crawls a site like the basic crawler, but while doing so also pulls
out emails, other domains, JS files, and form fields it comes
across - a richer pass for when you want more than just a list of
pages.
"""

import json
import os
import subprocess
import shutil
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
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

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"depth", "threads", "wayback", "only_urls"}:
        return ToolResult(tool="photon", target=target, ok=False, raw_output="", error="Unsupported Photon options were supplied.")
    depth = options.get("depth", 2)
    threads = options.get("threads", 2)
    wayback = options.get("wayback", False)
    only_urls = options.get("only_urls", False)
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 4:
        return ToolResult(tool="photon", target=target, ok=False, raw_output="", error="Photon crawl depth must be between 1 and 4.")
    if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 4:
        return ToolResult(tool="photon", target=target, ok=False, raw_output="", error="Photon concurrency must be between 1 and 4 threads.")
    if not isinstance(wayback, bool) or not isinstance(only_urls, bool):
        return ToolResult(tool="photon", target=target, ok=False, raw_output="", error="Photon archive and URL-only options must be true or false.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    out_dir = tempfile.mkdtemp(prefix="oposite_photon_")
    command = [binary, "-u", base_url, "-l", str(depth), "--output", out_dir]
    if options:
        command.extend(["-t", str(threads)])
    if wayback:
        command.append("--wayback")
    if only_urls:
        command.append("--only-urls")
    timeout = 120 if not options else min(240, max(120, 90 + depth * 30))

    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        shutil.rmtree(out_dir, ignore_errors=True)
        return ToolResult(
            tool="photon", target=target, ok=False, raw_output="",
            error="The deep crawl exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        shutil.rmtree(out_dir, ignore_errors=True)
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

    result = ToolResult(
        tool="photon",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
    shutil.rmtree(out_dir, ignore_errors=True)
    return result
