"""Adapter for SSRFmap - Server-Side Request Forgery (SSRF) testing.

Tests whether a target's input can be used to make the server send
requests to places it shouldn't - internal services, cloud metadata
endpoints, or anywhere else that isn't meant to be reachable from
outside. This is an ACTIVE, intrusive test - Guardian always
requires confirmation and scope authorization, and it's Pro-tier
given how much more setup and risk this carries than simpler tests.
"""

import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    binary = None
    for name in ("ssrfmap", "ssrfmap.py"):
        if check_binary(name):
            binary = name
            break
    if binary is None:
        return ToolResult(
            tool="ssrfmap", target=target, ok=False, raw_output="",
            error="SSRFmap is not installed. Install from: https://github.com/swisskyrepo/SSRFmap",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    domain = base_url.split("//", 1)[-1].split("/")[0]

    # SSRFmap needs a raw HTTP request file with the injection point
    # marked as SSRF. We build the simplest possible case: a GET request
    # with a "url" query parameter, which is the single most common SSRF
    # entry point in the wild.
    request_text = (
        f"GET /?url=SSRF HTTP/1.1\r\n"
        f"Host: {domain}\r\n"
        f"User-Agent: oposite\r\n"
        f"Connection: close\r\n\r\n"
    )

    request_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tmp:
            tmp.write(request_text)
            request_path = tmp.name

        try:
            proc = run(
                [binary, "-r", request_path, "-p", "url", "--modules", "readfiles"],
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="ssrfmap", target=target, ok=False, raw_output="",
                error="The SSRF test took longer than 90 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="ssrfmap", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line and ("vulnerab" in line.lower() or "success" in line.lower()):
                findings.append(line)

        if not findings:
            findings.append(
                "No SSRF found with the default 'url' parameter guess. SSRFmap only "
                "checked the most common entry point - a parameter with a different "
                "name wouldn't be caught by this quick pass."
            )

        return ToolResult(
            tool="ssrfmap",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        if request_path and os.path.exists(request_path):
            try:
                os.remove(request_path)
            except OSError:
                pass
