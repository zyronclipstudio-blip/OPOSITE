"""Adapter for Hydra - login brute forcing.

Tests a login form or service against common username/password
combinations to see if weak credentials are accepted. This is an
ACTIVE, intrusive, higher-risk test - Guardian always requires
confirmation and scope authorization, and this is a Pro-tier tool
given how easily it can be misused outside authorized testing.
"""

import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run

# A small, well-known default credential list bundled in, so this works
# without requiring an external wordlist file.
_DEFAULT_USERS = ["admin", "root", "test", "user"]
_DEFAULT_PASSWORDS = ["admin", "password", "123456", "root", "changeme"]


def scan(target: str) -> ToolResult:
    if not check_binary("hydra"):
        return ToolResult(
            tool="hydra", target=target, ok=False, raw_output="",
            error="hydra is not installed. Install with: sudo apt install hydra",
        )

    domain = target.replace("http://", "").replace("https://", "").split("/")[0]
    user_path = pass_path = None

    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tmp:
            tmp.write("\n".join(_DEFAULT_USERS))
            user_path = tmp.name
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tmp:
            tmp.write("\n".join(_DEFAULT_PASSWORDS))
            pass_path = tmp.name

        try:
            # http-get is the safest, most generic default - a login form
            # needing a specific path would need the user to specify it.
            proc = run(
                ["hydra", "-L", user_path, "-P", pass_path, "-f", domain, "http-get"],
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="hydra", target=target, ok=False, raw_output="",
                error="The login test took longer than 120 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="hydra", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line and "login:" in line.lower() and "password:" in line.lower():
                findings.append(line)

        if not findings:
            findings.append("No weak credentials found with the default username/password list.")

        return ToolResult(
            tool="hydra",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        for path in (user_path, pass_path):
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
