"""Adapter for gobuster (vhost mode) - virtual host discovery.

Checks for other websites hiding on the same server/IP under
different hostnames (virtual hosts) - often used to host internal
or staging versions of a site that aren't meant to be found.
"""

import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run

# A small bundled wordlist so this works without requiring SecLists -
# same approach as the directory_scan (ffuf) adapter.
_DEFAULT_VHOST_WORDLIST = [
    "www", "dev", "staging", "stage", "test", "uat", "qa", "admin", "api",
    "internal", "intranet", "beta", "demo", "old", "backup", "preprod",
    "sandbox", "vpn", "mail", "portal",
]


def scan(target: str) -> ToolResult:
    if not check_binary("gobuster"):
        return ToolResult(
            tool="gobuster", target=target, ok=False, raw_output="",
            error="gobuster is not installed. Install with: sudo apt install gobuster",
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    wordlist_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False
        ) as tmp:
            tmp.write("\n".join(_DEFAULT_VHOST_WORDLIST))
            wordlist_path = tmp.name

        try:
            proc = run(
                ["gobuster", "vhost", "-u", base_url, "--append-domain",
                 "-w", wordlist_path, "-q"],
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="gobuster", target=target, ok=False, raw_output="",
                error="The virtual host scan took longer than 120 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="gobuster", target=target, ok=False, raw_output="", error=str(e))

        findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if not findings:
            findings.append("No additional virtual hosts found.")

        return ToolResult(
            tool="gobuster",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        if wordlist_path and os.path.exists(wordlist_path):
            try:
                os.remove(wordlist_path)
            except OSError:
                pass
