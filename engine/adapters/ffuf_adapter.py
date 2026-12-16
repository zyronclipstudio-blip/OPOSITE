"""Adapter for ffuf - fast web fuzzer, used here for directory/file discovery."""

import json
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run

# A small, common wordlist bundled with OPOSITE so a basic scan works
# out of the box without requiring the user to hunt down SecLists
# themselves. Kept intentionally short for a fast everyday check.
_DEFAULT_WORDLIST = [
    "admin", "login", "wp-admin", "api", "backup", "config", "test",
    "dev", "staging", ".env", ".git", "robots.txt", "sitemap.xml",
    "uploads", "assets", "static", "dashboard", "server-status",
    "phpinfo.php", "readme.md",
]


def scan(target: str) -> ToolResult:
    if not check_binary("ffuf"):
        return ToolResult(
            tool="ffuf", target=target, ok=False, raw_output="",
            error=(
                "ffuf is not installed. See: github.com/ffuf/ffuf "
                "(go install github.com/ffuf/ffuf/v2@latest)"
            ),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    wordlist_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False
        ) as wl:
            wl.write("\n".join(_DEFAULT_WORDLIST))
            wordlist_path = wl.name

        output_path = wordlist_path + ".json"

        try:
            proc = run(
                [
                    "ffuf", "-u", f"{base_url}/FUZZ",
                    "-w", wordlist_path,
                    "-mc", "200,301,302,403",
                    "-o", output_path, "-of", "json",
                    "-s",  # silent mode, we read the JSON output instead
                ],
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="ffuf", target=target, ok=False, raw_output="",
                error="The directory scan took longer than 90 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="ffuf", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        try:
            with open(output_path) as f:
                data = json.load(f)
                for item in data.get("results", []):
                    findings.append({
                        "path": item.get("url", ""),
                        "status": item.get("status", ""),
                        "length": item.get("length", ""),
                    })
        except (FileNotFoundError, json.JSONDecodeError):
            pass  # no results is a valid outcome

        return ToolResult(
            tool="ffuf",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        for p in (wordlist_path, wordlist_path + ".json" if wordlist_path else None):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
