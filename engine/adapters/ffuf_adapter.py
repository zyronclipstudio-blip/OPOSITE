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

# Small, bundled profiles. These deliberately avoid huge community wordlists,
# credential payloads, exploit strings, and unbounded fuzzing.
_WORDLIST_PROFILES = {
    "api": [
        "api", "v1", "v2", "v3", "graphql", "rest", "docs", "swagger",
        "openapi.json", "redoc", "health", "status", "metrics", "version",
        "users", "accounts", "auth", "login", "logout", "search",
    ],
    "admin": [
        "admin", "administrator", "dashboard", "manage", "management",
        "console", "control", "backend", "login", "logout", "portal",
        "staff", "user", "users", "settings", "config", "status",
    ],
    "backup": [
        "backup", "backups", "archive", "archives", "old", "legacy",
        "dump", "db", "database", "export", "restore", "snapshot",
        "config", "settings", "logs", "tmp", "temp",
    ],
}

_EXTENSION_PROFILES = {
    "web": ["html", "htm", "php", "asp", "aspx"],
    "scripts": ["js", "json", "xml"],
    "backup": ["bak", "old", "zip", "tar", "gz"],
}


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("ffuf"):
        return ToolResult(
            tool="ffuf", target=target, ok=False, raw_output="",
            error=(
                "ffuf is not installed. See: github.com/ffuf/ffuf "
                "(go install github.com/ffuf/ffuf/v2@latest)"
            ),
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"wordlist_profile", "extension_profile", "rate_per_second"}:
        return ToolResult(tool="ffuf", target=target, ok=False, raw_output="", error="Unsupported ffuf options were supplied.")

    wordlist_profile = options.get("wordlist_profile", "default")
    extension_profile = options.get("extension_profile")
    rate = options.get("rate_per_second")
    if not isinstance(wordlist_profile, str) or wordlist_profile not in {"default", *_WORDLIST_PROFILES}:
        return ToolResult(tool="ffuf", target=target, ok=False, raw_output="", error="Choose the default, API, admin, or backup ffuf wordlist profile.")
    if extension_profile is not None and (
        not isinstance(extension_profile, str) or extension_profile not in _EXTENSION_PROFILES
    ):
        return ToolResult(tool="ffuf", target=target, ok=False, raw_output="", error="Choose the web, scripts, or backup extension profile.")
    if rate is not None and (isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 20):
        return ToolResult(tool="ffuf", target=target, ok=False, raw_output="", error="ffuf rate must be between 1 and 20 requests per second.")

    wordlist = _DEFAULT_WORDLIST if wordlist_profile == "default" else _WORDLIST_PROFILES[wordlist_profile]
    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    wordlist_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False
        ) as wl:
            wl.write("\n".join(wordlist))
            wordlist_path = wl.name

        output_path = wordlist_path + ".json"

        try:
            proc = run(
                [
                    "ffuf", "-u", f"{base_url}/FUZZ",
                    "-w", wordlist_path,
                    "-mc", "200,301,302,403",
                    *(["-e", ",".join("." + ext for ext in _EXTENSION_PROFILES[extension_profile])] if extension_profile else []),
                    *(["-rate", str(rate), "-t", "10"] if rate is not None else []),
                    "-o", output_path, "-of", "json",
                    "-s",  # silent mode, we read the JSON output instead
                ],
                timeout=120 if extension_profile or (wordlist_profile != "default") else 90,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="ffuf", target=target, ok=False, raw_output="",
                error="The directory scan exceeded its configured time limit and was stopped.",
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
