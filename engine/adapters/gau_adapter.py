"""Adapter for gau (GetAllUrls) - multi-source historical URL collection.

Pulls every URL multiple public archives have ever recorded for a
domain - Wayback Machine, Common Crawl, AlienVault OTX, and urlscan.io
all at once. Complements waybackurls (which only covers the Wayback
Machine) with a wider net of sources, so URLs one archive missed can
still turn up here.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("gau"):
        return ToolResult(
            tool="gau", target=target, ok=False, raw_output="",
            error=("gau is not installed. Install with: go install -v "
                   "github.com/lc/gau/v2/cmd/gau@latest"),
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"providers", "blacklist_profile", "collapse_parameters", "include_subdomains", "threads"}:
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error="Unsupported gau options were supplied.")
    allowed_providers = {"wayback", "commoncrawl", "otx", "urlscan"}
    providers = options.get("providers")
    blacklist_profiles = {
        "images": "jpg,jpeg,png,gif,webp,ico",
        "static": "jpg,jpeg,png,gif,webp,ico,css,woff,woff2,ttf,svg",
        "archives": "zip,tar,gz,bak,old",
    }
    blacklist_profile = options.get("blacklist_profile")
    collapse_parameters = options.get("collapse_parameters", False)
    include_subdomains = options.get("include_subdomains", True)
    threads = options.get("threads")
    if providers is not None and (
        not isinstance(providers, list)
        or not providers
        or any(not isinstance(item, str) or item not in allowed_providers for item in providers)
        or len(providers) != len(set(providers))
    ):
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error="Choose gau providers from Wayback, Common Crawl, OTX, or URLScan.")
    if blacklist_profile is not None and (
        not isinstance(blacklist_profile, str) or blacklist_profile not in blacklist_profiles
    ):
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error="Choose the images, static, or archives extension blacklist profile.")
    if not isinstance(collapse_parameters, bool) or not isinstance(include_subdomains, bool):
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error="gau URL-collapse and subdomain options must be true or false.")
    if threads is not None and (
        isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 3
    ):
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error="gau worker count must be between 1 and 3.")

    command = ["gau"]
    if providers:
        command.extend(["--providers", ",".join(providers)])
    if blacklist_profile:
        command.extend(["--blacklist", blacklist_profiles[blacklist_profile]])
    if collapse_parameters:
        command.append("--fp")
    if include_subdomains:
        command.append("--subs")
    if threads is not None:
        command.extend(["--threads", str(threads)])
    command.append(target)
    timeout = 90 if not options else 180 if providers and len(providers) > 2 else 120

    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gau", target=target, ok=False, raw_output="",
            error="The archive URL search exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gau", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()][:200]
    if not findings:
        findings.append(f"No archived URLs found across sources for {target}.")

    return ToolResult(
        tool="gau",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
