"""Passive certificate-transparency lookup for a DNS domain."""

import ipaddress
import json
import re
import time
import urllib.parse
import urllib.request

from .base import ToolResult

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _normalize_domain(target: str) -> str | None:
    value = str(target or "").strip().lower().rstrip(".")
    if not value or "://" in value or "/" in value or ":" in value or any(ch.isspace() for ch in value):
        return None
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = value.split(".")
    if len(labels) < 2 or len(value) > 253:
        return None
    if any(len(label) > 63 or not _LABEL.fullmatch(label) for label in labels):
        return None
    return value


def _in_domain(name: str, domain: str) -> bool:
    candidate = name.strip().lower().rstrip(".")
    return bool(candidate and not candidate.startswith("*.") and (
        candidate == domain or candidate.endswith("." + domain)
    ))


def scan(target: str) -> ToolResult:
    domain = _normalize_domain(target)
    if not domain:
        return ToolResult(
            tool="crtsh", target=target, ok=False, raw_output="",
            error="Enter a DNS domain such as example.com. URLs, IP addresses, and paths are not accepted.",
        )
    url = f"https://crt.sh/?q={urllib.parse.quote('%.' + domain)}&output=json"
    raw, source = "", "crt.sh"
    for attempt in range(2):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "OPOSITE-local-desktop"})
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read(2_000_001).decode("utf-8", errors="replace")
            if len(raw) > 2_000_000:
                return ToolResult(
                    tool="crtsh", target=target, ok=False, raw_output="",
                    error="The certificate provider returned an unexpectedly large response.",
                )
            break
        except Exception:
            if attempt == 0:
                time.sleep(1)
    else:
        fallback_url = (
            "https://api.certspotter.com/v1/issuances?"
            + urllib.parse.urlencode({
                "domain": domain, "include_subdomains": "true",
                "expand": "dns_names", "match_wildcards": "true",
            })
        )
        try:
            request = urllib.request.Request(fallback_url, headers={"User-Agent": "OPOSITE-local-desktop"})
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read(2_000_001).decode("utf-8", errors="replace")
            if len(raw) > 2_000_000:
                return ToolResult(
                    tool="crtsh", target=target, ok=False, raw_output="",
                    error="The fallback certificate provider returned an unexpectedly large response.",
                )
            source = "Cert Spotter"
        except Exception:
            return ToolResult(
                tool="crtsh", target=target, ok=False, raw_output="",
                error="Certificate-transparency providers are unavailable. Check the internet connection and try again.",
            )
    names = set()
    try:
        data = json.loads(raw) if raw.strip() else []
        if not isinstance(data, list):
            raise ValueError("Expected a JSON array")
        for entry in data:
            if not isinstance(entry, dict):
                continue
            candidates = (
                str(entry.get("name_value", "")).splitlines()
                if source == "crt.sh" else entry.get("dns_names", [])
            )
            if not isinstance(candidates, list):
                continue
            for name in candidates:
                name = str(name).strip().lower()
                if _in_domain(name, domain):
                    names.add(name)
    except (TypeError, ValueError, AttributeError):
        return ToolResult(
            tool="crtsh", target=target, ok=False, raw_output=raw[:5000],
            error=f"{source}'s response could not be parsed.",
        )
    findings = sorted(names) if names else [f"No matching certificates found for {domain}."]
    return ToolResult(
        tool="crtsh", target=target, ok=True,
        raw_output=raw[:5000], findings=findings[:200],
    )
