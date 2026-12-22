"""Adapter for crt.sh - certificate transparency log lookup.

Looks up every publicly-logged TLS certificate ever issued for a
domain (via crt.sh's free, public certificate transparency search) -
often reveals subdomains and internal hostnames that were only ever
exposed because a certificate was issued for them, even if the site
itself was never crawled or linked anywhere.
"""

import json
import time
import urllib.request
import urllib.parse

from .base import ToolResult


def scan(target: str) -> ToolResult:
    url = f"https://crt.sh/?q={urllib.parse.quote('%.' + target)}&output=json"
    raw = ""
    source = "crt.sh"
    last_error = None
    for attempt in range(2):
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                raw = response.read().decode("utf-8", errors="replace")
            break
        except Exception as exc:
            last_error = exc
            if attempt == 0:
                time.sleep(1)
    else:
        # crt.sh can intermittently return gateway errors. Use a second
        # public CT index rather than reporting a transient outage as no data.
        fallback_url = (
            "https://api.certspotter.com/v1/issuances?"
            + urllib.parse.urlencode({
                "domain": target,
                "include_subdomains": "true",
                "expand": "dns_names",
                "match_wildcards": "true",
            })
        )
        try:
            with urllib.request.urlopen(fallback_url, timeout=20) as response:
                raw = response.read().decode("utf-8", errors="replace")
            source = "Cert Spotter"
        except Exception as fallback_error:
            return ToolResult(
                tool="crtsh", target=target, ok=False, raw_output="",
                error=f"Certificate-transparency providers unavailable (crt.sh: {last_error}; Cert Spotter: {fallback_error}).",
            )

    names = set()
    try:
        data = json.loads(raw) if raw.strip() else []
        if source == "crt.sh":
            for entry in data:
                for name in entry.get("name_value", "").splitlines():
                    name = name.strip().lower()
                    if name and not name.startswith("*."):
                        names.add(name)
        else:
            for entry in data:
                for name in entry.get("dns_names", []):
                    name = str(name).strip().lower()
                    if name and not name.startswith("*."):
                        names.add(name)
    except (TypeError, ValueError, AttributeError):
        return ToolResult(
            tool="crtsh", target=target, ok=False, raw_output=raw,
            error=f"{source}'s response could not be parsed.",
        )

    findings = sorted(names) if names else [f"No certificates found on crt.sh for {target}."]

    return ToolResult(
        tool="crtsh", target=target, ok=True,
        raw_output=raw[:5000], findings=findings[:200],
    )
