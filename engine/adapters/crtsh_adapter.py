"""Adapter for crt.sh - certificate transparency log lookup.

Looks up every publicly-logged TLS certificate ever issued for a
domain (via crt.sh's free, public certificate transparency search) -
often reveals subdomains and internal hostnames that were only ever
exposed because a certificate was issued for them, even if the site
itself was never crawled or linked anywhere.
"""

import json
import urllib.request
import urllib.parse

from .base import ToolResult


def scan(target: str) -> ToolResult:
    url = f"https://crt.sh/?q={urllib.parse.quote('%.' + target)}&output=json"
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except Exception as e:
        return ToolResult(
            tool="crtsh", target=target, ok=False, raw_output="",
            error=f"Couldn't reach crt.sh: {e}",
        )

    names = set()
    try:
        data = json.loads(raw) if raw.strip() else []
        for entry in data:
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lower()
                if name and not name.startswith("*."):
                    names.add(name)
    except Exception:
        return ToolResult(
            tool="crtsh", target=target, ok=False, raw_output=raw,
            error="crt.sh's response could not be parsed.",
        )

    findings = sorted(names) if names else [f"No certificates found on crt.sh for {target}."]

    return ToolResult(
        tool="crtsh", target=target, ok=True,
        raw_output=raw[:5000], findings=findings[:200],
    )
