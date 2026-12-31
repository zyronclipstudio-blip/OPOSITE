"""Adapter for Shodan InternetDB - free, no-key exposure lookup.

Looks up what Shodan's internet-wide scanning has already seen on a
given IP address: open ports, known vulnerabilities (CVEs) already
associated with it, and detected hostnames. This is Shodan's free,
public InternetDB API - no account or API key needed - so it's purely
a passive lookup of data Shodan already collected, not a new scan of
the target.
"""

import json
import socket
import urllib.request
import urllib.error

from .base import ToolResult


def scan(target: str) -> ToolResult:
    # Resolve a domain to an IP first, since InternetDB is IP-only.
    ip = target
    try:
        socket.inet_aton(target)
    except OSError:
        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror as e:
            return ToolResult(
                tool="internetdb", target=target, ok=False, raw_output="",
                error=f"Couldn't resolve '{target}' to an IP address: {e}",
            )

    url = f"https://internetdb.shodan.io/{ip}"
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return ToolResult(
                tool="internetdb", target=target, ok=True, raw_output="",
                findings=[f"Shodan has no recorded data for {ip} ({target})."],
            )
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output="",
            error=f"Lookup failed: HTTP {e.code}",
        )
    except Exception as e:
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output="",
            error=f"Couldn't reach Shodan's InternetDB: {e}",
        )

    findings = []
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object.")
        for field in ("ports", "vulns", "hostnames", "tags"):
            if field in data and not isinstance(data[field], list):
                raise ValueError(f"Expected '{field}' to be a list.")
        ports = data.get("ports", [])
        if ports:
            findings.append(f"Open ports Shodan has seen: {', '.join(str(p) for p in ports)}")
        cves = data.get("vulns", [])
        if cves:
            findings.append(f"Known CVEs already associated with this IP: {', '.join(str(cve) for cve in cves)}")
        hostnames = data.get("hostnames", [])
        if hostnames:
            findings.append(f"Hostnames on record: {', '.join(str(name) for name in hostnames)}")
        tags = data.get("tags", [])
        if tags:
            findings.append(f"Tags: {', '.join(str(tag) for tag in tags)}")
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output=raw,
            error=f"Shodan InternetDB returned an invalid response: {exc}",
        )

    if not findings:
        findings.append(f"No open ports or known issues on record for {ip}.")

    return ToolResult(tool="internetdb", target=target, ok=True, raw_output=raw, findings=findings)
