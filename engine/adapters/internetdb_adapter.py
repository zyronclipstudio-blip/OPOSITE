"""Passive lookup of public IP data already collected by Shodan InternetDB."""

import ipaddress
import json
import re
import socket
import urllib.error
import urllib.request

from .base import ToolResult

_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _public_ipv4(target: str) -> tuple[str | None, str]:
    value = str(target or "").strip().rstrip(".").lower()
    if not value or "://" in value or "/" in value or any(ch.isspace() for ch in value):
        return None, "Enter a public IPv4 address or a plain DNS hostname."
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return None, "The hostname is not valid."
        labels = value.split(".")
        if len(labels) < 2 or len(value) > 253 or any(
            len(label) > 63 or not _DOMAIN_LABEL.fullmatch(label) for label in labels
        ):
            return None, "Enter a valid public IPv4 address or DNS hostname."
        try:
            parsed = ipaddress.ip_address(socket.gethostbyname(value))
        except OSError:
            return None, f"Could not resolve '{value}' to an IPv4 address."
    if parsed.version != 4:
        return None, "Shodan InternetDB accepts IPv4 addresses only."
    if not parsed.is_global:
        return None, "Private, loopback, reserved, and non-public IP addresses are not sent to Shodan."
    return str(parsed), ""


def scan(target: str) -> ToolResult:
    ip, error = _public_ipv4(target)
    if error:
        return ToolResult(tool="internetdb", target=target, ok=False, raw_output="", error=error)
    request = urllib.request.Request(
        f"https://internetdb.shodan.io/{ip}",
        headers={"User-Agent": "OPOSITE-local-desktop"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read(1_000_001).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return ToolResult(
                tool="internetdb", target=target, ok=True, raw_output="",
                findings=[f"Shodan has no recorded data for {ip} ({target})."],
            )
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output="",
            error=f"Shodan InternetDB returned HTTP {exc.code}.",
        )
    except Exception:
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output="",
            error="Could not reach Shodan InternetDB. Check the internet connection and try again.",
        )
    if len(raw) > 1_000_000:
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output="",
            error="Shodan returned an unexpectedly large response; the lookup was stopped.",
        )
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object")
    except (TypeError, ValueError):
        return ToolResult(
            tool="internetdb", target=target, ok=False, raw_output=raw[:2000],
            error="Shodan's response could not be parsed.",
        )
    findings = []
    for field, label in (
        ("ports", "Open ports already observed by Shodan"),
        ("vulns", "Known CVEs already associated with this IP"),
        ("hostnames", "Hostnames on record"),
        ("tags", "Shodan tags"),
    ):
        values = data.get(field, [])
        if isinstance(values, list) and values:
            safe_values = [str(item) for item in values[:100] if item is not None]
            if safe_values:
                findings.append(f"{label}: {', '.join(safe_values)}")
    if not findings:
        findings.append(f"No open ports or known issues are on record for {ip}.")
    return ToolResult(
        tool="internetdb", target=target, ok=True,
        raw_output=raw[:5000], findings=findings,
    )
