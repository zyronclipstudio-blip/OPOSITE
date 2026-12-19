"""Central denylist for OPOSITE-owned infrastructure.

This is a defence-in-depth check, not a substitute for network egress controls.
Keep custom domains and dedicated IP ranges in server-side environment variables:
  OPOSITE_PROTECTED_DOMAINS=example.com,api.example.com
  OPOSITE_PROTECTED_IPS=203.0.113.10,2001:db8::/32
"""
from __future__ import annotations

import contextvars
import hashlib
import ipaddress
import logging
import os
from urllib.parse import urlsplit

# Known deployment hostnames from the current OPOSITE configuration.
# Add every production/custom alias here or through OPOSITE_PROTECTED_DOMAINS.
_DEFAULT_PROTECTED_DOMAINS = {
    "oposite-site.vercel.app",
    "oposite-site-zyronclipstudio-blip.vercel.app",
    "oposite-site-git-main-zyronclipstudio-blip.vercel.app",
    "oposite-backend-production.up.railway.app",
    "oposite-tools.railway.internal",
}

# The registry sets this while an adapter runs. The remote worker receives
# the same target separately and repeats the denylist check before spawning.
ACTIVE_TARGET: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "oposite_active_tool_target", default=None
)


def _csv_values(name: str) -> set[str]:
    return {
        item.strip().rstrip(".").lower()
        for item in os.environ.get(name, "").split(",")
        if item.strip()
    }


def _normalize_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _extract_host(target: str) -> str:
    value = str(target or "").strip()
    if not value:
        return ""
    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        return _normalize_host(parsed.hostname or "")
    except ValueError:
        return ""


def _protected_networks() -> tuple[ipaddress._BaseNetwork, ...]:
    networks = []
    for value in _csv_values("OPOSITE_PROTECTED_IPS"):
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            # Invalid configuration must not crash tool execution. The
            # deployment health check should separately validate env config.
            continue
    return tuple(networks)


def is_protected_target(target: str | None) -> bool:
    """Return True for OPOSITE identity, registered domains, or protected IPs.

    Matching is hostname-based so a local uploaded path containing the word
    'oposite' is not accidentally rejected.
    """
    host = _extract_host(target or "")
    if not host:
        return False

    # The brand marker is intentionally broad and case-insensitive. This
    # catches alternate domains whose hostname still identifies OPOSITE.
    if "oposite" in host:
        return True

    domains = _DEFAULT_PROTECTED_DOMAINS | _csv_values("OPOSITE_PROTECTED_DOMAINS")
    if any(host == domain or host.endswith("." + domain) for domain in domains):
        return True

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False

    return any(address.version == network.version and address in network
               for network in _protected_networks())


def protected_target_message() -> str:
    return "This target belongs to OPOSITE infrastructure and is permanently blocked.";



def record_blocked_attempt(target: str | None, source: str) -> None:
    """Record a blocked attempt without writing the raw target to logs.

    A stable one-way fingerprint supports correlation while avoiding disclosure
    of potentially sensitive URLs, hostnames, or IP addresses.
    """
    value = str(target or "").strip()
    fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    logging.getLogger("oposite.guardian").warning(
        "Protected target blocked source=%s target_fingerprint=%s",
        str(source or "unknown")[:64],
        fingerprint,
    )


def command_targets_protected_asset(command: list[str]) -> bool:
    """Reject protected assets even when a caller lies about ExecuteIn.target.

    Scanner arguments commonly embed destinations as --url=https://host,
    host:port, or a bare hostname. Check each argument and its value after
    common flag separators; this is a second guard, not a replacement for
    signed job envelopes or network egress filtering.
    """
    for argument in command:
                value = str(argument).strip().strip(chr(34) + chr(39))
        candidates = [value]
        for separator in ("=", ",", ";"):
            if separator in value:
                                candidates.extend(part.strip().strip(chr(34) + chr(39)) for part in value.split(separator))
        for candidate in candidates:
            if is_protected_target(candidate):
                return True
    return False


def text_targets_protected_asset(value: str | None) -> bool:
    """Inspect newline/whitespace-delimited stdin payloads for protected hosts."""
    if not value:
        return False
    return command_targets_protected_asset(str(value).split())
