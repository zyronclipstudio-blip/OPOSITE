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
import re
import socket
from urllib.parse import urlsplit

# Known deployment hostnames from the current OPOSITE configuration.
# Add every production/custom alias here or through OPOSITE_PROTECTED_DOMAINS.
_DEFAULT_PROTECTED_DOMAINS = {
    "oposite-site.vercel.app",
    "oposite-site-zyronclipstudio-blip.vercel.app",
    "oposite-site-git-main-zyronclipstudio-blip.vercel.app",
    "oposite-backend-production.up.railway.app",
    "oposite-production.up.railway.app",
    "oposite.railway.internal",
    "oposite-zap.railway.internal",
    "oposite-tools.railway.internal",
    "oposite-zap-tools.railway.internal",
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


def _parse_ip_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IP literals and legacy numeric IPv4 forms.

    Some URL/network stacks accept shortened, integer, hexadecimal, and octal
    IPv4 representations. Python's ipaddress parser intentionally rejects those,
    so use inet_aton as a compatibility parser and normalize the result.
    """
    candidate = value.strip().strip("[]")
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(candidate))
    except (OSError, ValueError):
        return None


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



_NON_PUBLIC_HOST_SUFFIXES = (
    ".localhost", ".local", ".internal", ".lan", ".home.arpa",
)
_NON_PUBLIC_HOSTS = {"localhost", "oposite", "oposite-tools", "oposite-zap"}
_FILE_SUFFIXES = {
    ".apk", ".aab", ".cer", ".conf", ".crt", ".csv", ".dex", ".env",
    ".go", ".gradle", ".gz", ".html", ".ipa", ".jar", ".java", ".js",
    ".json", ".key", ".lock", ".md", ".pem", ".php", ".py", ".rb",
    ".sh", ".sql", ".tf", ".toml", ".ts", ".txt", ".xml", ".yaml",
    ".yml", ".zip",
}
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def _is_dns_hostname(host: str) -> bool:
    if not host or "/" in host or "\\" in host:
        return False
    if _parse_ip_address(host) is not None:
        return False
    if host.rsplit(".", 1)[-1] and "." in host:
        if "." + host.rsplit(".", 1)[-1].lower() in _FILE_SUFFIXES:
            return False
    return bool(_HOSTNAME_RE.fullmatch(host))


def _is_explicit_local_path(value: str) -> bool:
    """Recognize unambiguous local path syntax, not arbitrary host/path strings."""
    if "://" in value or value.startswith("//") or value.startswith("\\\\"):
        return False
    return (
        value.startswith(("/", "./", "../", "~/"))
        or bool(re.match(r"^[A-Za-z]:[\\/]", value))
    )


def _resolves_to_non_public_ip(host: str) -> bool:
    """Resolve immediately before execution and reject any private/reserved answer.

    This narrows DNS-rebinding exposure but does not replace an outbound firewall:
    a hostname can change its DNS answer after this check and before a tool connects.
    """
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        # If a hostname cannot be verified as public, fail closed. A tool could
        # not reliably reach it either, and private split-horizon DNS is unsafe.
        return True

    addresses = set()
    for record in records:
        try:
            address = ipaddress.ip_address(str(record[4][0]).split("%", 1)[0])
        except (ValueError, IndexError, TypeError):
            continue
        addresses.add(address)
        if not address.is_global:
            return True
    return not addresses


def is_non_public_ip_target(target: str | None) -> bool:
    """Reject private/reserved IP literals, local-only names, and unsafe DNS answers.

    DNS is resolved at the backend and again by the worker immediately before
    process execution. A network-level egress firewall is still required to close
    the DNS-rebinding time-of-check/time-of-use gap completely.
    """
    value = str(target or "").strip()
    if not value:
        return False
    if _is_explicit_local_path(value):
        return False

    address = _parse_ip_address(value)
    if address is not None:
        return not address.is_global

    host = _extract_host(value)
    if not host:
        return False
    if host in _NON_PUBLIC_HOSTS or any(host.endswith(suffix) for suffix in _NON_PUBLIC_HOST_SUFFIXES):
        return True

    address = _parse_ip_address(host)
    if address is not None:
        return not address.is_global

    if not _is_dns_hostname(host):
        # Single-label names and malformed host/path strings can refer to
        # private Docker/cloud DNS. Only explicit paths (handled above) and
        # bare filenames are exempt from hostname validation.
        suffix = "." + host.rsplit(".", 1)[-1].lower() if "." in host else ""
        is_bare_filename = "/" not in value and chr(92) not in value
        if is_bare_filename and suffix in _FILE_SUFFIXES:
            return False
        return True
    return _resolves_to_non_public_ip(host)


_TARGET_ARGUMENT_NAMES = {
    "-u", "--url", "--uri", "--target", "--targets", "--host",
    "--hostname", "--domain", "--domain-name", "--ip", "--ip-address",
    "--address", "--endpoint", "--server", "--site",
}


def _looks_like_network_target(value: str) -> bool:
    """Avoid treating ordinary CLI flags, ports, and text values as hostnames."""
    candidate = value.strip().strip(chr(34) + chr(39))
    if not candidate:
        return False
    if "://" in candidate or candidate.startswith("["):
        return True
    # A lone decimal value is commonly a port, count, or timeout. It is
    # treated as a legacy integer-form IP only when supplied via an explicit
    # target option above.
    if candidate.isdecimal():
        return False
    if _parse_ip_address(candidate) is not None:
        return True
    host = _extract_host(candidate)
    return (
        "." in host
        or host in _NON_PUBLIC_HOSTS
        or any(host.endswith(suffix) for suffix in _NON_PUBLIC_HOST_SUFFIXES)
    )


def _target_option_name(value: str) -> str:
    return value.split("=", 1)[0].strip().lower()


def command_targets_non_public_ip(command: list[str]) -> bool:
    """Reject private targets in explicit target arguments without parsing flags as hosts.

    CLI arguments include ordinary values such as -sV, 443, and GET.
    Passing every token to is_non_public_ip_target mistakes those values
    for invalid single-label hostnames or legacy numeric IPs.
    Inspect explicit target options and network-looking values only.
    """
    expect_target_value = False

    for argument in command:
        value = str(argument).strip().strip(chr(34) + chr(39))
        if not value:
            continue

        key = _target_option_name(value)
        if key in _TARGET_ARGUMENT_NAMES and "=" not in value:
            expect_target_value = True
            continue

        if "=" in value:
            option, candidate = value.split("=", 1)
            option = option.strip().lower()
            if option in _TARGET_ARGUMENT_NAMES:
                candidates = [part.strip().strip(chr(34) + chr(39)) for part in re.split(r"[,;]", candidate)]
                if any(part and is_non_public_ip_target(part) for part in candidates):
                    return True
                expect_target_value = False
                continue

            # Scanner-specific argument bundles can contain nested values
            # such as url=https://host.
            if command_targets_non_public_ip([candidate]):
                return True
            expect_target_value = False
            continue

        if expect_target_value:
            candidates = [part.strip().strip(chr(34) + chr(39)) for part in re.split(r"[,;]", value)]
            if any(part and is_non_public_ip_target(part) for part in candidates):
                return True
            expect_target_value = False
            continue

        if value.startswith("-"):
            expect_target_value = False
            continue

        if _looks_like_network_target(value) and is_non_public_ip_target(value):
            return True

    return False


def text_targets_non_public_ip(value: str | None) -> bool:
    """Inspect newline/whitespace-delimited stdin for private targets."""
    return bool(value) and command_targets_non_public_ip(str(value).split())


def non_public_target_message() -> str:
    return (
        "Hosted OPOSITE cannot scan private, loopback, link-local, or local-only "
        "targets. Use the desktop app for an authorized local lab."
    )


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

    address = _parse_ip_address(host)
    if address is None:
        return False

    return any(address.version == network.version and address in network
               for network in _protected_networks())


def protected_target_message() -> str:
    return "This target belongs to OPOSITE infrastructure and is permanently blocked."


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
    """Reject protected assets embedded in scanner arguments."""
    for argument in command:
        value = str(argument).strip().strip(chr(34) + chr(39))
        candidates = [value]
        for separator in ("=", ",", ";"):
            if separator in value:
                candidates.extend(
                    part.strip().strip(chr(34) + chr(39))
                    for part in value.split(separator)
                )
        for candidate in candidates:
            if is_protected_target(candidate):
                return True
    return False


def text_targets_protected_asset(value: str | None) -> bool:
    """Inspect newline/whitespace-delimited stdin payloads for protected hosts."""
    if not value:
        return False
    return command_targets_protected_asset(str(value).split())
