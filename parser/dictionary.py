"""
OPOSITE Phrase Dictionary
-------------------------
Deterministic English-phrase -> intent mapping.
No free-form NL-to-shell execution: every supported phrase maps to
a known, structured Intent. Unmatched input is rejected, not guessed.
"""

from dataclasses import dataclass, field
from typing import Optional
import re


@dataclass
class Intent:
    tool: str                  # logical tool name, e.g. "subdomain_scan"
    target: Optional[str]      # domain / IP / URL extracted from input
    description: str           # human-readable summary for the preview
    risk: str                  # "passive" | "active" | "intrusive"
    raw_phrase: str = ""
    extra: dict = field(default_factory=dict)


# Each entry: (regex pattern, tool name, description template, risk level)
# Patterns are intentionally simple and explicit — no fuzzy LLM guessing.
_PATTERNS = [
    (
        r"^(find|enumerate|discover)\s+subdomains?\s+(for|on|of)\s+(?P<target>\S+)$",
        "subdomain_scan",
        "Enumerate subdomains for {target}",
        "passive",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+open\s+ports$",
        "port_scan",
        "Scan {target} for open ports and services",
        "active",
    ),
    (
        r"^(find|check for|look for)\s+exposed\s+(services|directories)\s+on\s+(?P<target>\S+)$",
        "directory_scan",
        "Discover exposed directories/files on {target}",
        "active",
    ),
    (
        r"^(check|scan|test)\s+(?P<target>\S+)\s+for\s+(common\s+)?(web\s+)?vulnerabilit(y|ies)$",
        "vuln_scan",
        "Run templated vulnerability checks against {target}",
        "active",
    ),
    (
        r"^(check|test|investigate)\s+(?P<target>\S+)\s+for\s+sql\s+injection$",
        "sqli_scan",
        "Test {target} for SQL injection vulnerabilities",
        "intrusive",
    ),
    (
        r"^(check|test)\s+(?P<target>\S+)(\'s)?\s+tls\s+(config|configuration|security)$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+exposed\s+secrets$",
        "secret_scan",
        "Scan {target} repository for leaked secrets/credentials",
        "passive",
    ),
    (
        r"^generate\s+(my\s+|a\s+)?report$",
        "generate_report",
        "Generate findings report for this session",
        "passive",
    ),
    (
        r"^show\s+(me\s+)?(the\s+)?(evidence|findings|results)$",
        "show_findings",
        "Display collected findings for this session",
        "passive",
    ),
]


def parse(raw_input: str) -> Optional[Intent]:
    """
    Match raw English input against the phrase dictionary.
    Returns a structured Intent, or None if nothing matched
    (caller should show 'command not recognized', never guess).
    """
    normalized = raw_input.strip().lower().rstrip(".")

    for pattern, tool, desc_template, risk in _PATTERNS:
        match = re.match(pattern, normalized)
        if match:
            groups = match.groupdict()
            target = groups.get("target")
            description = desc_template.format(target=target) if target else desc_template
            return Intent(
                tool=tool,
                target=target,
                description=description,
                risk=risk,
                raw_phrase=raw_input,
            )

    return None


def list_supported_phrases() -> list[str]:
    """Human-readable list of example phrases, for help text."""
    return [
        "find subdomains for example.com",
        "scan example.com for open ports",
        "find exposed directories on example.com",
        "check example.com for web vulnerabilities",
        "test example.com for sql injection",
        "check example.com's tls configuration",
        "scan example.com for exposed secrets",
        "show me the findings",
        "generate my report",
    ]
