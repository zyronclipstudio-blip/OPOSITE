"""
"What should I check next?" - a plain, honest suggestion engine.

This is NOT a model reasoning about the result; it's a fixed map from
"a scan of this type found something" to "here's the logical next
check," written the same way an experienced tester would mentally
chain tools. Kept simple and explainable on purpose: every suggestion
here is something a person could justify in one sentence, nothing
invented or inferred from the actual finding content.
"""

from dataclasses import dataclass


@dataclass
class Followup:
    suggested_intent: str
    reason: str


# intent_key (what just ran, and it found something) -> suggestion
_FOLLOWUPS: dict[str, Followup] = {
    "port_scan": Followup(
        "tech_scan",
        "Now that you know what's open, check what software is actually "
        "running on it - that's what tells you if it's outdated.",
    ),
    "fast_port_scan": Followup(
        "port_scan",
        "This was the quick pass - a full port scan digs deeper into "
        "what you just found.",
    ),
    "subdomain_scan": Followup(
        "probe_scan",
        "Now check which of those subdomains are actually alive and "
        "what they respond with.",
    ),
    "deep_subdomain_scan": Followup(
        "probe_scan",
        "Check which of these are actually alive before testing them "
        "one by one.",
    ),
    "tech_scan": Followup(
        "vuln_scan",
        "Now that you know the stack, check it for known vulnerabilities.",
    ),
    "directory_scan": Followup(
        "vuln_scan",
        "Found some hidden paths - worth checking them for known issues.",
    ),
    "wordpress_scan": Followup(
        "vuln_scan",
        "WordPress sites are a common target - a general vuln scan often "
        "catches plugin issues the WordPress-specific scan misses.",
    ),
    "tls_scan": Followup(
        "headers_scan",
        "Encryption's one layer - security headers are the next common "
        "gap worth a quick check.",
    ),
    "quick_tls_scan": Followup(
        "tls_scan",
        "This was the quick pass - a full TLS scan gives a more complete "
        "picture.",
    ),
    "secret_scan": Followup(
        "verified_secret_scan",
        "A basic pattern match can have false positives - the verified "
        "secret scan actually checks if a found credential still works.",
    ),
    "probe_scan": Followup(
        "tech_scan",
        "Now check what these live hosts are actually running.",
    ),
    "takeover_scan": Followup(
        "subdomain_scan",
        "Worth re-checking the full subdomain list in case anything new "
        "showed up since.",
    ),
    "headers_scan": Followup(
        "waf_scan",
        "Worth also checking whether there's a web application firewall "
        "in front of this, since it changes what else is worth testing.",
    ),
}


def suggestion_for(intent_key: str) -> Followup | None:
    return _FOLLOWUPS.get(intent_key)
