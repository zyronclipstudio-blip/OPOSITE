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
        r"^find\s+subdomains?\s+for\s+(?P<target>\S+)\s+recursively$",
        "subdomain_scan",
        "Recursively enumerate passive subdomains for {target}",
        "passive",
    ),
    (
        r"^find\s+subdomains?\s+for\s+(?P<target>\S+)\s+using\s+all\s+passive\s+sources$",
        "subdomain_scan",
        "Enumerate subdomains for {target} using all configured passive sources",
        "passive",
    ),
# --- subdomain_scan ---
    (
        r"^(find|enumerate|discover|list)\s+(?P<target>\S+)\s+subdomains?$",
        "subdomain_scan",
        "Enumerate subdomains for {target}",
        "passive",
    ),
    (
        r"^(find|enumerate|discover|list)\s+subdomains?\s+(for|on|of)\s+(?P<target>\S+)$",
        "subdomain_scan",
        "Enumerate subdomains for {target}",
        "passive",
    ),
    (
        r"^what\s+subdomains?\s+does\s+(?P<target>\S+)\s+have\??$",
        "subdomain_scan",
        "Enumerate subdomains for {target}",
        "passive",
    ),
    (
        r"^(show|get)\s+(me\s+)?(?P<target>[^\s']+)(\'s)?\s+subdomains?$",
        "subdomain_scan",
        "Enumerate subdomains for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+subdomains?$",
        "subdomain_scan",
        "Enumerate subdomains for {target}",
        "passive",
    ),

    # --- Nmap combined operation profiles ---
    (
        r"^scan\s+(?P<target>\S+)\s+(?:for\s+(?:top\s+\d{1,4}\s+ports|all\s+ports)|ports\s+\d{1,5}(?:,\d{1,5})*)(?:\s+(?:using\s+TCP\s+scan|using\s+UDP|and\s+service\s+version\s+detection|and\s+operating\s+system\s+detection|with\s+service\s+version\s+detection\s+and\s+operating\s+system\s+detection|with\s+a\s+slow\s+scan|with\s+normal\s+timing|with\s+a\s+fast\s+scan|using\s+UDP\s+with\s+service\s+version\s+detection|using\s+UDP\s+with\s+a\s+slow\s+scan))$",
        "port_scan",
        "Run the selected Nmap port and detection profile against {target}",
        "active",
    ),
# --- port_scan operation profiles ---
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+(all|every)\s+(tcp\s+)?ports$",
        "port_scan",
        "Scan {target} across all TCP ports",
        "active",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+(top|first)\s+\d{1,4}\s+ports$",
        "port_scan",
        "Scan {target} across a selected number of common ports",
        "active",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+(tcp\s+)?ports\s+\d{1,5}(?:\s*-\s*\d{1,5})?(?:\s*,\s*\d{1,5}(?:\s*-\s*\d{1,5})?)*$",
        "port_scan",
        "Scan selected ports on {target}",
        "active",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+udp\s+ports$",
        "port_scan",
        "Scan UDP ports on {target}",
        "active",
    ),
    (
        r"^scan\s+(?P<target>\S+)\s+for\s+open\s+ports\s+and\s+(service\s+version|version)\s+detection$",
        "port_scan",
        "Scan {target} and identify service versions",
        "active",
    ),
    (
        r"^scan\s+(?P<target>\S+)\s+for\s+open\s+ports\s+and\s+(os|operating\s+system)\s+detection$",
        "port_scan",
        "Scan {target} and identify its operating system",
        "active",
    ),
    (
        r"^scan\s+(?P<target>\S+)\s+for\s+open\s+ports\s+with\s+a\s+slow\s+scan$",
        "port_scan",
        "Run a slower port scan against {target}",
        "active",
    ),
    # --- port_scan ---
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+open\s+ports$",
        "port_scan",
        "Scan {target} for open ports and services",
        "active",
    ),
    (
        r"^(what|which)\s+ports?\s+(are|is)\s+open\s+on\s+(?P<target>\S+)\??$",
        "port_scan",
        "Scan {target} for open ports and services",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>[^\s']+)(\'s)?\s+(open\s+)?ports$",
        "port_scan",
        "Scan {target} for open ports and services",
        "active",
    ),
    (
        r"^what(\'s| is)\s+running\s+on\s+(?P<target>\S+)\??$",
        "port_scan",
        "Scan {target} for open ports and services",
        "active",
    ),

        (
        r"^scan\s+(?P<target>\S+)\s+for\s+hidden\s+files\s+using\s+the\s+(api|admin|backup)\s+wordlist$",
        "directory_scan",
        "Discover selected paths on {target} using a bounded wordlist",
        "active",
    ),
    (
        r"^scan\s+(?P<target>\S+)\s+for\s+hidden\s+files\s+with\s+the\s+(web|scripts|backup)\s+extension\s+profile$",
        "directory_scan",
        "Discover selected file extensions on {target}",
        "active",
    ),
    (
        r"^scan\s+(?P<target>\S+)\s+for\s+hidden\s+files\s+at\s+\d{1,2}\s+requests?\s+per\s+second$",
        "directory_scan",
        "Run a request-rate-limited file discovery check against {target}",
        "active",
    ),
# --- FFUF combined operation profiles ---
    (
        r"^scan\s+(?P<target>\S+)\s+for\s+hidden\s+files(?:\s+using\s+the\s+(?:api|admin|backup)\s+wordlist)?(?:\s+with\s+the\s+(?:web|scripts|backup)\s+extension\s+profile)?(?:\s+at\s+\d{1,2}\s+requests?\s+per\s+second)?$",
        "directory_scan",
        "Discover hidden paths on {target} using selected bounded options",
        "active",
    ),
# --- directory_scan ---
    (
        r"^(find|check for|look for)\s+exposed\s+(services|directories)\s+on\s+(?P<target>\S+)$",
        "directory_scan",
        "Discover exposed directories/files on {target}",
        "active",
    ),
    (
        r"^(find|look for)\s+hidden\s+(pages|files|folders)\s+on\s+(?P<target>\S+)$",
        "directory_scan",
        "Discover exposed directories/files on {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+hidden\s+(pages|files|folders)$",
        "directory_scan",
        "Discover exposed directories/files on {target}",
        "active",
    ),

        # --- Nuclei combined tag/severity profiles ---
    (
        r"^(check|scan|test)\s+(?P<target>\S+)\s+for\s+(?:cve|cves|misconfiguration|misconfigurations|exposure|exposures|technology\s+templates|ssl\s+templates|dns\s+templates)(?:\s+and\s+(?:cve|cves|misconfiguration|misconfigurations|exposure|exposures|technology\s+templates|ssl\s+templates|dns\s+templates))*\s+vulnerabilities(?:\s+at\s+(?:info|informational|low|medium|moderate|high|critical)\s+severity)?$",
        "vuln_scan",
        "Run selected Nuclei tags and severity against {target}",
        "active",
    ),
# --- Nuclei operation profiles ---
    (
        r"^(check|scan|test)\s+(?P<target>\S+)\s+for\s+(info|informational|low|medium|moderate|high|critical)\s+severity\s+vulnerabilit(y|ies)$",
        "vuln_scan",
        "Run {target} vulnerability templates at the requested severity",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+(cve|cves|misconfiguration|misconfigurations|exposure|exposures)\s+(vulnerabilit(y|ies)|templates)$",
        "vuln_scan",
        "Run selected Nuclei template tags against {target}",
        "active",
    ),
# --- vuln_scan ---
    (
        r"^(check|scan|test)\s+(?P<target>\S+)\s+for\s+(common\s+)?(web\s+)?vulnerabilit(y|ies)$",
        "vuln_scan",
        "Run templated vulnerability checks against {target}",
        "active",
    ),
    (
        r"^is\s+(?P<target>\S+)\s+vulnerable\??$",
        "vuln_scan",
        "Run templated vulnerability checks against {target}",
        "active",
    ),
    (
        r"^(run|do)\s+a\s+vulnerability\s+(scan|check)\s+(on|against)\s+(?P<target>\S+)$",
        "vuln_scan",
        "Run templated vulnerability checks against {target}",
        "active",
    ),

    # --- sqli_scan ---
    (
        r"^(check|test|investigate)\s+(?P<target>\S+)\s+for\s+sql\s+injection$",
        "sqli_scan",
        "Test {target} for SQL injection vulnerabilities",
        "intrusive",
    ),
    (
        r"^(can|is)\s+(?P<target>\S+)\s+be\s+sql\s+injected\??$",
        "sqli_scan",
        "Test {target} for SQL injection vulnerabilities",
        "intrusive",
    ),

        (
        r"^(check|test|scan)\s+(tls|ssl)\s+(for|on)\s+(?P<target>\S+)\s+and\s+(protocols|cipher suites|forward secrecy|server preference|server defaults|security headers)(?:\s+and\s+(?:protocols|cipher suites|forward secrecy|server preference|server defaults|security headers))*$",
        "tls_scan",
        "Run the selected TLS configuration check against {target}",
        "active",
    ),
# --- tls_scan ---
    (
        r"^(audit|check|test|scan)\s+(?P<target>\S+)\s+(tls|ssl)(\s+(config|configuration|security))?$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    # Simple forms first - plain "check tls for X" / "scan X for tls issues"
    # rather than requiring possessive grammar ("X's tls configuration").
    (
        r"^(check|test|scan)\s+tls\s+(for|on)\s+(?P<target>\S+)$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    (
        r"^(check|test|scan)\s+ssl\s+(for|on)\s+(?P<target>\S+)$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+tls\s+issues$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    # Possessive/question forms still work, just not shown as the default way
    (
        r"^(check|test)\s+(?P<target>[^\s']+)(\'s)?\s+tls\s+(config|configuration|security)$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    (
        r"^(check|test)\s+(?P<target>[^\s']+)(\'s)?\s+ssl$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),
    (
        r"^how\s+secure\s+is\s+(?P<target>[^\s']+)(\'s)?\s+https\??$",
        "tls_scan",
        "Audit TLS/SSL configuration for {target}",
        "passive",
    ),

    # --- secret_scan ---
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+exposed\s+secrets$",
        "secret_scan",
        "Scan {target} repository for leaked secrets/credentials",
        "passive",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+leaked\s+(secrets|credentials|keys)$",
        "secret_scan",
        "Scan {target} repository for leaked secrets/credentials",
        "passive",
    ),

        # --- Katana operation profiles ---
    (
        r"^crawl\s+(?P<target>\S+)\s+(to|with)\s+(?:a\s+)?depth\s+\d{1,2}$",
        "crawl_scan",
        "Crawl {target} to a selected depth",
        "active",
    ),
    (
        r"^crawl\s+(?P<target>\S+)\s+(?:and\s+)?(?:include|crawl)\s+javascript(?:\s+endpoints|\s+files)?$",
        "crawl_scan",
        "Crawl {target} and parse JavaScript endpoints",
        "active",
    ),
    (
        r"^crawl\s+(?P<target>\S+)\s+(?:and\s+)?include\s+(robots(?:\.txt)?|sitemap(?:\.xml)?)$",
        "crawl_scan",
        "Crawl {target} and include known discovery files",
        "active",
    ),
# --- Katana combined crawl profiles ---
    (
        r"^crawl\s+(?P<target>\S+)\s+to\s+depth\s+[1-4](?:\s+and\s+include\s+javascript\s+endpoints)?(?:\s+and\s+include\s+robots\.txt\s+and\s+sitemap\.xml)?$",
        "crawl_scan",
        "Crawl {target} with the selected depth and discovery sources",
        "active",
    ),
# --- crawl_scan ---
    (
        r"^(crawl|map)\s+(?P<target>\S+)$",
        "crawl_scan",
        "Crawl {target} to map its pages and endpoints",
        "active",
    ),
    (
        r"^(find|list|show)\s+(all\s+)?(pages|endpoints|urls)\s+(on|for)\s+(?P<target>\S+)$",
        "crawl_scan",
        "Crawl {target} to map its pages and endpoints",
        "active",
    ),

        (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)(?:\s+using\s+(get|post|json|xml))?(?:\s+with\s+(?:a\s+)?chunk\s+size\s+(25|50|100|250|500))?(?:\s+at\s+[1-5]\s+requests?\s+per\s+second)?(?:\s+with\s+[1-3]\s+second\s+delay)?(?:\s+with\s+(?:a\s+)?stable\s+request\s+mode)?$",
        "param_scan",
        "Discover hidden parameters on {target} with selected safe request settings",
        "active",
    ),
    (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)\s+using\s+(get|post|json|xml)$",
        "param_scan",
        "Discover hidden parameters on {target} using a selected HTTP method",
        "active",
    ),
    (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)\s+at\s+[1-5]\s+requests?\s+per\s+second$",
        "param_scan",
        "Discover hidden parameters on {target} with a bounded request rate",
        "active",
    ),
    (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)\s+with\s+(?:a\s+)?stable\s+request\s+mode$",
        "param_scan",
        "Discover hidden parameters on {target} using Arjun's low-rate stable mode",
        "active",
    ),
    (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)\s+with\s+passive\s+sources$",
        "param_scan",
        "Discover likely parameter names for {target} using passive public sources",
        "active",
    ),
    (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)\s+with\s+(?:a\s+)?chunk\s+size\s+(25|50|100|250|500)$",
        "param_scan",
        "Discover hidden parameters on {target} using a selected request chunk size",
        "active",
    ),
    (
        r"^(find|check|scan)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)\s+with\s+(?:a\s+)?([1-3])\s+second\s+delay$",
        "param_scan",
        "Discover hidden parameters on {target} with a request delay",
        "active",
    ),
# --- param_scan ---
    (
        r"^(find|check)\s+hidden\s+parameters\s+(on|for)\s+(?P<target>\S+)$",
        "param_scan",
        "Discover hidden parameters on {target}",
        "active",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+hidden\s+parameters$",
        "param_scan",
        "Discover hidden parameters on {target}",
        "active",
    ),

        # --- WhatWeb low-impact operation ---
    (
        r"^(find|check|identify|show)\s+(?:the\s+)?technology\s+(on|for|behind)\s+(?P<target>\S+)\s+(?:using\s+)?(a\s+)?(low[ -]impact|single[ -]request|lightweight)\s+(request|scan)$",
        "tech_scan",
        "Identify technology on {target} with a low-impact request",
        "passive",
    ),
# --- tech_scan ---
    (
        r"^(find|check|show)\s+(the\s+)?technology\s+(on|for|behind)\s+(?P<target>\S+)$",
        "tech_scan",
        "Identify technology used by {target}",
        "passive",
    ),
    (
        r"^what\s+is\s+(?P<target>\S+)\s+built\s+with\??$",
        "tech_scan",
        "Identify technology used by {target}",
        "passive",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+technology$",
        "tech_scan",
        "Identify technology used by {target}",
        "passive",
    ),

    # --- osint_scan operation profiles ---
    (
        r"^(find|gather)\s+emails\s+(for|on)\s+(?P<target>\S+)\s+using\s+(crtsh|certspotter)\s+only$",
        "osint_scan",
        "Gather public email and host evidence from one selected passive source for {target}",
        "passive",
    ),
    (
        r"^(find|gather)\s+emails\s+(for|on)\s+(?P<target>\S+)\s+with\s+a\s+limit\s+of\s+(50|100|250|500)\s+results$",
        "osint_scan",
        "Gather a bounded number of public email and host findings for {target}",
        "passive",
    ),
    # --- osint_scan ---
    (
        r"^(find|gather)\s+emails\s+(for|on)\s+(?P<target>\S+)$",
        "osint_scan",
        "Gather public emails and hosts for {target}",
        "passive",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+for\s+public\s+info(rmation)?$",
        "osint_scan",
        "Gather public emails and hosts for {target}",
        "passive",
    ),

        (
        r"^(do\s+)?(a\s+)?deep\s+subdomain\s+scan\s+(for|on)\s+(?P<target>\S+)\s+and\s+include\s+data\s+sources$",
        "deep_subdomain_scan",
        "Run a passive Amass subdomain scan for {target} and include data-source details",
        "passive",
    ),
    (
        r"^(do\s+)?(a\s+)?deep\s+subdomain\s+scan\s+(for|on)\s+(?P<target>\S+)\s+for\s+[2-5]\s+minutes$",
        "deep_subdomain_scan",
        "Run a bounded passive Amass subdomain scan for {target}",
        "passive",
    ),
# --- deep_subdomain_scan ---
    (
        r"^(do\s+)?(a\s+)?deep\s+subdomain\s+scan\s+(for|on)\s+(?P<target>\S+)$",
        "deep_subdomain_scan",
        "Run a deep subdomain scan for {target}",
        "passive",
    ),
    (
        r"^find\s+all\s+subdomains\s+for\s+(?P<target>\S+)$",
        "deep_subdomain_scan",
        "Run a deep subdomain scan for {target}",
        "passive",
    ),

    # --- xss_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+xss$",
        "xss_scan",
        "Test {target} for cross-site scripting (XSS)",
        "active",
    ),
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+cross.site\s+scripting$",
        "xss_scan",
        "Test {target} for cross-site scripting (XSS)",
        "active",
    ),

    # --- waf_scan operation profile ---
    (
        r"^(detect|find)\s+all\s+wafs\s+(for|on)\s+(?P<target>\S+)$",
        "waf_scan",
        "Detect all matching WAF signatures for {target}",
        "passive",
    ),
    # --- waf_scan ---
    (
        r"^(check|is)\s+(?P<target>\S+)\s+(behind\s+a\s+waf|for\s+a\s+waf)\??$",
        "waf_scan",
        "Check if {target} is behind a WAF",
        "passive",
    ),
    (
        r"^(check\s+if|is)\s+(?P<target>\S+)\s+(is\s+)?behind\s+a\s+waf\??$",
        "waf_scan",
        "Check if {target} is behind a WAF",
        "passive",
    ),
    (
        r"^(detect|find)\s+waf\s+(for|on)\s+(?P<target>\S+)$",
        "waf_scan",
        "Check if {target} is behind a WAF",
        "passive",
    ),

        (
        r"^(check|find|get)\s+srv\s+records\s+(for|on)\s+(?P<target>\S+)$",
        "dns_scan",
        "Check DNS SRV service records for {target}",
        "passive",
    ),
    (
        r"^(find|discover)\s+subdomains\s+for\s+(?P<target>\S+)\s+using\s+certificate\s+transparency$",
        "dns_scan",
        "Find subdomains for {target} using certificate-transparency records",
        "passive",
    ),
    (
        r"^(check|get|find)\s+dns\s+records\s+(for|on)\s+(?P<target>\S+)\s+using\s+dns\s+server\s+\d{1,3}(?:\.\d{1,3}){3}$",
        "dns_scan",
        "Check DNS records for {target} using a selected DNS server",
        "passive",
    ),
    (
        r"^(check|get|find)\s+dns\s+records\s+(for|on)\s+(?P<target>\S+)\s+over\s+tcp$",
        "dns_scan",
        "Check DNS records for {target} over TCP",
        "passive",
    ),
    (
        r"^(check|get|find)\s+dns\s+records\s+(for|on)\s+(?P<target>\S+)\s+with\s+[1-3]\s+threads$",
        "dns_scan",
        "Check DNS records for {target} using bounded concurrency",
        "passive",
    ),
    (
        r"^(check|get|find)\s+dns\s+records\s+(for|on)\s+(?P<target>\S+)\s+with\s+[1-5]\s+second\s+timeout$",
        "dns_scan",
        "Check DNS records for {target} with a bounded DNS timeout",
        "passive",
    ),
# --- dns_scan ---
    (
        r"^(check|get|find)\s+dns\s+records\s+(for|on)\s+(?P<target>\S+)$",
        "dns_scan",
        "Check DNS records for {target}",
        "passive",
    ),
    (
        r"^(scan|check)\s+(?P<target>\S+)\s+dns$",
        "dns_scan",
        "Check DNS records for {target}",
        "passive",
    ),

    # --- cmdi_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+command\s+injection$",
        "cmdi_scan",
        "Test {target} for command injection",
        "intrusive",
    ),

        (
        r"^(run|do)\s+a\s+nikto\s+scan\s+on\s+(?P<target>\S+)\s+using\s+safe\s+baseline\s+checks$",
        "web_scan",
        "Run Nikto's restricted safe-baseline checks against {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+nikto\s+misconfiguration\s+only$",
        "web_scan",
        "Check {target} for Nikto misconfiguration findings only",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+nikto\s+interesting\s+files\s+only$",
        "web_scan",
        "Check {target} for interesting files only",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+nikto\s+information\s+disclosure\s+only$",
        "web_scan",
        "Check {target} for information disclosure only",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+nikto\s+software\s+identification\s+only$",
        "web_scan",
        "Identify server software exposed by {target}",
        "active",
    ),
# --- web_scan ---
    (
        r"^(run|do)\s+a\s+full\s+web\s+scan\s+(on|against)\s+(?P<target>\S+)$",
        "web_scan",
        "Run a full web server scan against {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+web\s+server$",
        "web_scan",
        "Run a full web server scan against {target}",
        "active",
    ),

        (
        r"^(do\s+)?(a\s+)?(quick|fast)\s+port\s+scan\s+(on|for)\s+(?P<target>\S+)\s+for\s+(all|every)\s+ports$",
        "fast_port_scan",
        "Scan all TCP ports on {target} with Naabu",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?(quick|fast)\s+port\s+scan\s+(on|for)\s+(?P<target>\S+)\s+for\s+top\s+(100|1000)\s+ports$",
        "fast_port_scan",
        "Scan a selected top-port set on {target} with Naabu",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?(quick|fast)\s+port\s+scan\s+(on|for)\s+(?P<target>\S+)\s+ports\s+\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$",
        "fast_port_scan",
        "Scan selected TCP ports on {target} with Naabu",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?(quick|fast)\s+port\s+scan\s+(on|for)\s+(?P<target>\S+)\s+with\s+service\s+discovery$",
        "fast_port_scan",
        "Identify likely service names for discovered ports on {target}",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?(quick|fast)\s+port\s+scan\s+(on|for)\s+(?P<target>\S+)\s+at\s+\d{2,4}\s+probes?\s+per\s+second$",
        "fast_port_scan",
        "Run a rate-limited Naabu port scan against {target}",
        "active",
    ),
# --- Naabu combined port scan profiles ---
    (
        r"^(do\s+)?(a\s+)?fast\s+port\s+scan\s+on\s+(?P<target>\S+)(?:\s+for\s+(?:top\s+(?:100|1000)\s+ports|all\s+ports)|\s+ports\s+\d{1,5}(?:,\d{1,5})*)(?:\s+at\s+\d{2,4}\s+probes?\s+per\s+second)?(?:\s+with\s+service\s+discovery)?$",
        "fast_port_scan",
        "Run the selected bounded Naabu port scan against {target}",
        "active",
    ),
# --- fast_port_scan ---
    (
        r"^(do\s+)?(a\s+)?(quick|fast)\s+port\s+scan\s+(on|for)\s+(?P<target>\S+)$",
        "fast_port_scan",
        "Run a quick port scan on {target}",
        "active",
    ),

        # --- HTTPX combined response probes ---
    (
        r"^probe\s+(?P<target>\S+)\s+and\s+include\s+(?:content\s+length|content\s+type|response\s+time|redirect\s+location)(?:\s+and\s+(?:content\s+length|content\s+type|response\s+time|redirect\s+location))*$",
        "probe_scan",
        "Probe {target} and include selected HTTP response details",
        "passive",
    ),
# --- HTTPX optional response probes ---
    (
        r"^probe\s+(?P<target>\S+)\s+and\s+include\s+(content\s+length|content\s+type|response\s+time|redirect\s+location)$",
        "probe_scan",
        "Probe {target} and include the selected HTTP response detail",
        "passive",
    ),
    (
        r"^(check|probe)\s+(?P<target>\S+)\s+and\s+show\s+(content\s+length|content\s+type|response\s+time|redirect\s+location)$",
        "probe_scan",
        "Probe {target} and show the selected HTTP response detail",
        "passive",
    ),
# --- probe_scan ---
    (
        r"^(check|is)\s+(?P<target>\S+)\s+(alive|up|live)\??$",
        "probe_scan",
        "Check if {target} is alive and responding",
        "passive",
    ),
    (
        r"^(check\s+if|is)\s+(?P<target>\S+)\s+is\s+(alive|up|live)\??$",
        "probe_scan",
        "Check if {target} is alive and responding",
        "passive",
    ),
    (
        r"^probe\s+(?P<target>\S+)$",
        "probe_scan",
        "Check if {target} is alive and responding",
        "passive",
    ),

    # --- history_scan ---
    (
        r"^(find|show)\s+(old|historical|archived)\s+urls\s+(for|on)\s+(?P<target>\S+)$",
        "history_scan",
        "Find historical/archived URLs for {target}",
        "passive",
    ),

    # --- takeover_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+subdomain\s+takeover$",
        "takeover_scan",
        "Check {target} for subdomain takeover",
        "active",
    ),

    # --- cors_scan ---
    (
        r"^(check|test|audit)\s+cors\s+(on|for|at)\s+(?P<target>\S+)$",
        "cors_scan",
        "Check {target} for CORS misconfigurations",
        "passive",
    ),
    (
        r"^(check|test|audit)\s+(?P<target>\S+)\s+cors(\s+(issues|settings|configuration))?$",
        "cors_scan",
        "Check {target} for CORS misconfigurations",
        "passive",
    ),
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+cors\s+(issues|misconfigurations?)$",
        "cors_scan",
        "Check {target} for CORS misconfigurations",
        "passive",
    ),

    # --- screenshot_scan operation profiles ---
    (
        r"^take\s+a\s+full-page\s+screenshot\s+of\s+(?P<target>\S+)$",
        "screenshot_scan",
        "Capture a full-page website screenshot for {target}",
        "passive",
    ),
    (
        r"^take\s+a\s+png\s+screenshot\s+of\s+(?P<target>\S+)$",
        "screenshot_scan",
        "Capture a PNG website screenshot for {target}",
        "passive",
    ),
    # --- screenshot_scan ---
    (
        r"^(take\s+a\s+)?screenshot\s+(of\s+)?(?P<target>\S+)$",
        "screenshot_scan",
        "Take a screenshot of {target}",
        "passive",
    ),

    # --- jwt_scan ---
    (
        r"^(check|test)\s+(this\s+)?jwt\s+(?P<target>\S+)$",
        "jwt_scan",
        "Check JWT token for common weaknesses",
        "active",
    ),
    (
        r"^(check|test)\s+(?P<target>\S+)\s+jwt\s+token$",
        "jwt_scan",
        "Check JWT token for common weaknesses",
        "active",
    ),

    # --- ssti_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+ssti$",
        "ssti_scan",
        "Test {target} for server-side template injection",
        "intrusive",
    ),
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+template\s+injection$",
        "ssti_scan",
        "Test {target} for server-side template injection",
        "intrusive",
    ),

    # --- api_scan ---
    (
        r"^(find|discover)\s+api\s+(routes|endpoints)\s+(on|for)\s+(?P<target>\S+)$",
        "api_scan",
        "Discover API routes on {target}",
        "active",
    ),

    # --- git_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+(an?\s+)?exposed\s+git(\s+folder)?$",
        "git_scan",
        "Check {target} for an exposed .git folder",
        "passive",
    ),

    # --- cms_scan ---
    (
        r"^(what|which)\s+cms\s+does\s+(?P<target>\S+)\s+use\??$",
        "cms_scan",
        "Identify the CMS used by {target}",
        "passive",
    ),
    (
        r"^(check|find)\s+(the\s+)?cms\s+(on|for)\s+(?P<target>\S+)$",
        "cms_scan",
        "Identify the CMS used by {target}",
        "passive",
    ),

    # --- redirect_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+open\s+redirects?$",
        "redirect_scan",
        "Test {target} for open redirect vulnerabilities",
        "active",
    ),

    # --- bucket_scan ---
    (
        r"^(check|find)\s+(a\s+)?(cloud\s+)?storage\s+bucket\s+(for|named)\s+(?P<target>\S+)$",
        "bucket_scan",
        "Check for a cloud storage bucket named {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+open\s+buckets?$",
        "bucket_scan",
        "Check for a cloud storage bucket named {target}",
        "passive",
    ),

    # --- metadata_scan operation profiles ---
    (
        r"^(find|check)\s+document\s+metadata\s+(for|on)\s+(?P<target>\S+)\s+using\s+(pdf|word|spreadsheet|presentation)\s+files$",
        "metadata_scan",
        "Harvest selected public document metadata for {target}",
        "passive",
    ),
    (
        r"^(find|check)\s+document\s+metadata\s+(for|on)\s+(?P<target>\S+)\s+with\s+a\s+limit\s+of\s+(10|20|50)\s+documents$",
        "metadata_scan",
        "Harvest a bounded number of public document metadata records for {target}",
        "passive",
    ),
    # --- metadata_scan ---
    (
        r"^(find|check)\s+document\s+metadata\s+(for|on)\s+(?P<target>\S+)$",
        "metadata_scan",
        "Harvest public document metadata for {target}",
        "passive",
    ),

        (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+joomla\s+components$",
        "joomla_scan",
        "Enumerate Joomla components on {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+joomla\s+with\s+(5|10|15|20|30)\s+second\s+timeout$",
        "joomla_scan",
        "Run a Joomla security scan against {target} with a selected request timeout",
        "active",
    ),
# --- joomla_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+joomla\s+(issues|vulnerabilit(y|ies))$",
        "joomla_scan",
        "Scan {target} for Joomla-specific issues",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+joomla$",
        "joomla_scan",
        "Scan {target} for Joomla-specific issues",
        "active",
    ),

    # --- headers_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+(for\s+)?security\s+headers$",
        "headers_scan",
        "Check security headers for {target}",
        "passive",
    ),

        (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+drupal\s+plugins\s+only$",
        "drupal_scan",
        "Enumerate Drupal plugins on {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+drupal\s+themes\s+only$",
        "drupal_scan",
        "Enumerate Drupal themes on {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+drupal\s+versions\s+only$",
        "drupal_scan",
        "Identify possible Drupal versions on {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+interesting\s+drupal\s+urls\s+only$",
        "drupal_scan",
        "Find interesting Drupal URLs on {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+drupal\s+plugins\s+with\s+[1-4]\s+threads$",
        "drupal_scan",
        "Enumerate Drupal plugins on {target} with bounded concurrency",
        "active",
    ),
# --- drupal_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+drupal$",
        "drupal_scan",
        "Scan {target} for Drupal-specific issues",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+drupal\s+(issues|vulnerabilit(y|ies))$",
        "drupal_scan",
        "Scan {target} for Drupal-specific issues",
        "active",
    ),

    # --- jslib_scan operation profile ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+vulnerable\s+(js|javascript)\s+librar(y|ies)\s+and\s+generate\s+an?\s+sbom$",
        "jslib_scan",
        "Scan {target} for vulnerable JavaScript libraries and generate a CycloneDX SBOM",
        "passive",
    ),
    # --- jslib_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+vulnerable\s+(js|javascript)\s+librar(y|ies)$",
        "jslib_scan",
        "Check {target} for vulnerable JavaScript libraries",
        "passive",
    ),

        (
        r"^(check|scan)\s+(?P<target>\S+)\s+and\s+show\s+the\s+full\s+certificate\s+chain$",
        "quick_tls_scan",
        "Show the full TLS certificate chain for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+and\s+include\s+rejected\s+ciphers$",
        "quick_tls_scan",
        "Include rejected TLS cipher suites for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+and\s+show\s+iana\s+cipher\s+names$",
        "quick_tls_scan",
        "Show IANA cipher names for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+using\s+ipv6$",
        "quick_tls_scan",
        "Run SSLScan against the IPv6 address of {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+and\s+show\s+accepted\s+client\s+certificate\s+authorities$",
        "quick_tls_scan",
        "Show accepted client certificate authorities for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+and\s+show\s+key\s+exchange\s+details$",
        "quick_tls_scan",
        "Show key exchange and cipher strength details for {target}",
        "passive",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+as\s+an\s+rdp\s+service$",
        "quick_tls_scan",
        "Check TLS information on the RDP service at {target}",
        "passive",
    ),
# --- quick_tls_scan ---
    (
        r"^(do\s+)?(a\s+)?quick\s+tls\s+(check|scan)\s+(for|on)\s+(?P<target>\S+)$",
        "quick_tls_scan",
        "Run a quick TLS check on {target}",
        "passive",
    ),

    # --- nosqli_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+nosql\s+injection$",
        "nosqli_scan",
        "Test {target} for NoSQL injection vulnerabilities",
        "intrusive",
    ),

    # --- robots_scan ---
    (
        r"^(check|read)\s+robots\.?\s*txt\s+(for|on)\s+(?P<target>\S+)$",
        "robots_scan",
        "Check robots.txt for {target}",
        "passive",
    ),

    # --- xxe_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+xxe$",
        "xxe_scan",
        "Test {target} for XXE (XML External Entity) vulnerabilities",
        "intrusive",
    ),

    # --- email_scan ---
    (
        r"^(check|find)\s+(which\s+)?(sites|services)\s+(?P<target>\S+)\s+is\s+(registered|used)\s+on$",
        "email_scan",
        "Check which services the email {target} is registered on",
        "passive",
    ),
    (
        r"^check\s+email\s+(?P<target>\S+)$",
        "email_scan",
        "Check which services the email {target} is registered on",
        "passive",
    ),

    # --- zap_scan ---
    (
        r"^(run|do)\s+a\s+zap\s+(baseline\s+)?scan\s+(on|against)\s+(?P<target>\S+)$",
        "zap_scan",
        "Run a ZAP baseline scan against {target}",
        "active",
    ),

    # --- verified_secret_scan ---
    (
        r"^(deep|verify)\s+scan\s+(?P<target>\S+)\s+for\s+secrets$",
        "verified_secret_scan",
        "Deep scan {target} for verified secrets/credentials",
        "passive",
    ),

    # --- default_creds_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+default\s+(credentials|passwords|logins?)$",
        "default_creds_scan",
        "Check {target} for default credentials",
        "active",
    ),

    # --- typosquat_scan operation profile ---
    (
        r"^(find|check)\s+(for\s+)?(lookalike|typosquat(ting)?)\s+domains\s+(for|of)\s+(?P<target>\S+)\s+with\s+whois\s+details$",
        "typosquat_scan",
        "Find registered lookalike domains for {target} with passive WHOIS/GeoIP enrichment",
        "passive",
    ),
    # --- typosquat_scan ---
    (
        r"^(find|check)\s+(for\s+)?(lookalike|typosquat(ting)?)\s+domains\s+(for|of)\s+(?P<target>\S+)$",
        "typosquat_scan",
        "Find lookalike/typosquatting domains for {target}",
        "passive",
    ),

        (
        r"^(do\s+)?(a\s+)?deep\s+crawl\s+(of|on)\s+(?P<target>\S+)\s+to\s+depth\s+[1-4]$",
        "deep_crawl_scan",
        "Deep crawl {target} to the selected depth",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?deep\s+crawl\s+(of|on)\s+(?P<target>\S+)\s+using\s+(archived|wayback)\s+urls$",
        "deep_crawl_scan",
        "Deep crawl {target} using archived URLs as additional seeds",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?deep\s+crawl\s+(of|on)\s+(?P<target>\S+)\s+and\s+only\s+extract\s+urls$",
        "deep_crawl_scan",
        "Collect URLs from {target} without the additional content extraction pass",
        "active",
    ),
    (
        r"^(do\s+)?(a\s+)?deep\s+crawl\s+(of|on)\s+(?P<target>\S+)\s+with\s+[1-4]\s+threads$",
        "deep_crawl_scan",
        "Deep crawl {target} using bounded concurrency",
        "active",
    ),
# --- Photon combined crawl profiles ---
    (
        r"^do\s+a\s+deep\s+crawl\s+of\s+(?P<target>\S+)\s+to\s+depth\s+[1-4]\s+with\s+[1-4]\s+threads?(?:\s+using\s+archived\s+urls)?(?:\s+and\s+only\s+extract\s+urls)?$",
        "deep_crawl_scan",
        "Run the selected bounded Photon crawl profile against {target}",
        "active",
    ),
# --- deep_crawl_scan ---
    (
        r"^(do\s+)?(a\s+)?deep\s+crawl\s+(of|on)\s+(?P<target>\S+)$",
        "deep_crawl_scan",
        "Deep crawl {target} for emails, JS files, and forms",
        "active",
    ),

    # --- origin_ip_scan ---
    (
        r"^(find|check)\s+(the\s+)?(real|origin)\s+ip\s+(for|of|behind)\s+(?P<target>\S+)$",
        "origin_ip_scan",
        "Find the origin IP behind {target}",
        "passive",
    ),

    # --- vhost_scan ---
    (
        r"^(find|check)\s+(virtual\s+hosts|vhosts)\s+(on|for)\s+(?P<target>\S+)$",
        "vhost_scan",
        "Discover virtual hosts on {target}",
        "active",
    ),

    # --- smb_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+smb\s+(info(rmation)?|shares?)$",
        "smb_scan",
        "Check {target} for SMB shares and info",
        "active",
    ),

    # --- cert_scan ---
    (
        r"^(check|analyze)\s+(?P<target>[^\s']+)(\'s)?\s+certificate$",
        "cert_scan",
        "Analyze the certificate chain for {target}",
        "passive",
    ),
    (
        r"^(check|analyze)\s+certificate\s+(for|on)\s+(?P<target>\S+)$",
        "cert_scan",
        "Analyze the certificate chain for {target}",
        "passive",
    ),

    # --- bruteforce_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+weak\s+(login|passwords?)$",
        "bruteforce_scan",
        "Test {target}'s login for weak passwords",
        "intrusive",
    ),

    # --- graphql_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+graphql$",
        "graphql_scan",
        "Check {target}'s GraphQL endpoint for issues",
        "passive",
    ),
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+graphql\s+issues$",
        "graphql_scan",
        "Check {target}'s GraphQL endpoint for issues",
        "passive",
    ),

    # --- oob_scan ---
    (
        r"^(get|generate)\s+(an?\s+)?(oob|callback)\s+url$",
        "oob_scan",
        "Generate a one-time callback URL and listen for interactions",
        "passive",
    ),
    (
        r"^listen\s+for\s+(a\s+)?callback$",
        "oob_scan",
        "Generate a one-time callback URL and listen for interactions",
        "passive",
    ),

    # --- ssrf_scan ---
    (
        r"^(check|test)\s+(?P<target>\S+)\s+for\s+ssrf$",
        "ssrf_scan",
        "Test {target} for server-side request forgery (SSRF)",
        "intrusive",
    ),

        # --- Trivy scanner-category profiles ---
    (
        r"^scan\s+(?:the\s+)?container\s+image\s+(?P<target>\S+)\s+for\s+misconfigurations\s+and\s+secrets$",
        "container_scan",
        "Scan container image {target} for misconfigurations and secrets",
        "passive",
    ),
    (
        r"^scan\s+(?:the\s+)?container\s+image\s+(?P<target>\S+)\s+for\s+(misconfigurations?|secrets?|licenses?)$",
        "container_scan",
        "Scan container image {target} for a selected security category",
        "passive",
    ),
    (
        r"^scan\s+(?:the\s+)?container\s+image\s+(?P<target>\S+)\s+for\s+(vulnerabilities|misconfigurations)\s+and\s+(secrets|licenses)$",
        "container_scan",
        "Scan container image {target} for multiple security categories",
        "passive",
    ),
# --- container_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+(image\s+)?for\s+vulnerabilities\s+\(container\)$",
        "container_scan",
        "Scan the container image {target} for vulnerabilities",
        "passive",
    ),
    (
        r"^scan\s+(the\s+)?container\s+image\s+(?P<target>\S+)$",
        "container_scan",
        "Scan the container image {target} for vulnerabilities",
        "passive",
    ),

        (
        r"^scan (?:my\s+)?code\s+(?:at|in)\s+(?P<target>\S+)\s+with\s+(security audit|owasp top ten|secrets|default)\s+rules$",
        "code_scan",
        "Scan code at {target} with the selected Semgrep ruleset",
        "passive",
    ),
# --- code_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+code\s+issues$",
        "code_scan",
        "Scan the code at {target} for security issues",
        "passive",
    ),
    (
        r"^scan\s+(my\s+)?code\s+(at|in)\s+(?P<target>\S+)$",
        "code_scan",
        "Scan the code at {target} for security issues",
        "passive",
    ),

    # --- k8s_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+kubernetes\s+issues$",
        "k8s_scan",
        "Scan the Kubernetes cluster at {target} for issues",
        "active",
    ),

    # --- cloud_scan ---
    (
        r"^(audit|check)\s+(my\s+)?(aws|cloud)\s+(account|setup)$",
        "cloud_scan",
        "Audit the connected cloud account for misconfigurations",
        "passive",
    ),

    # --- ad_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+(shared\s+)?network\s+shares$",
        "ad_scan",
        "Enumerate network shares and domain info for {target}",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+ad\s+issues$",
        "ad_scan",
        "Enumerate network shares and domain info for {target}",
        "active",
    ),

    # --- hash_crack_scan ---
    (
        r"^(check|crack)\s+(the\s+)?(passwords?|hashe?s)\s+(in|at)\s+(?P<target>\S+)$",
        "hash_crack_scan",
        "Check how weak the hashes in {target} are",
        "passive",
    ),

    # --- cloud_config_scan ---
    (
        r"^(audit|check)\s+(my\s+)?(?P<target>aws|azure|gcp)\s+(config|configuration)$",
        "cloud_config_scan",
        "Audit the connected {target} account for misconfigurations",
        "passive",
    ),

        (
        r"^(check|scan)\s+(my\s+)?(kubernetes|k8s|dockerfile|cloudformation|helm|serverless|openapi)\s+(at|in)\s+(?P<target>\S+)$",
        "iac_scan",
        "Scan {target} using the selected infrastructure framework",
        "passive",
    ),
# --- iac_scan ---
    (
        r"^(check|scan)\s+my\s+infrastructure\s+code\s+at\s+(?P<target>\S+)\s+for\s+.+$",
        "iac_scan",
        "Scan {target} using the selected infrastructure frameworks",
        "passive",
    ),
    (
        r"^(check|scan)\s+(my\s+)?(infrastructure\s+code|iac|terraform)\s+(at|in)\s+(?P<target>\S+)$",
        "iac_scan",
        "Scan the infrastructure config at {target} for security issues",
        "passive",
    ),

    # --- api_fuzz_scan ---
    (
        r"^(fuzz|test)\s+(the\s+)?api\s+schema\s+(at|for)\s+(?P<target>\S+)$",
        "api_fuzz_scan",
        "Generate test cases from the API schema at {target}",
        "active",
    ),

    # --- mobile_scan ---
    (
        r"^(check|scan)\s+(the\s+)?(mobile\s+)?app\s+(at|in)\s+(?P<target>\S+)$",
        "mobile_scan",
        "Scan the mobile app at {target} for insecure code",
        "passive",
    ),

    # --- ldap_dump_scan ---
    (
        r"^dump\s+(the\s+)?(ldap|directory)\s+(for|at)\s+(?P<target>\S+)$",
        "ldap_dump_scan",
        "Dump the readable LDAP directory at {target}",
        "active",
    ),

    # --- secrets_dump_scan ---
    (
        r"^(dump|check)\s+(the\s+)?(saved\s+)?secrets\s+(on|at)\s+(?P<target>\S+)$",
        "secrets_dump_scan",
        "Audit the credentials an account can read on {target}",
        "active",
    ),

    # --- ad_map_scan ---
    (
        r"^map\s+(the\s+)?(domain|ad|active\s+directory)\s+(for|at)\s+(?P<target>\S+)$",
        "ad_map_scan",
        "Collect domain relationship data for {target}",
        "active",
    ),

    # --- js_endpoint_scan ---
    (
        r"^(find|check)\s+(hidden\s+)?endpoints?\s+in\s+(?P<target>[^\s']+)'?s?\s+javascript$",
        "js_endpoint_scan",
        "Find hidden endpoints in {target}'s JavaScript",
        "passive",
    ),

    # --- js_secret_scan ---
    (
        r"^(find|check)\s+(?P<target>[^\s']+)'?s?\s+javascript\s+for\s+secrets$",
        "js_secret_scan",
        "Check {target}'s live JavaScript for leaked secrets",
        "passive",
    ),

    # --- username_scan ---
    (
        r"^(check|find)\s+(the\s+)?username\s+(?P<target>\S+)$",
        "username_scan",
        "Check where the username {target} has public accounts",
        "passive",
    ),

    # --- phone_scan ---
    (
        r"^(check|look\s+up)\s+(the\s+)?phone\s+number\s+(?P<target>\S+)$",
        "phone_scan",
        "Look up public information for {target}",
        "passive",
    ),

    # --- cloud_bucket_scan operation profiles ---
    (
        r"^(find|check)\s+(?P<provider>amazon|aws|google|gcp|microsoft|azure|digitalocean|alibaba|vultr|linode)\s+cloud\s+storage\s+(for|of)\s+(?P<target>\S+)$",
        "cloud_bucket_scan",
        "Find exposed cloud storage for {target} on a selected provider",
        "active",
    ),
    (
        r"^(find|check)\s+cloud\s+apps\s+(for|of)\s+(?P<target>\S+)$",
        "cloud_bucket_scan",
        "Find exposed cloud application resources for {target}",
        "active",
    ),
    (
        r"^(find|check)\s+cloud\s+storage\s+(for|of)\s+(?P<target>\S+)$",
        "cloud_bucket_scan",
        "Find exposed cloud storage for {target}",
        "active",
    ),
    # --- cloud_bucket_scan ---
    (
        r"^(find|check)\s+(?P<target>[^\s']+)'?s?\s+cloud\s+storage$",
        "cloud_bucket_scan",
        "Check for exposed cloud storage matching {target}",
        "active",
    ),

    # --- dependency_scan operation profile ---
    (
        r"^scan\s+dependencies\s+using\s+lockfile\s+at\s+(?P<target>\S+)$",
        "dependency_scan",
        "Scan the selected dependency lockfile at {target}",
        "passive",
    ),
    # --- dependency_scan ---
    (
        r"^(check|scan)\s+(my\s+)?dependencies\s+(at|in)\s+(?P<target>\S+)$",
        "dependency_scan",
        "Check the dependencies at {target} for known vulnerabilities",
        "passive",
    ),

        # --- Bandit finding filters ---
    (
        r"^(check|scan)\s+(my\s+)?python\s+code\s+(at|in)\s+(?P<target>\S+)\s+and\s+show\s+(low|medium|high)\s+severity\s+(issues|findings)$",
        "python_code_scan",
        "Scan Python code at {target} and filter by severity",
        "passive",
    ),
    (
        r"^(check|scan)\s+(my\s+)?python\s+code\s+(at|in)\s+(?P<target>\S+)\s+and\s+show\s+(low|medium|high)\s+confidence\s+(issues|findings)$",
        "python_code_scan",
        "Scan Python code at {target} and filter by confidence",
        "passive",
    ),
# --- python_code_scan ---
    (
        r"^(check|scan)\s+(my\s+)?python\s+code\s+(at|in)\s+(?P<target>\S+)$",
        "python_code_scan",
        "Scan the Python code at {target} for insecure patterns",
        "passive",
    ),

        (
        r"^(check|scan)\s+(my\s+)?go\s+code\s+(at|in)\s+(?P<target>\S+)\s+and\s+show\s+(low|medium|high)\s+severity\s+findings$",
        "go_code_scan",
        "Scan Go code at {target} and filter findings by severity",
        "passive",
    ),
    (
        r"^(check|scan)\s+(my\s+)?go\s+code\s+(at|in)\s+(?P<target>\S+)\s+and\s+show\s+(low|medium|high)\s+confidence\s+findings$",
        "go_code_scan",
        "Scan Go code at {target} and filter findings by confidence",
        "passive",
    ),
    (
        r"^(check|scan)\s+(my\s+)?go\s+code\s+(at|in)\s+(?P<target>\S+)\s+and\s+(include tests|exclude generated code)$",
        "go_code_scan",
        "Scan Go code at {target} with selected source coverage",
        "passive",
    ),
# --- go_code_scan ---
    (
        r"^(check|scan)\s+(my\s+)?go\s+code\s+(at|in)\s+(?P<target>\S+)$",
        "go_code_scan",
        "Scan the Go code at {target} for insecure patterns",
        "passive",
    ),

    # --- k8s_compliance_scan ---
    (
        r"^(check|audit)\s+(my\s+)?kubernetes\s+compliance\s+for\s+(?P<target>\S+)$",
        "k8s_compliance_scan",
        "Check Kubernetes CIS compliance for {target}",
        "passive",
    ),

    # --- iam_risk_scan ---
    (
        r"^(check|audit)\s+(my\s+)?(?P<target>aws)\s+iam\s+risk$",
        "iam_risk_scan",
        "Audit AWS IAM permissions for privilege-escalation risk",
        "passive",
    ),

    # --- node_code_scan ---
    (
        r"^(check|scan)\s+(my\s+)?node(\.?js)?\s+code\s+(at|in)\s+(?P<target>\S+)$",
        "node_code_scan",
        "Scan the Node.js code at {target} for insecure patterns",
        "passive",
    ),

    # --- ruby_code_scan operation profile ---
    (
        r"^(check|scan)\s+(my\s+)?(ruby|rails)\s+code\s+(at|in)\s+(?P<target>\S+)\s+and\s+show\s+(low|medium|high)\s+confidence\s+findings$",
        "ruby_code_scan",
        "Scan the Rails code at {target} and filter by Brakeman confidence",
        "passive",
    ),
    # --- ruby_code_scan ---
    (
        r"^(check|scan)\s+(my\s+)?(ruby|rails)\s+code\s+(at|in)\s+(?P<target>\S+)$",
        "ruby_code_scan",
        "Scan the Rails code at {target} for insecure patterns",
        "passive",
    ),

    # --- docker_host_scan ---
    (
        r"^(check|audit)\s+(my\s+)?(?P<target>docker)\s+(host|daemon)$",
        "docker_host_scan",
        "Check the local Docker host's configuration",
        "passive",
    ),

    # --- reflected_param_scan ---
    (
        r"^(find|check)\s+reflected\s+params?\s+(on|at|for)\s+(?P<target>\S+)$",
        "reflected_param_scan",
        "Find reflected parameters on {target}",
        "active",
    ),

    # --- github_leak_scan ---
    (
        r"^(check|search)\s+github\s+for\s+(?P<target>\S+)$",
        "github_leak_scan",
        "Search public GitHub for leaks mentioning {target}",
        "passive",
    ),

    # --- webapp_fuzz_scan ---
    (
        r"^(do|run)\s+a\s+(full|deep)\s+web\s*app\s+scan\s+on\s+(?P<target>\S+)$",
        "webapp_fuzz_scan",
        "Run a full active web app vulnerability scan on {target}",
        "intrusive",
    ),

    # --- passive_param_scan ---
    (
        r"^(find|check)\s+archived\s+parameters?\s+for\s+(?P<target>\S+)$",
        "passive_param_scan",
        "Find archived parameters for {target}",
        "passive",
    ),

    # --- whois_scan ---
    (
        r"^(check|look\s+up)\s+whois\s+(for|on)\s+(?P<target>\S+)$",
        "whois_scan",
        "Look up registration info for {target}",
        "passive",
    ),

    # --- exposure_scan ---
    (
        r"^(check|look up|find)\s+(?P<target>\S+)\s+for\s+(known\s+)?exposed\s+services$",
        "exposure_scan",
        "Look up services already recorded publicly for {target}",
        "passive",
    ),
    (
        r"^(look up|check|search)\s+(?P<target>\S+)\s+(on|in)\s+(shodan|internetdb)$",
        "exposure_scan",
        "Look up what's already known publicly about {target}",
        "passive",
    ),
    (
        r"^(check|look\s+up)\s+(?P<target>[^\s']+)'?s?\s+(internet\s+)?exposure$",
        "exposure_scan",
        "Look up what's already known publicly about {target}",
        "passive",
    ),

    # --- firebase_scan ---
    (
        r"^(check|find)\s+(?P<target>[^\s']+)'?s?\s+firebase$",
        "firebase_scan",
        "Check {target} for an exposed Firebase database",
        "passive",
    ),

    # --- ssl_grade_scan ---
    (
        r"^(get|check)\s+(the\s+)?ssl\s+grade\s+for\s+(?P<target>\S+)$",
        "ssl_grade_scan",
        "Get the SSL Labs grade for {target}",
        "passive",
    ),

    # --- exposed_files_scan ---
    (
        r"^(check|find)\s+exposed\s+files\s+(on|at|for)\s+(?P<target>\S+)$",
        "exposed_files_scan",
        "Check {target} for commonly-exposed sensitive files",
        "passive",
    ),

    # --- smtp_enum_scan ---
    (
        r"^(check|enumerate)\s+(mail\s+server\s+)?users?\s+(on|at|for)\s+(?P<target>\S+)$",
        "smtp_enum_scan",
        "Check which usernames the mail server at {target} confirms",
        "active",
    ),

    # --- dnssec_scan ---
    (
        r"^(check|verify)\s+dnssec\s+for\s+(?P<target>\S+)$",
        "dnssec_scan",
        "Check whether DNSSEC is set up for {target}",
        "passive",
    ),

    # --- cert_transparency_scan ---
    (
        r"^(check|find)\s+certificate\s+(transparency|history)\s+for\s+(?P<target>\S+)$",
        "cert_transparency_scan",
        "Look up every logged certificate for {target}",
        "passive",
    ),

    # --- security_grade_scan ---
    (
        r"^(get|check)\s+(the\s+)?(security|observatory)\s+grade\s+for\s+(?P<target>\S+)$",
        "security_grade_scan",
        "Get the Mozilla Observatory security grade for {target}",
        "passive",
    ),

    # --- subdomain_permutation_scan operation profile ---
    (
        r"^generate\s+subdomain\s+permutations\s+for\s+(?P<target>\S+)\s+without\s+resolving\s+them$",
        "subdomain_permutation_scan",
        "Generate candidate subdomain permutations for {target} without DNS lookups",
        "passive",
    ),
    # --- subdomain_permutation_scan ---
    (
        r"^(find|check)\s+subdomain\s+permutations?\s+for\s+(?P<target>\S+)$",
        "subdomain_permutation_scan",
        "Find subdomain permutations for {target}",
        "passive",
    ),

    # --- dom_webapp_scan ---
    (
        r"^(do|run)\s+a\s+(?:(dom|javascript)[\s-]aware|full active web app)\s+scan\s+on\s+(?P<target>\S+)$",
        "dom_webapp_scan",
        "Run a DOM-aware active web app scan on {target}",
        "intrusive",
    ),

        (
        r"^(do|run)\s+a\s+smart\s+directory\s+(scan|search)\s+on\s+(?P<target>\S+)\s+to\s+depth\s+[1-4]$",
        "smart_directory_scan",
        "Run a smart directory search on {target} to a selected depth",
        "active",
    ),
    (
        r"^(do|run)\s+a\s+smart\s+directory\s+(scan|search)\s+on\s+(?P<target>\S+)\s+with\s+page\s+limit\s+(?:[1-9]\d|[1-4]\d{2}|500)$",
        "smart_directory_scan",
        "Run a smart directory search on {target} with a bounded page limit",
        "active",
    ),
    (
        r"^(do|run)\s+a\s+smart\s+directory\s+(scan|search)\s+on\s+(?P<target>\S+)\s+with\s+[1-3]\s+second\s+delay$",
        "smart_directory_scan",
        "Run a smart directory search on {target} with a request delay",
        "active",
    ),
    (
        r"^(do|run)\s+a\s+smart\s+directory\s+(scan|search)\s+on\s+(?P<target>\S+)\s+without\s+following\s+subdomains$",
        "smart_directory_scan",
        "Keep the Dirhunt crawl on the target's own hostname",
        "active",
    ),
# --- Dirhunt combined discovery profiles ---
    (
        r"^(do|run)\s+a\s+smart\s+directory\s+(?:scan|search)\s+on\s+(?P<target>\S+)(?:\s+to\s+depth\s+[1-4])?(?:\s+with\s+page\s+limit\s+(?:[1-9]\d|[1-4]\d{2}|500))?(?:\s+and\s+[1-3]\s+second\s+delay)?(?:\s+without\s+following\s+subdomains)?$",
        "smart_directory_scan",
        "Run Dirhunt with selected bounded crawl settings against {target}",
        "active",
    ),
# --- smart_directory_scan ---
    (
        r"^(do|run)\s+a\s+smart\s+directory\s+(scan|search)\s+on\s+(?P<target>\S+)$",
        "smart_directory_scan",
        "Run a smart directory search on {target}",
        "active",
    ),

    # --- vpn_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+(a\s+)?vpn$",
        "vpn_scan",
        "Check {target} for an exposed VPN/IPSec service",
        "passive",
    ),

    # --- ssh_audit_scan operation profiles ---
    (
        r"^(check|audit)\s+ssh\s+on\s+port\s+(?P<port>\d+)\s+for\s+(?P<target>\S+)$",
        "ssh_audit_scan",
        "Audit SSH configuration on a custom port for {target}",
        "passive",
    ),
    (
        r"^(check|audit)\s+ssh\s+(on|for)\s+(?P<target>\S+)\s+with\s+(warnings|failures)\s+only$",
        "ssh_audit_scan",
        "Filter SSH audit findings to warnings or failures for {target}",
        "passive",
    ),
    # --- ssh_audit_scan ---
    (
        r"^(check|audit)\s+ssh\s+(on|for)\s+(?P<target>\S+)$",
        "ssh_audit_scan",
        "Check the SSH configuration on {target}",
        "passive",
    ),

    # --- rdp_scan ---
    (
        r"^(check|audit)\s+rdp\s+(on|for)\s+(?P<target>\S+)$",
        "rdp_scan",
        "Check the RDP configuration on {target}",
        "passive",
    ),

        (
        r"^(do|run)\s+an?\s+ultra[\s-]fast\s+port\s+scan\s+on\s+(?P<target>\S+)\s+for\s+ports\s+\d{1,5}(?:,\d{1,5})*$",
        "ultra_fast_port_scan",
        "Run an ultra-fast port scan on {target} for selected ports",
        "active",
    ),
    (
        r"^(do|run)\s+an?\s+ultra[\s-]fast\s+port\s+scan\s+on\s+(?P<target>\S+)\s+for\s+port\s+range\s+\d{1,5}-\d{1,5}$",
        "ultra_fast_port_scan",
        "Run an ultra-fast port scan on {target} for a selected range",
        "active",
    ),
    (
        r"^(do|run)\s+an?\s+ultra[\s-]fast\s+port\s+scan\s+on\s+(?P<target>\S+)\s+using\s+(100|250|500)\s+port\s+batches$",
        "ultra_fast_port_scan",
        "Run an ultra-fast port scan on {target} using a smaller batch size",
        "active",
    ),
    (
        r"^(do|run)\s+an?\s+ultra[\s-]fast\s+port\s+scan\s+on\s+(?P<target>\S+)\s+and\s+only\s+list\s+open\s+ports$",
        "ultra_fast_port_scan",
        "List open ports on {target} without running Nmap service detection",
        "active",
    ),
# --- ultra_fast_port_scan ---
    (
        r"^(do|run)\s+an?\s+ultra[\s-]fast\s+port\s+scan\s+on\s+(?P<target>\S+)$",
        "ultra_fast_port_scan",
        "Run an ultra-fast port scan on {target}",
        "active",
    ),

        (
        r"^(find|collect)\s+archived\s+urls\s+(for|on)\s+(?P<target>\S+)\s+from\s+(wayback|commoncrawl|otx|urlscan)\s+only$",
        "archive_url_scan",
        "Collect archived URLs for {target} from one selected public source",
        "passive",
    ),
    (
        r"^(find|collect)\s+archived\s+urls\s+(for|on)\s+(?P<target>\S+)\s+from\s+wayback\s+and\s+commoncrawl$",
        "archive_url_scan",
        "Collect archived URLs for {target} from Wayback and Common Crawl",
        "passive",
    ),
    (
        r"^(find|collect)\s+archived\s+urls\s+(for|on)\s+(?P<target>\S+)\s+and\s+collapse\s+query\s+parameters$",
        "archive_url_scan",
        "Collect archived URLs for {target} with similar query variants collapsed",
        "passive",
    ),
    (
        r"^(find|collect)\s+archived\s+urls\s+(for|on)\s+(?P<target>\S+)\s+without\s+subdomains$",
        "archive_url_scan",
        "Collect archived URLs for the supplied domain without its subdomains",
        "passive",
    ),
    (
        r"^(find|collect)\s+archived\s+urls\s+(for|on)\s+(?P<target>\S+)\s+and\s+skip\s+(images|static files|archives)$",
        "archive_url_scan",
        "Collect archived URLs for {target} while excluding a selected file category",
        "passive",
    ),
    (
        r"^(find|collect)\s+archived\s+urls\s+(for|on)\s+(?P<target>\S+)\s+using\s+[1-3]\s+workers$",
        "archive_url_scan",
        "Collect archived URLs for {target} using bounded concurrency",
        "passive",
    ),
# --- archive_url_scan ---
    (
        r"^(find|collect)\s+archive(d)?\s+urls\s+(for|on)\s+(?P<target>\S+)\s+"
        r"(from|across)\s+(all\s+sources|multiple\s+sources)$",
        "archive_url_scan",
        "Collect archived URLs for {target} from multiple sources",
        "passive",
    ),

        (
        r"^(run\s+)?(a\s+)?spider\s+(on|against)\s+(?P<target>\S+)\s+to\s+depth\s+[1-4]$",
        "spider_scan",
        "Crawl {target} to a selected depth with GoSpider",
        "active",
    ),
    (
        r"^(run\s+)?(a\s+)?spider\s+(on|against)\s+(?P<target>\S+)\s+and\s+include\s+sitemap$",
        "spider_scan",
        "Crawl {target} and include sitemap discovery",
        "active",
    ),
    (
        r"^(run\s+)?(a\s+)?spider\s+(on|against)\s+(?P<target>\S+)\s+with\s+(web|mobile)\s+user\s+agent$",
        "spider_scan",
        "Crawl {target} using the selected GoSpider user agent",
        "active",
    ),
# --- spider_scan ---
    (
        r"^(run\s+)?(a\s+)?(second\s+)?spider\s+(on|against)\s+(?P<target>\S+)$",
        "spider_scan",
        "Crawl {target} with a second, independent crawler",
        "active",
    ),

        (
        r"^look up (?P<types>(?:a|aaaa|cname|mx|txt|ns|srv|ptr|soa|caa)(?:\s+and\s+(?:a|aaaa|cname|mx|txt|ns|srv|ptr|soa|caa))*)\s+(?:dns\s+)?records\s+for\s+(?P<target>\S+)(?:\s+at\s+\d{1,3}\s+queries\s+per\s+second)?$",
        "dns_toolkit_scan",
        "Look up selected DNS record types for {target}",
        "passive",
    ),
    (
        r"^look up all dns records for (?P<target>\S+) at \d{1,3} queries per second$",
        "dns_toolkit_scan",
        "Look up all DNS record types for {target} at a bounded query rate",
        "passive",
    ),
# --- dns_toolkit_scan ---
    (
        r"^(look\s+up\s+(all\s+)?|check\s+all\s+)dns\s+records\s+(for|on)\s+(?P<target>\S+)$",
        "dns_toolkit_scan",
        "Look up DNS records for {target}",
        "passive",
    ),

    # --- waf_bypass_scan ---
    (
        r"^(check|test)\s+(if\s+)?(?P<target>\S+)\s+(for\s+)?(a\s+)?waf\s+bypass$",
        "waf_bypass_scan",
        "Test whether {target}'s WAF can be bypassed",
        "active",
    ),

    # --- proto_pollution_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+prototype\s+pollution$",
        "proto_pollution_scan",
        "Check {target} for prototype pollution",
        "active",
    ),

    # --- kerberoast_scan ---
    (
        r"^(run\s+)?(a\s+)?kerberoast(ing)?\s+(check\s+)?(on|for|against)\s+(?P<target>\S+)$",
        "kerberoast_scan",
        "Run a Kerberoasting audit against {target}",
        "active",
    ),

        (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+vulnerable\s+wordpress\s+plugins$",
        "wordpress_scan",
        "Check {target} for vulnerable WordPress plugins",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+all\s+wordpress\s+plugins\s+using\s+(passive|mixed)\s+detection$",
        "wordpress_scan",
        "Enumerate WordPress plugins on {target} using the selected detection mode",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+vulnerable\s+wordpress\s+themes$",
        "wordpress_scan",
        "Check {target} for vulnerable WordPress themes",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+all\s+wordpress\s+themes$",
        "wordpress_scan",
        "Enumerate WordPress themes on {target}",
        "active",
    ),
    (
        r"^(find|check|scan)\s+(?P<target>\S+)\s+for\s+wordpress\s+config\s+backups$",
        "wordpress_scan",
        "Check {target} for exposed WordPress configuration backups",
        "active",
    ),
    (
        r"^(find|check|scan)\s+(?P<target>\S+)\s+for\s+wordpress\s+database\s+exports$",
        "wordpress_scan",
        "Check {target} for exposed WordPress database exports",
        "active",
    ),
    (
        r"^(find|check|scan)\s+(?P<target>\S+)\s+for\s+wordpress\s+backup\s+folders$",
        "wordpress_scan",
        "Check {target} for exposed WordPress backup folders",
        "active",
    ),
# --- wordpress_scan ---
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+for\s+wordpress\s+(issues|vulnerabilit(y|ies))$",
        "wordpress_scan",
        "Scan {target} for WordPress-specific issues",
        "active",
    ),
    (
        r"^(check|scan)\s+(?P<target>\S+)\s+wordpress$",
        "wordpress_scan",
        "Scan {target} for WordPress-specific issues",
        "active",
    ),

    # --- generate_report ---
    (
        r"^(generate|create|make)\s+(my\s+|a\s+)?report$",
        "generate_report",
        "Generate findings report for this session",
        "passive",
    ),
    (
        r"^(give|send)\s+me\s+(a\s+|my\s+)?report$",
        "generate_report",
        "Generate findings report for this session",
        "passive",
    ),

    # --- show_findings ---
    (
        r"^show\s+(me\s+)?(the\s+)?(evidence|findings|results)$",
        "show_findings",
        "Display collected findings for this session",
        "passive",
    ),
    (
        r"^what\s+(did\s+you\s+find|have\s+you\s+found)\??$",
        "show_findings",
        "Display collected findings for this session",
        "passive",
    ),
]


# Additional natural-language aliases for the 67 single-mode tools.
# Each alias is a complete phrase, not a new scanner option or execution mode.
_COMMAND_ALIAS_EXAMPLES = [
    ("inspect <target> for xss", "xss_scan", "Run Cross-Site Scripting Test (dalfox) for {target}", "active"),
    ("look for cross-site scripting on <target>", "xss_scan", "Run Cross-Site Scripting Test (dalfox) for {target}", "active"),
    ("run an xss check on <target>", "xss_scan", "Run Cross-Site Scripting Test (dalfox) for {target}", "active"),
    ("inspect <target> for command injection", "cmdi_scan", "Run Command Injection Testing (commix) for {target}", "intrusive"),
    ("look for command injection on <target>", "cmdi_scan", "Run Command Injection Testing (commix) for {target}", "intrusive"),
    ("identify command injection on <target>", "cmdi_scan", "Run Command Injection Testing (commix) for {target}", "intrusive"),
    ("run a command injection check on <target>", "cmdi_scan", "Run Command Injection Testing (commix) for {target}", "intrusive"),
    ("check command injection on <target>", "cmdi_scan", "Run Command Injection Testing (commix) for {target}", "intrusive"),
    ("inspect <target> for subdomain takeover", "takeover_scan", "Run Subdomain Takeover Check (subzy) for {target}", "active"),
    ("look for subdomain takeover on <target>", "takeover_scan", "Run Subdomain Takeover Check (subzy) for {target}", "active"),
    ("identify takeover risk on <target>", "takeover_scan", "Run Subdomain Takeover Check (subzy) for {target}", "active"),
    ("check takeover risk for <target>", "takeover_scan", "Run Subdomain Takeover Check (subzy) for {target}", "active"),
    ("run a subdomain takeover check on <target>", "takeover_scan", "Run Subdomain Takeover Check (subzy) for {target}", "active"),
    ("inspect <target> for cors configuration", "cors_scan", "Run CORS Misconfiguration Check (Corsy) for {target}", "passive"),
    ("audit jwt token <target>", "jwt_scan", "Run JWT Security Testing (jwt_tool) for {target}", "active"),
    ("inspect <target> for ssti", "ssti_scan", "Run Server-Side Template Injection Testing (tplmap) for {target}", "intrusive"),
    ("look for server-side template injection on <target>", "ssti_scan", "Run Server-Side Template Injection Testing (tplmap) for {target}", "intrusive"),
    ("run an ssti check on <target>", "ssti_scan", "Run Server-Side Template Injection Testing (tplmap) for {target}", "intrusive"),
    ("inspect <target> for open redirects", "redirect_scan", "Run Open Redirect Testing (Oralyzer) for {target}", "active"),
    ("look for open redirect issues on <target>", "redirect_scan", "Run Open Redirect Testing (Oralyzer) for {target}", "active"),
    ("run an open redirect check on <target>", "redirect_scan", "Run Open Redirect Testing (Oralyzer) for {target}", "active"),
    ("inspect <target> security headers", "headers_scan", "Run Security Headers Check (shcheck) for {target}", "passive"),
    ("review security headers on <target>", "headers_scan", "Run Security Headers Check (shcheck) for {target}", "passive"),
    ("audit http security headers for <target>", "headers_scan", "Run Security Headers Check (shcheck) for {target}", "passive"),
    ("inspect <target> for nosql injection", "nosqli_scan", "Run NoSQL Injection Testing (NoSQLMap) for {target}", "intrusive"),
    ("look for nosql injection on <target>", "nosqli_scan", "Run NoSQL Injection Testing (NoSQLMap) for {target}", "intrusive"),
    ("identify nosql injection issues on <target>", "nosqli_scan", "Run NoSQL Injection Testing (NoSQLMap) for {target}", "intrusive"),
    ("run a nosql injection check on <target>", "nosqli_scan", "Run NoSQL Injection Testing (NoSQLMap) for {target}", "intrusive"),
    ("check nosql injection on <target>", "nosqli_scan", "Run NoSQL Injection Testing (NoSQLMap) for {target}", "intrusive"),
    ("inspect <target> for xxe", "xxe_scan", "Run XXE Testing (XXExploiter) for {target}", "intrusive"),
    ("look for xml external entity issues on <target>", "xxe_scan", "Run XXE Testing (XXExploiter) for {target}", "intrusive"),
    ("identify xxe issues on <target>", "xxe_scan", "Run XXE Testing (XXExploiter) for {target}", "intrusive"),
    ("run an xxe check on <target>", "xxe_scan", "Run XXE Testing (XXExploiter) for {target}", "intrusive"),
    ("check xml external entity issues on <target>", "xxe_scan", "Run XXE Testing (XXExploiter) for {target}", "intrusive"),
    ("inspect repository <target> for secrets", "verified_secret_scan", "Run Verified Secret Scanning (TruffleHog) for {target}", "passive"),
    ("find verified secrets in <target>", "verified_secret_scan", "Run Verified Secret Scanning (TruffleHog) for {target}", "passive"),
    ("check <target> repository for exposed credentials", "verified_secret_scan", "Run Verified Secret Scanning (TruffleHog) for {target}", "passive"),
    ("run verified secret scanning on <target>", "verified_secret_scan", "Run Verified Secret Scanning (TruffleHog) for {target}", "passive"),
    ("look for leaked secrets in repository <target>", "verified_secret_scan", "Run Verified Secret Scanning (TruffleHog) for {target}", "passive"),
    ("audit login strength on <target>", "bruteforce_scan", "Run Login Brute-Forcing (Hydra) for {target}", "intrusive"),
    ("inspect <target> graphql", "graphql_scan", "Run GraphQL Security Check (graphql-cop) for {target}", "passive"),
    ("review graphql security on <target>", "graphql_scan", "Run GraphQL Security Check (graphql-cop) for {target}", "passive"),
    ("run a graphql security check on <target>", "graphql_scan", "Run GraphQL Security Check (graphql-cop) for {target}", "passive"),
    ("inspect <target> for ssrf", "ssrf_scan", "Run SSRF Testing (SSRFmap) for {target}", "intrusive"),
    ("look for server-side request forgery on <target>", "ssrf_scan", "Run SSRF Testing (SSRFmap) for {target}", "intrusive"),
    ("identify ssrf issues on <target>", "ssrf_scan", "Run SSRF Testing (SSRFmap) for {target}", "intrusive"),
    ("run an ssrf check on <target>", "ssrf_scan", "Run SSRF Testing (SSRFmap) for {target}", "intrusive"),
    ("check server-side request forgery on <target>", "ssrf_scan", "Run SSRF Testing (SSRFmap) for {target}", "intrusive"),
    ("inspect <target> for kubernetes issues", "k8s_scan", "Run Kubernetes Security Scan (kube-hunter) for {target}", "active"),
    ("check kubernetes exposure on <target>", "k8s_scan", "Run Kubernetes Security Scan (kube-hunter) for {target}", "active"),
    ("look for exposed kubernetes services on <target>", "k8s_scan", "Run Kubernetes Security Scan (kube-hunter) for {target}", "active"),
    ("run a kubernetes security check on <target>", "k8s_scan", "Run Kubernetes Security Scan (kube-hunter) for {target}", "active"),
    ("identify kubernetes security issues on <target>", "k8s_scan", "Run Kubernetes Security Scan (kube-hunter) for {target}", "active"),
    ("inspect <target> for network shares", "ad_scan", "Run Network Share Enumeration (CrackMapExec) for {target}", "active"),
    ("inspect javascript on <target> for secrets", "js_secret_scan", "Run Live JavaScript Secret Scan (SecretFinder) for {target}", "passive"),
    ("look for exposed secrets in <target> javascript", "js_secret_scan", "Run Live JavaScript Secret Scan (SecretFinder) for {target}", "passive"),
    ("scan javascript files on <target> for secrets", "js_secret_scan", "Run Live JavaScript Secret Scan (SecretFinder) for {target}", "passive"),
    ("look up accounts for username <target>", "username_scan", "Run Username OSINT (Sherlock) for {target}", "passive"),
    ("search public sites for username <target>", "username_scan", "Run Username OSINT (Sherlock) for {target}", "passive"),
    ("find public profiles for username <target>", "username_scan", "Run Username OSINT (Sherlock) for {target}", "passive"),
    ("look up public information for phone number <target>", "phone_scan", "Run Phone Number OSINT (PhoneInfoga) for {target}", "passive"),
    ("search public sources for phone number <target>", "phone_scan", "Run Phone Number OSINT (PhoneInfoga) for {target}", "passive"),
    ("check phone number details for <target>", "phone_scan", "Run Phone Number OSINT (PhoneInfoga) for {target}", "passive"),
    ("review kubernetes cis compliance for <target>", "k8s_compliance_scan", "Run Kubernetes CIS Compliance Check (kube-bench) for {target}", "passive"),
    ("assess cis benchmark compliance for kubernetes <target>", "k8s_compliance_scan", "Run Kubernetes CIS Compliance Check (kube-bench) for {target}", "passive"),
    ("run a kubernetes compliance audit for <target>", "k8s_compliance_scan", "Run Kubernetes CIS Compliance Check (kube-bench) for {target}", "passive"),
    ("review aws iam risk", "iam_risk_scan", "Run AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining) for {target}", "passive"),
    ("assess aws iam permissions", "iam_risk_scan", "Run AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining) for {target}", "passive"),
    ("find aws iam privilege escalation risks", "iam_risk_scan", "Run AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining) for {target}", "passive"),
    ("audit aws iam for privilege escalation", "iam_risk_scan", "Run AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining) for {target}", "passive"),
    ("look for <target> on github for exposed secrets", "github_leak_scan", "Run GitHub Leak Search (GitGraber) for {target}", "passive"),
    ("search public github for leaks related to <target>", "github_leak_scan", "Run GitHub Leak Search (GitGraber) for {target}", "passive"),
    ("find public github secrets for <target>", "github_leak_scan", "Run GitHub Leak Search (GitGraber) for {target}", "passive"),
    ("check github repositories for <target> leaks", "github_leak_scan", "Run GitHub Leak Search (GitGraber) for {target}", "passive"),
    ("search github code for exposed data about <target>", "github_leak_scan", "Run GitHub Leak Search (GitGraber) for {target}", "passive"),
    ("discover archived url parameters for <target>", "passive_param_scan", "Run Passive Parameter Discovery (ParamSpider) for {target}", "passive"),
    ("find historical parameters for <target>", "passive_param_scan", "Run Passive Parameter Discovery (ParamSpider) for {target}", "passive"),
    ("search archived urls for parameters on <target>", "passive_param_scan", "Run Passive Parameter Discovery (ParamSpider) for {target}", "passive"),
    ("look up registration information for <target>", "whois_scan", "Run Domain Registration Lookup (whois) for {target}", "passive"),
    ("find domain owner details for <target>", "whois_scan", "Run Domain Registration Lookup (whois) for {target}", "passive"),
    ("retrieve whois registration data for <target>", "whois_scan", "Run Domain Registration Lookup (whois) for {target}", "passive"),
    ("inspect firebase exposure for <target>", "firebase_scan", "Run Firebase Database Exposure Check (Firebase Scanner) for {target}", "passive"),
    ("check <target> for exposed firebase data", "firebase_scan", "Run Firebase Database Exposure Check (Firebase Scanner) for {target}", "passive"),
    ("look for public firebase databases for <target>", "firebase_scan", "Run Firebase Database Exposure Check (Firebase Scanner) for {target}", "passive"),
    ("look up ssl labs rating for <target>", "ssl_grade_scan", "Run SSL Labs Grade (ssllabs-scan) for {target}", "passive"),
    ("retrieve the ssl labs grade for <target>", "ssl_grade_scan", "Run SSL Labs Grade (ssllabs-scan) for {target}", "passive"),
    ("check tls grade for <target>", "ssl_grade_scan", "Run SSL Labs Grade (ssllabs-scan) for {target}", "passive"),
    ("inspect <target> for exposed sensitive files", "exposed_files_scan", "Run Exposed Sensitive File Check (Snallygaster) for {target}", "passive"),
    ("verify dnssec records for <target>", "dnssec_scan", "Run DNSSEC Check (dig) for {target}", "passive"),
    ("inspect dnssec configuration for <target>", "dnssec_scan", "Run DNSSEC Check (dig) for {target}", "passive"),
    ("check dns security extensions on <target>", "dnssec_scan", "Run DNSSEC Check (dig) for {target}", "passive"),
    ("audit dnssec for <target>", "dnssec_scan", "Run DNSSEC Check (dig) for {target}", "passive"),
    ("look up dnssec status for <target>", "dnssec_scan", "Run DNSSEC Check (dig) for {target}", "passive"),
    ("look up certificate transparency entries for <target>", "cert_transparency_scan", "Run Certificate Transparency Lookup (crt.sh) for {target}", "passive"),
    ("search certificate logs for <target>", "cert_transparency_scan", "Run Certificate Transparency Lookup (crt.sh) for {target}", "passive"),
    ("find certificates issued for <target>", "cert_transparency_scan", "Run Certificate Transparency Lookup (crt.sh) for {target}", "passive"),
    ("inspect <target> for vpn endpoints", "vpn_scan", "Run VPN/IPSec Endpoint Check (ike-scan) for {target}", "passive"),
    ("check ipsec availability on <target>", "vpn_scan", "Run VPN/IPSec Endpoint Check (ike-scan) for {target}", "passive"),
    ("identify vpn services on <target>", "vpn_scan", "Run VPN/IPSec Endpoint Check (ike-scan) for {target}", "passive"),
    ("inspect rdp security on <target>", "rdp_scan", "Run RDP Configuration Check (rdp-sec-check) for {target}", "passive"),
    ("review remote desktop configuration for <target>", "rdp_scan", "Run RDP Configuration Check (rdp-sec-check) for {target}", "passive"),
    ("check remote desktop security on <target>", "rdp_scan", "Run RDP Configuration Check (rdp-sec-check) for {target}", "passive"),
    ("inspect <target> for prototype pollution", "proto_pollution_scan", "Run Prototype Pollution Check (PPMap) for {target}", "active"),
    ("look for prototype pollution issues on <target>", "proto_pollution_scan", "Run Prototype Pollution Check (PPMap) for {target}", "active"),
    ("identify prototype pollution on <target>", "proto_pollution_scan", "Run Prototype Pollution Check (PPMap) for {target}", "active"),
    ("run a prototype pollution check on <target>", "proto_pollution_scan", "Run Prototype Pollution Check (PPMap) for {target}", "active"),
    ("check for javascript prototype pollution on <target>", "proto_pollution_scan", "Run Prototype Pollution Check (PPMap) for {target}", "active"),
    ("check websocket endpoint <target> for security issues", "websocket_scan", "Run a bounded WSHawk WebSocket security assessment against {target}", "active"),
    ("check <target> for websocket security issues", "websocket_scan", "Run a bounded WSHawk WebSocket security assessment against {target}", "active"),
    ("find vulnerable certificate templates on <target>", "adcs_scan", "Find enabled vulnerable AD CS certificate templates on {target} using the existing Kerberos ticket", "active"),
    ("find writable active directory objects on <target>", "ad_writable_scan", "Enumerate directory objects writable by the current authorized identity on {target}", "active"),
    ("enumerate active directory trusts on <target>", "ad_trusts_scan", "Enumerate Active Directory trust relationships on {target}", "active"),
    ("map aws iam permissions using profile <target>", "aws_iam_map_scan", "Map AWS IAM permissions using the local profile {target}", "active"),
    ("enumerate aws iam role trusts using profile <target>", "aws_role_trusts_scan", "Enumerate AWS IAM role trust policies using the local profile {target}", "active"),
    ("enumerate aws resource trusts using profile <target>", "aws_resource_trusts_scan", "Enumerate AWS resource-based trust policies using the local profile {target}", "active"),
    ("enumerate aws public endpoints using profile <target>", "aws_public_endpoints_scan", "Enumerate public AWS service endpoints using the local profile {target}", "active"),
    ("enumerate aws network ports using profile <target>", "aws_network_ports_scan", "Enumerate potentially accessible AWS network ports using the local profile {target}", "active"),
    ("enumerate aws eks clusters using profile <target>", "aws_eks_inventory_scan", "Enumerate AWS EKS clusters using the local profile {target}", "active"),
    ("enumerate aws ecr repositories using profile <target>", "aws_ecr_inventory_scan", "Enumerate AWS ECR repositories using the local profile {target}", "active"),
    ("enumerate aws iam principals using profile <target>", "aws_iam_principals_scan", "Enumerate AWS IAM users and roles using the local profile {target}", "active"),
    ("enumerate aws access key metadata using profile <target>", "aws_access_key_inventory_scan", "Enumerate AWS IAM access-key metadata using the local profile {target} without retrieving secret keys", "active"),
    ("enumerate aws organization accounts using profile <target>", "aws_org_accounts_scan", "Enumerate AWS Organizations accounts using the local profile {target}", "active"),
    ("enumerate aws buckets using profile <target>", "aws_buckets_scan", "Enumerate AWS buckets using the local profile {target}", "active"),
    ("enumerate aws codebuild using profile <target>", "aws_codebuild_scan", "Enumerate AWS codebuild using the local profile {target}", "active"),
    ("enumerate aws databases using profile <target>", "aws_databases_scan", "Enumerate AWS databases using the local profile {target}", "active"),
    ("enumerate aws ecs tasks using profile <target>", "aws_ecs_tasks_scan", "Enumerate AWS ecs tasks using the local profile {target}", "active"),
    ("enumerate aws elastic network interfaces using profile <target>", "aws_elastic_network_interfaces_scan", "Enumerate AWS elastic network interfaces using the local profile {target}", "active"),
    ("enumerate aws filesystems using profile <target>", "aws_filesystems_scan", "Enumerate AWS filesystems using the local profile {target}", "active"),
    ("enumerate aws instances using profile <target>", "aws_instances_scan", "Enumerate AWS instances using the local profile {target}", "active"),
    ("enumerate aws inventory using profile <target>", "aws_inventory_scan", "Enumerate AWS inventory using the local profile {target}", "active"),
    ("enumerate aws lambda using profile <target>", "aws_lambda_scan", "Enumerate AWS lambda using the local profile {target}", "active"),
    ("enumerate aws outbound assumed roles using profile <target>", "aws_outbound_assumed_roles_scan", "Enumerate AWS outbound assumed roles using the local profile {target}", "active"),
    ("enumerate aws ram using profile <target>", "aws_ram_scan", "Enumerate AWS ram using the local profile {target}", "active"),
    ("enumerate aws route53 using profile <target>", "aws_route53_scan", "Enumerate AWS route53 using the local profile {target}", "active"),
    ("enumerate aws tags using profile <target>", "aws_tags_scan", "Enumerate AWS tags using the local profile {target}", "active"),
    ("enumerate aws workloads using profile <target>", "aws_workloads_scan", "Enumerate AWS workloads using the local profile {target}", "active"),
    ("enumerate aws ds using profile <target>", "aws_ds_scan", "Enumerate AWS ds using the local profile {target}", "active"),
    ("enumerate aws sns using profile <target>", "aws_sns_scan", "Enumerate AWS sns using the local profile {target}", "active"),
    ("enumerate aws sqs using profile <target>", "aws_sqs_scan", "Enumerate AWS sqs using the local profile {target}", "active"),
    ("enumerate aws secrets using profile <target>", "aws_secrets_scan", "Enumerate AWS secrets using the local profile {target}", "active"),
    ("enumerate aws cape using profile <target>", "aws_cape_scan", "Enumerate AWS cape using the local profile {target}", "active"),
    ("enumerate aws pmapper using profile <target>", "aws_pmapper_scan", "Enumerate AWS pmapper using the local profile {target}", "active"),
    ("run sharphound dc only collection for <target>", "ad_bloodhound_collect_scan", "Collect domain-controller-only Active Directory data for {target} with SharpHound", "active"),
    ("run local windows system and user enumeration with winpeas", "winpeas_local_enum_scan", "Run bounded local Windows system and user enumeration with WinPEAS", "active"),
    ("hunt for interesting files on smb shares on <target> with snaffler", "snaffler_share_hunt_scan", "Search readable SMB shares on the single host {target} for interesting files using Snaffler", "active"),
    ("find active directory delegation paths on <target>", "ad_delegation_scan", "Find Kerberos delegation relationships in the authorized Active Directory domain {target}", "active"),
    ("enumerate microsoft sql server info on <target>", "mssql_info_scan", "Read SQL Server instance information from {target} using SQLRecon", "active"),
    ("enumerate linked sql servers on <target>", "mssql_linked_servers_scan", "List linked SQL Server instances visible to the current Windows identity on {target}", "active"),
    ("find sql server impersonation permissions on <target>", "mssql_impersonation_enum_scan", "List SQL Server principals that the current Windows identity can impersonate on {target}", "active"),
    ("enumerate databases on sql server <target>", "mssql_databases_scan", "List databases visible to the current Windows identity on {target}", "active"),
    ("enumerate sql server users on <target>", "mssql_users_scan", "List SQL Server users and groups visible to the current Windows identity on {target}", "active"),
    ("check sql server audit status on <target>", "mssql_audit_status_scan", "Read SQL Server audit configuration status on {target}", "active"),
    ("check linked sql server rpc status on <target>", "mssql_rpc_status_scan", "Read linked SQL Server RPC settings on {target}", "active"),
    ("show my sql server privileges on <target>", "mssql_whoami_scan", "Show the current Windows identity SQL Server privileges on {target}", "active"),
    ("enumerate sql server spns in domain <target>", "mssql_spn_enum_scan", "Enumerate MSSQL service principal names in the authorized Active Directory domain {target}", "active"),
    ("run objection activity listing for <target>", "android_runtime_enum_scan", "List registered Android activities for package {target} on the locally connected device", "active"),
    ("enumerate runtime activities with objection for <target>", "android_runtime_enum_scan", "List registered Android activities for package {target} on the locally connected device", "active"),
    ("analyze procmon trace <target>", "crassus_local_privesc_scan", "Analyze the local Windows trace for privilege-escalation opportunities", "passive"),
    ("collect sccm attack paths for <target>", "sccm_attack_path_scan", "Collect SCCM attack-path relationships for the authorized Active Directory domain {target} using DC-only LDAP and DNS discovery", "passive"),
]
for _phrase, _tool, _description, _risk in _COMMAND_ALIAS_EXAMPLES:
    _target_pattern = (r"(?P<target>.+?\.pml)" if _tool == "crassus_local_privesc_scan" else r"(?P<target>\S+)")
    _pattern = _target_pattern.join(re.escape(part) for part in _phrase.split("<target>"))
    _PATTERNS.append((rf"^{_pattern}$", _tool, _description, _risk))


def _operation_options(tool: str, raw_input: str) -> dict | None:
    """Extract only explicitly supported, typed options; never pass raw CLI text."""
    text = raw_input.lower()
    options: dict = {}

    if tool == "subdomain_scan":
        if re.search(r"\brecursiv(e|ely)\b", text):
            options["recursive"] = True
        if "all passive sources" in text:
            options["all_sources"] = True
        return options

    if tool == "fast_port_scan":
        if re.search(r"\b(all|every)\s+ports?\b", text):
            options["top_ports"] = "full"
        top_match = re.search(r"\btop\s+(100|1000)\s+ports?\b", text)
        if top_match:
            options["top_ports"] = top_match.group(1)
        port_match = re.search(r"\bports\s+((?:\d{1,5}(?:-\d{1,5})?)(?:,\d{1,5}(?:-\d{1,5})?)*)", text)
        if port_match:
            spec = port_match.group(1)
            for item in spec.split(","):
                parts = [int(value) for value in item.split("-")]
                if any(value < 1 or value > 65535 for value in parts) or (len(parts) == 2 and parts[0] > parts[1]):
                    return None
            options["ports"] = spec
        rate_match = re.search(r"\bat\s+(\d{2,4})\s+probes?\s+per\s+second\b", text)
        if rate_match:
            rate = int(rate_match.group(1))
            if not 25 <= rate <= 1000:
                return None
            options["rate"] = rate
        if "service discovery" in text:
            options["service_discovery"] = True
        if "top_ports" in options and "ports" in options:
            return None
        return options

    if tool == "iac_scan":
        framework_map = {
            "terraform plan": "terraform_plan",
            "cloudformation": "cloudformation",
            "kubernetes": "kubernetes",
            "k8s": "kubernetes",
            "dockerfile": "dockerfile",
            "helm": "helm",
            "serverless": "serverless",
            "openapi": "openapi",
            "secrets": "secrets",
            "arm": "arm",
            "bicep": "bicep",
            "argo workflows": "argo_workflows",
            "github actions": "github_actions",
            "gitlab ci": "gitlab_ci",
            "terraform": "terraform",
        }
        matches_with_positions = []
        for phrase, value in framework_map.items():
            for match in re.finditer(r"\b" + re.escape(phrase) + r"\b", text):
                if phrase == "terraform" and re.match(r"\s+plan\b", text[match.end():]):
                    continue
                matches_with_positions.append((match.start(), -len(phrase), value))
        matches = []
        for _position, _length, value in sorted(matches_with_positions):
            if value not in matches:
                matches.append(value)
        if matches:
            options["frameworks"] = matches
        return options

    if tool == "spider_scan":
        depth = re.search(r"\bto\s+depth\s+([1-4])\b", text)
        if depth:
            options["depth"] = int(depth.group(1))
        if "include sitemap" in text:
            options["sitemap"] = True
        agent = re.search(r"\b(web|mobile)\s+user\s+agent\b", text)
        if agent:
            options["user_agent"] = "mobi" if agent.group(1) == "mobile" else "web"
        return options

    if tool == "dns_toolkit_scan":
        allowed_types = {"a", "aaaa", "cname", "mx", "txt", "ns", "srv", "ptr", "soa", "caa"}
        type_match = re.search(
            r"\blook up ((?:a|aaaa|cname|mx|txt|ns|srv|ptr|soa|caa)(?:\s+and\s+(?:a|aaaa|cname|mx|txt|ns|srv|ptr|soa|caa))*)\s+(?:dns\s+)?records\b",
            text,
        )
        if type_match:
            record_types = [part.strip() for part in type_match.group(1).split(" and ")]
            if not record_types or any(item not in allowed_types for item in record_types):
                return None
            options["record_types"] = record_types
        rate_match = re.search(r"\bat\s+(\d{1,3})\s+queries\s+per\s+second\b", text)
        if rate_match:
            rate = int(rate_match.group(1))
            if not 1 <= rate <= 100:
                return None
            options["rate_limit"] = rate
        return options

    if tool == "code_scan":
        rules = {
            "security audit": "security-audit",
            "owasp top ten": "owasp-top-ten",
            "secrets": "secrets",
            "default": "default",
        }
        for phrase, rule_set in rules.items():
            if phrase in text and "rules" in text:
                options["rule_sets"] = [rule_set]
                break
        return options

    if tool == "tls_scan":
        check_map = {
            "protocols": "protocols",
            "cipher suites": "ciphers",
            "forward secrecy": "forward_secrecy",
            "server preference": "server_preference",
            "server defaults": "server_defaults",
            "security headers": "headers",
        }
        selected = [check for phrase, check in check_map.items() if re.search(r"\b" + re.escape(phrase) + r"\b", text)]
        if selected:
            options["checks"] = selected
        return options

    if tool == "ssh_audit_scan":
        if "warnings only" in text:
            options["level"] = "warn"
        elif "failures only" in text:
            options["level"] = "fail"
        port = re.search(r"\bport\s+(\d+)\b", text)
        if port:
            options["port"] = int(port.group(1))
        return options

    if tool == "subdomain_permutation_scan":
        if "without resolving" in text:
            options["resolve"] = False
        return options

    if tool == "screenshot_scan":
        if "full-page" in text:
            options["full_page"] = True
        if re.search(r"\bpng\b", text):
            options["format"] = "png"
        return options

    if tool == "cloud_bucket_scan":
        if "cloud apps" in text:
            options["mode"] = "app"
        provider = re.search(r"\b(amazon|aws|google|gcp|microsoft|azure|digitalocean|alibaba|vultr|linode)\b", text)
        if provider:
            options["provider"] = {
                "aws": "amazon",
                "gcp": "google",
                "azure": "microsoft",
            }.get(provider.group(1), provider.group(1))
        return options

    if tool == "waf_scan":
        if "all wafs" in text:
            options["find_all"] = True
        return options

    if tool == "typosquat_scan":
        if "whois" in text:
            options["whois"] = True
        return options

    if tool == "jslib_scan":
        if "generate an sbom" in text:
            options["sbom"] = True
        return options

    if tool == "osint_scan":
        source = re.search(r"\busing\s+(crtsh|certspotter)\s+only\b", text)
        if source:
            options["sources"] = [source.group(1)]
        limit = re.search(r"\bwith\s+a\s+limit\s+of\s+(50|100|250|500)\s+results\b", text)
        if limit:
            options["limit"] = int(limit.group(1))
        return options

    if tool == "dependency_scan":
        if "using lockfile" in text:
            options["mode"] = "lockfile"
        return options

    if tool == "metadata_scan":
        file_type = re.search(r"\busing\s+(pdf|word|spreadsheet|presentation)\s+files\b", text)
        if file_type:
            options["file_types"] = {
                "pdf": ["pdf"],
                "word": ["doc", "docx"],
                "spreadsheet": ["xls", "xlsx"],
                "presentation": ["ppt", "pptx"],
            }[file_type.group(1)]
        limit = re.search(r"\bwith\s+a\s+limit\s+of\s+(10|20|50)\s+documents\b", text)
        if limit:
            options["limit"] = int(limit.group(1))
        return options

    if tool == "ruby_code_scan":
        confidence = re.search(r"\b(low|medium|high) confidence\b", text)
        if confidence:
            options["confidence"] = confidence.group(1)
        return options

    if tool == "go_code_scan":
        severity = re.search(r"\b(low|medium|high)\s+severity\b", text)
        confidence = re.search(r"\b(low|medium|high)\s+confidence\b", text)
        if severity:
            options["severity"] = severity.group(1)
        if confidence:
            options["confidence"] = confidence.group(1)
        if "include tests" in text:
            options["include_tests"] = True
        if "exclude generated code" in text:
            options["exclude_generated"] = True
        return options

    if tool == "directory_scan":
        profile_match = re.search(r"\b(api|admin|backup)\s+wordlist\b", text)
        extension_match = re.search(r"\b(web|scripts|backup)\s+extension\s+profile\b", text)
        rate_match = re.search(r"\bat\s+(\d{1,2})\s+requests?\s+per\s+second\b", text)
        if profile_match:
            options["wordlist_profile"] = profile_match.group(1)
        if extension_match:
            options["extension_profile"] = extension_match.group(1)
        if rate_match:
            rate = int(rate_match.group(1))
            if not 1 <= rate <= 20:
                return None
            options["rate_per_second"] = rate
        return options

    if tool == "deep_subdomain_scan":
        if "include data sources" in text:
            options["show_sources"] = True
        duration = re.search(r"\bfor\s+([2-5])\s+minutes\b", text)
        if duration:
            options["timeout_minutes"] = int(duration.group(1))
        return options

    if tool == "deep_crawl_scan":
        depth = re.search(r"\bto\s+depth\s+([1-4])\b", text)
        threads = re.search(r"\bwith\s+([1-4])\s+threads?\b", text)
        if depth:
            options["depth"] = int(depth.group(1))
        if threads:
            options["threads"] = int(threads.group(1))
        if re.search(r"\b(archived|wayback)\s+urls\b", text):
            options["wayback"] = True
        if "only extract urls" in text:
            options["only_urls"] = True
        return options

    if tool == "smart_directory_scan":
        depth = re.search(r"\bto\s+depth\s+([1-4])\b", text)
        limit = re.search(r"\bpage\s+limit\s+(\d+)\b", text)
        delay = re.search(r"\b([1-3])\s+second\s+delay\b", text)
        if depth:
            options["max_depth"] = int(depth.group(1))
        if limit:
            value = int(limit.group(1))
            if not 10 <= value <= 500:
                return None
            options["page_limit"] = value
        if delay:
            options["delay_seconds"] = int(delay.group(1))
        if "without following subdomains" in text:
            options["same_site_only"] = True
        return options

    if tool == "param_scan":
        method = re.search(r"\busing\s+(get|post|json|xml)\b", text)
        chunk = re.search(r"\bchunk\s+size\s+(25|50|100|250|500)\b", text)
        rate = re.search(r"\bat\s+(\d+)\s+requests?\s+per\s+second\b", text)
        delay = re.search(r"\b([1-3])\s+second\s+delay\b", text)
        if method:
            options["method"] = method.group(1).upper()
        if chunk:
            options["chunk_size"] = int(chunk.group(1))
        if rate:
            rate_value = int(rate.group(1))
            if not 1 <= rate_value <= 5:
                return None
            options["rate_limit"] = rate_value
        if delay:
            options["delay_seconds"] = int(delay.group(1))
        if "stable request mode" in text:
            options["stable"] = True
        if "passive sources" in text:
            options["passive_sources"] = True
        if options.get("stable") and ("rate_limit" in options or "delay_seconds" in options):
            return None
        return options

    if tool == "archive_url_scan":
        providers = []
        if "from wayback only" in text:
            providers = ["wayback"]
        elif "from commoncrawl only" in text:
            providers = ["commoncrawl"]
        elif "from otx only" in text:
            providers = ["otx"]
        elif "from urlscan only" in text:
            providers = ["urlscan"]
        elif "from wayback and commoncrawl" in text:
            providers = ["wayback", "commoncrawl"]
        if providers:
            options["providers"] = providers
        if "collapse query parameters" in text:
            options["collapse_parameters"] = True
        if "without subdomains" in text:
            options["include_subdomains"] = False
        blacklist = re.search(r"\bskip\s+(images|static files|archives)\b", text)
        if blacklist:
            options["blacklist_profile"] = {
                "images": "images",
                "static files": "static",
                "archives": "archives",
            }[blacklist.group(1)]
        threads = re.search(r"\busing\s+([1-3])\s+workers\b", text)
        if threads:
            options["threads"] = int(threads.group(1))
        return options

    if tool == "ultra_fast_port_scan":
        port_list = re.search(r"\bfor\s+ports\s+((?:\d{1,5})(?:,\d{1,5})*)\b", text)
        port_range = re.search(r"\bfor\s+port\s+range\s+(\d{1,5}-\d{1,5})\b", text)
        batch = re.search(r"\busing\s+(100|250|500)\s+port\s+batches\b", text)
        if port_list:
            values = [int(value) for value in port_list.group(1).split(",")]
            if any(value < 1 or value > 65535 for value in values) or len(values) != len(set(values)):
                return None
            options["ports"] = port_list.group(1)
        if port_range:
            start, end = [int(value) for value in port_range.group(1).split("-")]
            if not 1 <= start < end <= 65535 or end - start > 5000:
                return None
            options["range"] = port_range.group(1)
        if port_list and port_range:
            return None
        if batch:
            options["batch_size"] = int(batch.group(1))
        if "only list open ports" in text:
            options["ports_only"] = True
        return options

    if tool == "dns_scan":
        if re.search(r"\bsrv\s+records\b", text):
            options["type"] = "srv"
        elif "using certificate transparency" in text:
            options["type"] = "crt"
        server = re.search(r"\busing dns server\s+(\d{1,3}(?:\.\d{1,3}){3})\b", text)
        if server:
            options["name_server"] = server.group(1)
        if "over tcp" in text:
            options["tcp"] = True
        threads = re.search(r"\bwith\s+([1-3])\s+threads\b", text)
        if threads:
            options["threads"] = int(threads.group(1))
        lifetime = re.search(r"\bwith\s+([1-5])\s+second\s+timeout\b", text)
        if lifetime:
            options["lifetime"] = int(lifetime.group(1))
        return options

    if tool == "wordpress_scan":
        mapping = {
            "vulnerable wordpress plugins": "vp",
            "all wordpress plugins": "ap",
            "vulnerable wordpress themes": "vt",
            "all wordpress themes": "at",
            "wordpress config backups": "cb",
            "wordpress database exports": "dbe",
            "wordpress backup folders": "bf",
        }
        for phrase, code in mapping.items():
            if phrase in text:
                options["enumerate"] = [code]
                break
        detection = re.search(r"\b(passive|mixed)\s+detection\b", text)
        if detection:
            options["plugins_detection"] = detection.group(1)
        return options

    if tool == "web_scan":
        if "safe baseline checks" in text:
            options["profile"] = "safe_baseline"
        elif "misconfiguration only" in text:
            options["profile"] = "misconfiguration"
        elif "interesting files only" in text:
            options["profile"] = "interesting_files"
        elif "information disclosure only" in text:
            options["profile"] = "information_disclosure"
        elif "software identification only" in text:
            options["profile"] = "software_identification"
        return options

    if tool == "drupal_scan":
        for phrase, code in (
            ("drupal plugins only", "plugins"),
            ("drupal plugins with", "plugins"),
            ("drupal themes only", "themes"),
            ("drupal versions only", "versions"),
            ("interesting drupal urls only", "interesting_urls"),
        ):
            if phrase in text:
                options["enumerate"] = [code]
                break
        threads = re.search(r"\bwith\s+([1-4])\s+threads\b", text)
        if threads:
            options["threads"] = int(threads.group(1))
        return options

    if tool == "joomla_scan":
        if "joomla components" in text:
            options["enumerate_components"] = True
        timeout = re.search(r"\bwith\s+(5|10|15|20|30)\s+second\s+timeout\b", text)
        if timeout:
            options["timeout_seconds"] = int(timeout.group(1))
        return options

    if tool == "quick_tls_scan":
        mapping = (
            ("full certificate chain", "full_certificate_chain"),
            ("rejected ciphers", "show_rejected_ciphers"),
            ("iana cipher names", "iana_cipher_names"),
            ("using ipv6", "force_ipv6"),
            ("accepted client certificate authorities", "show_client_cas"),
            ("key exchange details", "cipher_details"),
            ("as an rdp service", "rdp"),
        )
        for phrase, option in mapping:
            if phrase in text:
                options[option] = True
        return options

    if tool == "port_scan":
        # These options remain unavailable until their safety and execution
        # semantics have a dedicated implementation.
        if re.search(r"\b(script scan|nse|stealth|decoy|spoof|fragment(?:ation)?|evasion|aggressive scan)\b", text):
            return None

        all_ports = bool(re.search(r"\b(all|every)\s+(tcp\s+)?ports?\b", text))
        top_match = re.search(r"\b(?:top|first)\s+(\d{1,4})\s+ports?\b", text)
        port_match = re.search(
            r"\bports?\s+((?:\d{1,5}(?:\s*-\s*\d{1,5})?)(?:\s*,\s*\d{1,5}(?:\s*-\s*\d{1,5})?)*)",
            text,
        )
        if sum((all_ports, top_match is not None, port_match is not None)) > 1:
            return None
        if all_ports:
            options["port_spec"] = "all"
        elif top_match:
            count = int(top_match.group(1))
            if not 1 <= count <= 1000:
                return None
            options["port_spec"] = "top"
            options["top_ports"] = count
        elif port_match:
            spec = re.sub(r"\s+", "", port_match.group(1))
            for item in spec.split(","):
                parts = item.split("-")
                values = [int(part) for part in parts]
                if any(value < 1 or value > 65535 for value in values):
                    return None
                if len(values) == 2 and values[0] > values[1]:
                    return None
            options["port_spec"] = "explicit"
            options["ports"] = spec

        if re.search(r"\b(udp|user datagram protocol)\b", text):
            options["transport"] = "udp"
        elif re.search(r"\b(tcp only|tcp scan)\b", text):
            options["transport"] = "tcp"

        if re.search(r"\b(service version|version detection|identify service versions?|detect service versions?|service detection)\b", text):
            options["service_detection"] = True
        if re.search(r"\b(os detection|operating system detection|detect the operating system|identify the operating system|identify operating system)\b", text):
            options["os_detection"] = True

        if re.search(r"\b(slow|less intrusive|careful) scan\b", text):
            options["timing"] = 2
        elif re.search(r"\b(normal speed|normal timing)\b", text):
            options["timing"] = 3
        elif re.search(r"\b(fast scan|faster scan)\b", text):
            options["timing"] = 4
        return options

    if tool == "vuln_scan":
        tag_map = {
            "cve": "cve",
            "cves": "cve",
            "misconfiguration": "misconfig",
            "misconfigurations": "misconfig",
            "exposure": "exposure",
            "exposures": "exposure",
            "technology templates": "tech",
            "ssl templates": "ssl",
            "tls templates": "ssl",
            "dns templates": "dns",
        }
        for phrase, tag in tag_map.items():
            if re.search(r"\b" + re.escape(phrase) + r"\b", text):
                options.setdefault("tags", [])
                if tag not in options["tags"]:
                    options["tags"].append(tag)
        severity = re.search(r"\b(info|informational|low|medium|moderate|high|critical) severity\b", text)
        if severity:
            value = severity.group(1)
            options["severity"] = {"informational": "info", "moderate": "medium"}.get(value, value)
        return options

    if tool == "tech_scan":
        if re.search(r"\b(low impact|low-impact|single request|one request|lightweight)\b", text):
            options["aggression"] = 1
        return options

    if tool == "probe_scan":
        probes = []
        for phrase, key in (
            ("content length", "content_length"),
            ("content type", "content_type"),
            ("response time", "response_time"),
            ("redirect location", "redirect_location"),
        ):
            if phrase in text:
                probes.append(key)
        if probes:
            options["probes"] = probes
        return options

    if tool == "crawl_scan":
        depth = re.search(r"\b(?:to|with)\s+(?:a\s+)?depth\s+(\d{1,2})\b", text)
        if depth:
            value = int(depth.group(1))
            if not 1 <= value <= 4:
                return None
            options["depth"] = value
        if re.search(r"\b(javascript|js)\s+(?:endpoints|crawling|files)|crawl javascript|include javascript\b", text):
            options["javascript"] = True
        if re.search(r"\b(robots(?:\.txt)?|sitemap(?:\.xml)?)\b", text):
            options["known_files"] = True
        return options

    if tool == "python_code_scan":
        severity = re.search(r"\b(low|medium|high) severity\b", text)
        confidence = re.search(r"\b(low|medium|high) confidence\b", text)
        if severity:
            options["severity"] = severity.group(1)
        if confidence:
            options["confidence"] = confidence.group(1)
        return options

    if tool == "container_scan":
        scanners = []
        for phrase, scanner in (
            ("vulnerability", "vuln"),
            ("vulnerabilities", "vuln"),
            ("misconfiguration", "misconfig"),
            ("misconfigurations", "misconfig"),
            ("secret", "secret"),
            ("secrets", "secret"),
            ("license", "license"),
            ("licenses", "license"),
        ):
            if re.search(r"\b" + re.escape(phrase) + r"\b", text) and scanner not in scanners:
                scanners.append(scanner)
        # The ordinary help example describes vulnerabilities, which is also
        # the image scanner's default. Only set the list when a narrower mode
        # was explicitly named or multiple scanner categories were requested.
        if scanners and ("misconfig" in scanners or "secret" in scanners or "license" in scanners or len(scanners) > 1):
            options["scanners"] = scanners
        return options

    return options

def _normalize_natural_command(raw_input: str) -> str:
    """Remove conversational wrappers without changing the command or target.

    This only normalizes polite framing. It does not infer a tool, invent
    scanner flags, or turn arbitrary text into a shell command.
    """
    command = str(raw_input or "").strip()
    # Strip common request framing in a bounded loop so stacked politeness
    # ("please, can you...") is accepted without rewriting the command body.
    prefixes = (
        r"^(?:hey,?\s+)?(?:can|could|would|will)\s+you(?:\s+please)?\s+",
        r"^(?:please,?\s+)?i\s+(?:want|need)\s+you\s+to\s+",
        r"^(?:please,?\s+)?i\s+(?:want|need)\s+to\s+",
        r"^please,?\s+",
        r"^help\s+me\s+(?:to\s+)?",
        r"^would\s+you\s+mind\s+",
    )
    for _ in range(3):
        previous = command
        for pattern in prefixes:
            command = re.sub(pattern, "", command, count=1, flags=re.IGNORECASE)
        if command == previous:
            break
    # Remove conversational closers only; preserve all words in the actual
    # scan request and all case-sensitive target material.
    command = re.sub(
        r"[,\s]+(?:please|for\s+me|right\s+now|now|thanks|thank\s+you)[.!?,\s]*$",
        "",
        command,
        flags=re.IGNORECASE,
    )
    return command.strip().rstrip(".!?").strip()


def _clean_target(target: Optional[str]) -> Optional[str]:
    """Remove a trailing English possessive marker from a captured target."""
    if target and target.lower().endswith("'s"):
        return target[:-2]
    return target


def parse(raw_input: str) -> Optional[Intent]:
    """
    Match raw English input against the phrase dictionary.
    Returns a structured Intent, or None if nothing matched
    (caller should show 'command not recognized', never guess).
    """
    # Match against a lowercased copy so verbs/phrasing are case-insensitive,
    # but pull the actual target text back out of the ORIGINAL, un-lowered
    # input - lowercasing a captured target would silently mangle anything
    # case-sensitive inside it, like a password in "user:Secret123@host".
    raw_stripped = _normalize_natural_command(raw_input)
    # Presentation-only result caps are safe for every registered tool.
    limit_match = re.search(r"\s+and\s+limit\s+findings\s+to\s+(10|25|50|100)\s*$", raw_stripped, re.IGNORECASE)
    if limit_match:
        base_phrase = raw_stripped[:limit_match.start()].rstrip()
        intent = parse(base_phrase)
        if intent is None:
            return None
        intent.extra = dict(intent.extra or {})
        intent.extra["max_findings"] = int(limit_match.group(1))
        intent.description += f" (show at most {limit_match.group(1)} findings)"
        intent.raw_phrase = raw_input
        return intent
    if re.search(r"\band\s+limit\s+findings\s+to\b", raw_stripped, re.IGNORECASE):
        return None

    normalized = raw_stripped.lower().rstrip(".")

    for pattern, tool, desc_template, risk in _PATTERNS:
        match = re.match(pattern, normalized)
        if match:
            groups = match.groupdict()
            if "target" in groups and groups["target"] is not None:
                target = _clean_target(raw_stripped[match.start("target"):match.end("target")])
            else:
                target = None
            description = desc_template.format(target=target) if target else desc_template
            extra = _operation_options(tool, raw_input)
            if extra is None:
                return None
            if extra and target:
                details = []
                if extra.get("port_spec") == "all":
                    details.append("all TCP ports")
                elif extra.get("port_spec") == "explicit":
                    details.append(f"ports {extra['ports']}")
                elif extra.get("port_spec") == "top":
                    details.append(f"top {extra['top_ports']} ports")
                if extra.get("transport") == "udp":
                    details.append("UDP")
                if extra.get("service_detection"):
                    details.append("service/version detection")
                if extra.get("os_detection"):
                    details.append("OS detection")
                if extra.get("timing") == 2:
                    details.append("slower timing")
                elif extra.get("timing") == 3:
                    details.append("normal timing")
                elif extra.get("timing") == 4:
                    details.append("fast timing")
                if details:
                    description += " (" + ", ".join(details) + ")"
            return Intent(
                tool=tool,
                target=target,
                description=description,
                risk=risk,
                raw_phrase=raw_input,
                extra=extra,
            )

    return _fallback_parse(raw_input)


# A target-looking token: a domain/hostname (example.com,
# sub.example.co.uk), an IP, or a URL - with or without a scheme.
_TARGET_TOKEN_RE = re.compile(
    r"(?:https?://)?(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    r"|(?:https?://)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?:/\S*)?"
)


def _fallback_parse(raw_input: str) -> Optional[Intent]:
    """
    The strict patterns above only cover a fixed handful of exact
    phrasings per tool - anyone typing a real sentence in their own
    words ("can you test testphp.vulnweb.com for sql injection please")
    would miss every single one of them and get "not recognized" for
    almost everything they type, which is indistinguishable from the
    whole terminal being broken.

    This is a deliberately looser second pass: pull out anything that
    looks like a target, and separately find the longest topic keyword
    (the same dictionary "explain sql injection" already uses) anywhere
    in the sentence. If both are present, that's enough signal to build
    a real Intent - still a known, structured tool and risk level, never
    a guessed shell command, just a much more forgiving match on wording.
    """
    from parser.topics import find_tool_in_text

    target_match = _TARGET_TOKEN_RE.search(raw_input)
    if not target_match:
        return None
    target = _clean_target(target_match.group(0))

    # Do not let tool names embedded in a target hostname/URL influence intent.
    topic_text = _TARGET_TOKEN_RE.sub(" ", raw_input)
    tool = find_tool_in_text(topic_text)
    if not tool:
        return None

    desc_template = None
    risk = "active"
    for _pattern, pattern_tool, pattern_desc, pattern_risk in _PATTERNS:
        if pattern_tool == tool:
            desc_template = pattern_desc
            risk = pattern_risk
            break

    description = (
        desc_template.format(target=target) if desc_template
        else f"Run {tool.replace('_', ' ')} against {target}"
    )
    extra = _operation_options(tool, raw_input)
    if extra is None:
        return None
    if extra and target:
        details = []
        if extra.get("port_spec") == "all":
            details.append("all TCP ports")
        elif extra.get("port_spec") == "explicit":
            details.append(f"ports {extra['ports']}")
        elif extra.get("port_spec") == "top":
            details.append(f"top {extra['top_ports']} ports")
        if extra.get("transport") == "udp":
            details.append("UDP")
        if extra.get("service_detection"):
            details.append("service/version detection")
        if extra.get("os_detection"):
            details.append("OS detection")
        if extra.get("timing") == 2:
            details.append("slower timing")
        elif extra.get("timing") == 3:
            details.append("normal timing")
        elif extra.get("timing") == 4:
            details.append("fast timing")
        if details:
            description += " (" + ", ".join(details) + ")"
    return Intent(
        tool=tool,
        target=target,
        description=description,
        risk=risk,
        raw_phrase=raw_input,
        extra=extra,
    )


def risk_for(tool: str) -> str:
    """
    The risk level ("passive" | "active" | "intrusive") a tool's own
    phrase patterns declare, for callers that build an Intent directly
    instead of going through parse() - the Tools panel's "pick a tool
    and run it" path, for one. Falls back to "active" (the middle,
    confirm-first tier) if a tool somehow has no pattern registered,
    so an unrecognized tool is never silently treated as passive.
    """
    for _pattern, pattern_tool, _desc_template, risk in _PATTERNS:
        if pattern_tool == tool:
            return risk
    return "active"


def list_supported_phrases() -> list[str]:
    """
    Human-readable list of example phrases, for help text.
    Kept deliberately simple - short, plain verb + target, no
    contractions or possessive grammar - since this is what people
    see as "how to talk to it." More flexible phrasings still work,
    they're just not what's shown here.
    """
    return [
        "collect sccm attack paths for example.internal",
        "find subdomains for example.com",
        "scan example.com for open ports",
        "find exposed directories on example.com",
        "check example.com for web vulnerabilities",
        "test example.com for sql injection",
        "check tls for example.com",
        "scan example.com for exposed secrets",
        "crawl example.com",
        "find hidden parameters on example.com",
        "check the technology on example.com",
        "find emails for example.com",
        "check example.com for wordpress issues",
        "do a deep subdomain scan on example.com",
        "check example.com for xss",
        "check if example.com is behind a waf",
        "check dns records for example.com",
        "check example.com for command injection",
        "run a full web scan on example.com",
        "do a quick port scan on example.com",
        "check if example.com is alive",
        "find old urls for example.com",
        "check example.com for subdomain takeover",
        "check example.com for cors issues",
        "take a screenshot of example.com",
        "check example.com for ssti",
        "find api routes on example.com",
        "check example.com for exposed git",
        "check the cms on example.com",
        "check example.com for open redirects",
        "check example.com for open buckets",
        "find document metadata for example.com",
        "check example.com joomla",
        "check example.com security headers",
        "check example.com drupal",
        "check example.com for vulnerable js libraries",
        "do a quick tls check on example.com",
        "check example.com for nosql injection",
        "check robots.txt for example.com",
        "check example.com for xxe",
        "check email someone@example.com",
        "run a zap scan on example.com",
        "deep scan example.com for secrets",
        "check example.com for default credentials",
        "find lookalike domains for example.com",
        "do a deep crawl of example.com",
        "find the origin ip for example.com",
        "find virtual hosts on example.com",
        "check example.com for smb shares",
        "check certificate for example.com",
        "show me the findings",
        "generate my report",
    ]
