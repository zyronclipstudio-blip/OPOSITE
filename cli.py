#!/usr/bin/env python3
"""
OPOSITE CLI entry point.

Flow for every command:
  1. Parse the English input into a structured Intent (parser/dictionary.py)
     -> if unrecognized, show friendly help, never guess.
  2. Pass the Intent through Guardian (guardian/guardian.py)
     -> scope check (hard gate) + confirm-before-run for risky ops.
  3. If allowed, run the real tool via the registry (engine/registry.py).
  4. Format and display the result with plain-English explanation
     (reporting/formatter.py).
  5. Record it in history (reporting/history.py).
"""

import sys

from parser.dictionary import parse, list_supported_phrases
from parser.explanations import format_unrecognized_help, format_help, get_explanation
from guardian import guardian
from engine import registry, installer
from reporting.formatter import format_result
from reporting import history
from reporting.health_score import compute_for_target, format_health_score
from reporting.audit import run_audit, _DEPTH_LABELS


def _confirm(intent) -> bool:
    """The actual human-in-the-loop prompt Guardian calls into."""
    answer = input("\nProceed with this operation? [y/N]: ").strip().lower()
    return answer in ("y", "yes")


def _confirm_install(prompt_text: str) -> bool:
    """The human-in-the-loop prompt the installer calls into."""
    answer = input(f"\n{prompt_text}").strip().lower()
    return answer in ("y", "yes")


import re

# A few natural ways to ask for the same thing, each mapped to one action.
# The goal: you shouldn't need to remember exact command syntax, just
# describe what you want in whatever words come naturally.

_HELP_PATTERNS = [
    r"^help$", r"^\?$", r"^what can (you|i) do$", r"^what do you do$",
]

_HISTORY_ALL_PATTERNS = [
    r"^history$", r"^show (my )?history$", r"^what have i (done|run)( so far)?$",
]

_HISTORY_TOOL_PATTERNS = [
    r"^history (for )?(?P<tool>\S+)$",
    r"^show (my )?history for (?P<tool>\S+)$",
    r"^what have i run with (?P<tool>\S+)$",
]

_AUDIT_PATTERNS = [r"^audit$", r"^run an audit$", r"^do an audit$"]

_HEALTH_SCORE_PATTERNS = [
    r"^(health\s+score|score)\s+(for\s+)?(?P<target>\S+)$",
    r"^what('s| is)\s+(the\s+)?(health\s+)?score\s+for\s+(?P<target>\S+)$",
]

_SCOPE_ADD_PATTERNS = [
    r"^scope add (?P<target>\S+)$",
    r"^add (?P<target>\S+) to (my )?scope$",
    r"^authorize (?P<target>\S+)$",
    r"^i(\'m| am)? authorized( to test)? (?P<target>\S+)$",
]

_SCOPE_LIST_PATTERNS = [
    r"^scope$", r"^(show|what('s| is)) (my )?scope$",
    r"^what('s| is) (in )?my authorized scope$",
    r"^what am i authorized (for|to test)$",
]

_EXPLAIN_PATTERNS = [
    r"^explain (?P<topic>.+)$",
    r"^what('s| is) (a |an )?(?P<topic>.+)$",
    r"^why does (?P<topic>.+) matter$",
]

# Plain-English topic words -> the explanations.py key they map to.
_TOPIC_TO_TOOL = {
    "subdomain": "subdomain_scan", "subdomains": "subdomain_scan", "subdomain scan": "subdomain_scan",
    "port scan": "port_scan", "port": "port_scan", "ports": "port_scan", "open ports": "port_scan",
    "directory scan": "directory_scan", "directories": "directory_scan", "hidden files": "directory_scan",
    "vulnerability scan": "vuln_scan", "vuln scan": "vuln_scan", "vulnerabilities": "vuln_scan",
    "sql injection": "sqli_scan", "sqli": "sqli_scan",
    "tls": "tls_scan", "ssl": "tls_scan", "tls scan": "tls_scan",
    "secret scan": "secret_scan", "secrets": "secret_scan", "leaked credentials": "secret_scan",
    "crawl": "crawl_scan", "crawling": "crawl_scan", "crawl scan": "crawl_scan",
    "endpoints": "crawl_scan", "site map": "crawl_scan",
    "hidden parameters": "param_scan", "parameters": "param_scan", "param scan": "param_scan",
    "technology": "tech_scan", "tech scan": "tech_scan", "fingerprint": "tech_scan",
    "osint": "osint_scan", "public info": "osint_scan", "emails": "osint_scan",
    "wordpress": "wordpress_scan", "wordpress scan": "wordpress_scan",
    "deep subdomain scan": "deep_subdomain_scan", "amass": "deep_subdomain_scan",
    "xss": "xss_scan", "cross site scripting": "xss_scan", "cross-site scripting": "xss_scan",
    "waf": "waf_scan", "firewall": "waf_scan",
    "dns": "dns_scan", "dns records": "dns_scan",
    "command injection": "cmdi_scan", "cmdi": "cmdi_scan",
    "web scan": "web_scan", "nikto": "web_scan",
    "fast port scan": "fast_port_scan", "quick port scan": "fast_port_scan", "naabu": "fast_port_scan",
    "probe": "probe_scan", "live host": "probe_scan", "httpx": "probe_scan",
    "wayback": "history_scan", "historical urls": "history_scan", "old urls": "history_scan",
    "takeover": "takeover_scan", "subdomain takeover": "takeover_scan",
    "cors": "cors_scan", "cors scan": "cors_scan",
    "screenshot": "screenshot_scan", "gowitness": "screenshot_scan",
    "jwt": "jwt_scan", "json web token": "jwt_scan",
    "ssti": "ssti_scan", "template injection": "ssti_scan",
    "api scan": "api_scan", "api routes": "api_scan", "kiterunner": "api_scan",
    "exposed git": "git_scan", "git folder": "git_scan", "git dumper": "git_scan",
    "cms": "cms_scan", "cms scan": "cms_scan",
    "open redirect": "redirect_scan", "redirect": "redirect_scan",
    "bucket": "bucket_scan", "s3 bucket": "bucket_scan", "cloud storage": "bucket_scan",
    "metadata": "metadata_scan", "document metadata": "metadata_scan",
    "joomla": "joomla_scan", "joomscan": "joomla_scan",
    "security headers": "headers_scan", "headers": "headers_scan",
    "drupal": "drupal_scan", "droopescan": "drupal_scan",
    "vulnerable js": "jslib_scan", "javascript libraries": "jslib_scan", "retire.js": "jslib_scan",
    "quick tls": "quick_tls_scan", "sslscan": "quick_tls_scan",
    "nosql injection": "nosqli_scan", "nosqli": "nosqli_scan",
    "robots.txt": "robots_scan", "robots": "robots_scan",
    "xxe": "xxe_scan", "xml external entity": "xxe_scan",
    "email discovery": "email_scan", "holehe": "email_scan",
    "zap": "zap_scan", "zap scan": "zap_scan", "owasp zap": "zap_scan",
    "verified secrets": "verified_secret_scan", "trufflehog": "verified_secret_scan",
    "default credentials": "default_creds_scan", "default passwords": "default_creds_scan",
    "typosquatting": "typosquat_scan", "lookalike domains": "typosquat_scan", "dnstwist": "typosquat_scan",
    "deep crawl": "deep_crawl_scan", "photon": "deep_crawl_scan",
    "origin ip": "origin_ip_scan", "real ip": "origin_ip_scan", "cloudfail": "origin_ip_scan",
    "virtual hosts": "vhost_scan", "vhosts": "vhost_scan", "vhost scan": "vhost_scan",
    "smb": "smb_scan", "smb shares": "smb_scan", "enum4linux": "smb_scan",
    "certificate": "cert_scan", "certificate chain": "cert_scan", "sslyze": "cert_scan",
    "weak login": "bruteforce_scan", "brute force": "bruteforce_scan", "hydra": "bruteforce_scan",
    "graphql": "graphql_scan", "graphql scan": "graphql_scan",
    "oob": "oob_scan", "callback url": "oob_scan", "out of band": "oob_scan", "interactsh": "oob_scan",
    "ssrf": "ssrf_scan", "server side request forgery": "ssrf_scan",
    "container": "container_scan", "docker": "container_scan", "trivy": "container_scan",
    "static code scan": "code_scan", "sast": "code_scan", "semgrep": "code_scan",
    "kubernetes": "k8s_scan", "k8s": "k8s_scan", "kube-hunter": "k8s_scan",
    "cloud audit": "cloud_scan", "aws": "cloud_scan", "prowler": "cloud_scan",
    "network shares": "ad_scan", "ad scan": "ad_scan", "crackmapexec": "ad_scan",
    "active directory": "ad_scan",
    "hash crack": "hash_crack_scan", "hashcat": "hash_crack_scan", "password hashes": "hash_crack_scan",
    "cloud config": "cloud_config_scan", "scoutsuite": "cloud_config_scan", "azure": "cloud_config_scan",
    "gcp": "cloud_config_scan",
    "infrastructure as code": "iac_scan", "iac": "iac_scan", "checkov": "iac_scan", "terraform": "iac_scan",
    "api fuzz": "api_fuzz_scan", "schemathesis": "api_fuzz_scan", "api schema": "api_fuzz_scan",
    "mobile app": "mobile_scan", "mobsf": "mobile_scan", "android app": "mobile_scan", "apk": "mobile_scan",
    "ldap dump": "ldap_dump_scan", "ldapdomaindump": "ldap_dump_scan", "directory dump": "ldap_dump_scan",
    "secrets dump": "secrets_dump_scan", "secretsdump": "secrets_dump_scan", "credential audit": "secrets_dump_scan",
    "domain mapping": "ad_map_scan", "bloodhound": "ad_map_scan", "attack paths": "ad_map_scan",
    "js endpoints": "js_endpoint_scan", "linkfinder": "js_endpoint_scan", "hidden endpoints": "js_endpoint_scan",
    "js secrets": "js_secret_scan", "secretfinder": "js_secret_scan", "javascript secrets": "js_secret_scan",
    "username search": "username_scan", "sherlock": "username_scan", "username osint": "username_scan",
    "phone lookup": "phone_scan", "phoneinfoga": "phone_scan", "phone osint": "phone_scan",
    "cloud storage search": "cloud_bucket_scan", "cloudbrute": "cloud_bucket_scan",
    "dependencies": "dependency_scan", "dependency scan": "dependency_scan", "osv-scanner": "dependency_scan",
    "python code": "python_code_scan", "bandit": "python_code_scan",
    "go code": "go_code_scan", "gosec": "go_code_scan",
    "kubernetes compliance": "k8s_compliance_scan", "kube-bench": "k8s_compliance_scan", "cis benchmark": "k8s_compliance_scan",
    "iam risk": "iam_risk_scan", "cloudsplaining": "iam_risk_scan", "privilege escalation risk": "iam_risk_scan",
    "node code": "node_code_scan", "njsscan": "node_code_scan",
    "ruby code": "ruby_code_scan", "rails code": "ruby_code_scan", "brakeman": "ruby_code_scan",
    "docker host": "docker_host_scan", "docker bench": "docker_host_scan", "docker daemon": "docker_host_scan",
    "reflected params": "reflected_param_scan", "kxss": "reflected_param_scan",
    "github leaks": "github_leak_scan", "gitgraber": "github_leak_scan", "github search": "github_leak_scan",
    "full webapp scan": "webapp_fuzz_scan", "wapiti": "webapp_fuzz_scan",
    "archived parameters": "passive_param_scan", "paramspider": "passive_param_scan",
    "whois": "whois_scan", "domain registration": "whois_scan",
    "exposure": "exposure_scan", "internetdb": "exposure_scan", "shodan": "exposure_scan",
    "firebase": "firebase_scan", "firebase database": "firebase_scan",
    "ssl grade": "ssl_grade_scan", "ssl labs": "ssl_grade_scan", "ssllabs": "ssl_grade_scan",
    "exposed files": "exposed_files_scan", "snallygaster": "exposed_files_scan",
    "mail users": "smtp_enum_scan", "smtp enum": "smtp_enum_scan", "mail server users": "smtp_enum_scan",
    "dnssec": "dnssec_scan",
    "certificate transparency": "cert_transparency_scan", "crt.sh": "cert_transparency_scan", "cert history": "cert_transparency_scan",
    "security grade": "security_grade_scan", "observatory": "security_grade_scan", "mozilla observatory": "security_grade_scan",
    "subdomain permutations": "subdomain_permutation_scan", "altdns": "subdomain_permutation_scan",
    "dom scan": "dom_webapp_scan", "arachni": "dom_webapp_scan", "js aware scan": "dom_webapp_scan",
    "smart directory search": "smart_directory_scan", "dirhunt": "smart_directory_scan",
    "vpn": "vpn_scan", "ike-scan": "vpn_scan", "ipsec": "vpn_scan",
    "ssh audit": "ssh_audit_scan", "ssh-audit": "ssh_audit_scan",
    "rdp": "rdp_scan", "rdp audit": "rdp_scan", "remote desktop": "rdp_scan",
    "rustscan": "ultra_fast_port_scan", "ultra fast port scan": "ultra_fast_port_scan",
}


def _resolve_topic(topic: str) -> str | None:
    topic = topic.strip().rstrip("?").lower()
    if topic in _TOPIC_TO_TOOL:
        return _TOPIC_TO_TOOL[topic]
    # loose contains-match, e.g. "explain what a port scan does"
    for key, tool in _TOPIC_TO_TOOL.items():
        if key in topic:
            return tool
    return None


def _matches_any(text: str, patterns: list[str]) -> re.Match | None:
    for p in patterns:
        m = re.match(p, text)
        if m:
            return m
    return None


def handle_input(raw_input: str, confirm_callback=None, confirm_install_callback=None,
                  input_fn=None):
    """
    Process one line of input.

    confirm_callback / confirm_install_callback let a caller other than
    the plain terminal (for example, the GUI) supply their own
    yes/no prompt instead of the default blocking input() - the GUI
    passes a function that pops a dialog box instead of freezing on a
    console read. input_fn is the same idea for the audit wizard's
    short follow-up questions (target, depth). All three default to
    the normal terminal prompts.
    """
    confirm_callback = confirm_callback or _confirm
    confirm_install_callback = confirm_install_callback or _confirm_install
    input_fn = input_fn or input

    raw_input = raw_input.strip()
    normalized = raw_input.lower().rstrip(".")

    # Special commands - accept several natural phrasings, not one rigid syntax
    if _matches_any(normalized, _HELP_PATTERNS):
        print(format_unrecognized_help(list_supported_phrases()))
        return

    if _matches_any(normalized, _AUDIT_PATTERNS):
        target = input_fn("Target domain? > ").strip()
        depth_raw = input_fn("Depth? [1] Quick [2] Standard [3] Deep > ").strip().lower()
        depth = _DEPTH_LABELS.get(depth_raw)
        if not target:
            print("\nNo target given - cancelled.")
            return
        if not depth:
            print(f"\nDidn't recognize '{depth_raw}' as a depth - pick 1, 2, or 3. Cancelled.")
            return
        run_audit(target, depth, confirm_callback, confirm_install_callback)
        return

    if _matches_any(normalized, _HISTORY_ALL_PATTERNS):
        print(history.format_history(history.general_history(), "Recent activity"))
        return

    m = _matches_any(normalized, _HISTORY_TOOL_PATTERNS)
    if m:
        tool = m.group("tool")
        print(history.format_history(history.tool_history(tool), f"History for {tool}"))
        return

    m = _matches_any(normalized, _HEALTH_SCORE_PATTERNS)
    if m:
        target = m.group("target")
        result = compute_for_target(target)
        print(format_health_score(result, target))
        return

    m = _matches_any(normalized, _SCOPE_ADD_PATTERNS)
    if m:
        target = m.group("target")
        guardian.add_to_scope(target)
        print(f"\nAdded '{target}' to your authorized scope.")
        return

    if _matches_any(normalized, _SCOPE_LIST_PATTERNS):
        targets = guardian.load_scope()
        if not targets:
            print("\nNo authorized targets yet. Try: \"authorize example.com\"")
        else:
            print("\nYou're authorized to test:")
            for t in targets:
                print(f"  - {t}")
        return

    m = _matches_any(normalized, _EXPLAIN_PATTERNS)
    if m:
        tool = _resolve_topic(m.group("topic"))
        if tool:
            print(format_help(tool))
        else:
            print(
                "\nI don't have a plain-English explanation for that one yet. "
                "Try: \"explain port scan\", \"explain sql injection\", "
                "\"explain tls\", \"explain secret scan\"."
            )
        return

    # Normal English command
    intent = parse(raw_input)

    if intent is None:
        print(format_unrecognized_help(list_supported_phrases(), raw_input))
        return

    if not registry.is_registered(intent.tool):
        print(f"\n'{intent.description}' is recognized, but not wired up to a tool yet.")
        return

    allowed = guardian.gate(intent, confirm_callback=confirm_callback)
    if not allowed:
        history.record(intent.tool, intent.target or "n/a", raw_input, "blocked")
        return

    # Auto-install the underlying tool if it's missing, asking first.
    binary = registry.binary_for(intent.tool)
    if binary and not installer.offer_install(binary, confirm_callback=confirm_install_callback):
        history.record(intent.tool, intent.target or "n/a", raw_input, "error",
                        f"{binary} not available")
        return

    print(f"\nRunning: {intent.description} ...")
    result = registry.run(intent.tool, intent.target)
    print(format_result(result))

    outcome = "completed" if result.ok else "error"
    summary = f"{len(result.findings)} finding(s)" if result.ok else result.error
    history.record(intent.tool, intent.target or "n/a", raw_input, outcome, summary)


def main():
    print("OPOSITE - plain-English security testing")
    print("Type 'help' for what you can ask, or 'scope add <target>' to get started.\n")

    if len(sys.argv) > 1:
        # allow: oposite "scan example.com for open ports"
        handle_input(" ".join(sys.argv[1:]))
        return

    while True:
        try:
            raw = input("oposite> ")
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            break

        if raw.strip().lower() in ("exit", "quit"):
            print("Goodbye.")
            break

        if raw.strip():
            handle_input(raw)


if __name__ == "__main__":
    main()
