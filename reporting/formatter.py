"""
Formats a ToolResult into clean, human-readable terminal output —
pairing raw findings with the plain-English explanation of what the
tool does, and being explicit about confirmed vs. needs-verification.
"""

from parser.explanations import get_explanation
from reporting.fix_suggestions import format_fix_block
from reporting.followups import suggestion_for
from reporting.glossary import gloss_for_findings


def format_result(result) -> str:
    """result: engine.adapters.base.ToolResult"""
    lines = []

    intent_key = _tool_to_intent_key(result.tool)
    exp = get_explanation(intent_key)
    if exp:
        lines.append(f"\n{exp.name}")
        lines.append(exp.why_it_matters)

    lines.append("")
    lines.append("-" * 50)

    if not result.ok and result.error:
        lines.append(f"  Could not complete: {result.error}")
        lines.append("-" * 50)
        return "\n".join(lines)

    if not result.findings:
        lines.append(f"  No findings for {result.target}.")
        lines.append("  (A clean result is a real result - nothing suspicious found.)")
    else:
        lines.append(f"  Findings for {result.target}:  (needs manual verification)")
        lines.append("")
        for f in result.findings[:25]:  # cap noisy output
            if isinstance(f, dict):
                lines.append(f"  - {_format_dict_finding(f)}")
            else:
                lines.append(f"  - {f}")
        if len(result.findings) > 25:
            lines.append(f"  ... and {len(result.findings) - 25} more (see full report)")

        glosses = gloss_for_findings(result.findings)
        if glosses:
            lines.append("")
            lines.append("  In plain English:")
            lines.extend(glosses)

        fix_block = format_fix_block(intent_key)
        if fix_block:
            lines.append(fix_block)

        followup = suggestion_for(intent_key)
        if followup:
            next_exp = get_explanation(followup.suggested_intent)
            lines.append("")
            lines.append("What next: " + followup.reason)
            if next_exp:
                lines.append(f'  Try saying: "{next_exp.example_phrase}"')

    lines.append("-" * 50)
    lines.append(
        "  Note: these are detected patterns, not confirmed vulnerabilities."
        "\n  Always verify manually before reporting anything."
    )

    return "\n".join(lines)


def _format_dict_finding(f: dict) -> str:
    # nuclei-style findings
    if "severity" in f:
        return f"[{f['severity'].upper()}] {f.get('name', f.get('template', ''))} - {f.get('matched_at', '')}"
    # gitleaks-style findings
    if "rule" in f:
        return f"{f['rule']} in {f.get('file', 'unknown file')} (line {f.get('line', '?')})"
    return str(f)


def _tool_to_intent_key(tool_name: str) -> str:
    """Map adapter tool name (e.g. 'nmap') back to the intent key used
    in explanations.py (e.g. 'port_scan'), since they're named differently.

    This used to only cover 4 tools (the first 4 ever added) and silently
    fell back to the raw tool name for everything else - which meant the
    plain-English explanation header never showed up for roughly 68 of the
    72 registered tools, since their ToolResult.tool string never matches
    an explanations.py key directly. Kept in sync with every adapter's
    ToolResult(tool=...) literal and its matching intent key.
    """
    mapping = {
        "nmap": "port_scan",
        "subfinder": "subdomain_scan",
        "nuclei": "vuln_scan",
        "gitleaks": "secret_scan",
        "testssl.sh": "tls_scan",
        "ffuf": "directory_scan",
        "katana": "crawl_scan",
        "arjun": "param_scan",
        "whatweb": "tech_scan",
        "theharvester": "osint_scan",
        "wpscan": "wordpress_scan",
        "sqlmap": "sqli_scan",
        "amass": "deep_subdomain_scan",
        "dalfox": "xss_scan",
        "wafw00f": "waf_scan",
        "dnsrecon": "dns_scan",
        "commix": "cmdi_scan",
        "nikto": "web_scan",
        "naabu": "fast_port_scan",
        "httpx": "probe_scan",
        "waybackurls": "history_scan",
        "subzy": "takeover_scan",
        "corsy": "cors_scan",
        "gowitness": "screenshot_scan",
        "jwt_tool": "jwt_scan",
        "tplmap": "ssti_scan",
        "kiterunner": "api_scan",
        "git-dumper": "git_scan",
        "cmseek": "cms_scan",
        "oralyzer": "redirect_scan",
        "s3scanner": "bucket_scan",
        "metagoofil": "metadata_scan",
        "joomscan": "joomla_scan",
        "shcheck": "headers_scan",
        "droopescan": "drupal_scan",
        "retire": "jslib_scan",
        "sslscan": "quick_tls_scan",
        "nosqlmap": "nosqli_scan",
        "parsero": "robots_scan",
        "xxexploiter": "xxe_scan",
        "holehe": "email_scan",
        "zap": "zap_scan",
        "trufflehog": "verified_secret_scan",
        "changeme": "default_creds_scan",
        "dnstwist": "typosquat_scan",
        "photon": "deep_crawl_scan",
        "cloudfail": "origin_ip_scan",
        "gobuster": "vhost_scan",
        "enum4linux-ng": "smb_scan",
        "sslyze": "cert_scan",
        "hydra": "bruteforce_scan",
        "graphql-cop": "graphql_scan",
        "interactsh-client": "oob_scan",
        "ssrfmap": "ssrf_scan",
        "trivy": "container_scan",
        "semgrep": "code_scan",
        "kube-hunter": "k8s_scan",
        "prowler": "cloud_scan",
        "crackmapexec": "ad_scan",
        "hashcat": "hash_crack_scan",
        "scoutsuite": "cloud_config_scan",
        "checkov": "iac_scan",
        "schemathesis": "api_fuzz_scan",
        "mobsfscan": "mobile_scan",
        "ldapdomaindump": "ldap_dump_scan",
        "secretsdump": "secrets_dump_scan",
        "bloodhound": "ad_map_scan",
        "linkfinder": "js_endpoint_scan",
        "secretfinder": "js_secret_scan",
        "sherlock": "username_scan",
        "phoneinfoga": "phone_scan",
        "cloudbrute": "cloud_bucket_scan",
        "gau": "archive_url_scan",
        "gospider": "spider_scan",
        "dnsx": "dns_toolkit_scan",
        "whatwaf": "waf_bypass_scan",
        "ppmap": "proto_pollution_scan",
        "GetUserSPNs": "kerberoast_scan",
    }
    return mapping.get(tool_name, tool_name)
