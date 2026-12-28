"""
Registry: maps an Intent's `tool` name to the adapter function that
actually runs it. This is the one place that connects "what the user
asked for" to "the real code that does it" — adding a new tool later
means adding one line here, not touching the parser or Guardian.
"""

from engine.adapters import (
    nmap_adapter, subfinder_adapter, nuclei_adapter, gitleaks_adapter,
    testssl_adapter, ffuf_adapter, katana_adapter, trufflehog_adapter,
    arjun_adapter, whatweb_adapter, theharvester_adapter, wpscan_adapter,
    sqlmap_adapter, amass_adapter, dalfox_adapter,
    wafw00f_adapter, dnsrecon_adapter, commix_adapter, nikto_adapter,
    naabu_adapter, httpx_adapter, waybackurls_adapter, subzy_adapter,
    corsy_adapter, gowitness_adapter, jwt_tool_adapter, tplmap_adapter,
    kiterunner_adapter, git_dumper_adapter, cmseek_adapter, oralyzer_adapter,
    s3scanner_adapter, metagoofil_adapter, joomscan_adapter, shcheck_adapter,
    droopescan_adapter, retire_adapter, sslscan_adapter, nosqlmap_adapter,
    parsero_adapter, xxexploiter_adapter, holehe_adapter, zap_adapter,
    changeme_adapter, dnstwist_adapter, photon_adapter,
    cloudfail_adapter, gobuster_vhost_adapter, enum4linux_adapter, sslyze_adapter,
    hydra_adapter, graphql_cop_adapter, interactsh_adapter, ssrfmap_adapter,
    trivy_adapter, semgrep_adapter, kubehunter_adapter, prowler_adapter,
    crackmapexec_adapter, hashcat_adapter, scoutsuite_adapter, checkov_adapter,
    schemathesis_adapter, mobsfscan_adapter, ldapdomaindump_adapter,
    secretsdump_adapter, bloodhound_adapter,
    linkfinder_adapter, secretfinder_adapter, sherlock_adapter,
    phoneinfoga_adapter, cloudbrute_adapter,
    osvscanner_adapter, bandit_adapter, gosec_adapter, kubebench_adapter,
    cloudsplaining_adapter,
    njsscan_adapter, brakeman_adapter, dockerbench_adapter, kxss_adapter,
    gitgraber_adapter, wapiti_adapter, paramspider_adapter, whois_adapter,
    internetdb_adapter,
    firebase_scan_adapter, ssllabs_adapter, snallygaster_adapter,
    smtpuserenum_adapter, dnssec_adapter, crtsh_adapter,
    observatory_adapter, altdns_adapter, zap_full_scan_adapter, dirhunt_adapter,
    ikescan_adapter, sshaudit_adapter, rdpseccheck_adapter, rustscan_adapter,
    gau_adapter, gospider_adapter, dnsx_adapter, whatwaf_adapter,
    ppmap_adapter, getuserspns_adapter,
)
from engine.adapters.base import ToolResult
from guardian.protected_assets import (
    ACTIVE_TARGET, is_protected_target, protected_target_message,
    record_blocked_attempt,
)

# tool name (from parser/dictionary.py) -> callable(target) -> ToolResult
_REGISTRY = {
    "port_scan": nmap_adapter.scan,
    "subdomain_scan": subfinder_adapter.scan,
    "vuln_scan": nuclei_adapter.scan,
    "secret_scan": gitleaks_adapter.scan,
    "tls_scan": testssl_adapter.scan,
    "directory_scan": ffuf_adapter.scan,
    "crawl_scan": katana_adapter.scan,
    "param_scan": arjun_adapter.scan,
    "tech_scan": whatweb_adapter.scan,
    "osint_scan": theharvester_adapter.scan,
    "wordpress_scan": wpscan_adapter.scan,
    "sqli_scan": sqlmap_adapter.scan,
    "deep_subdomain_scan": amass_adapter.scan,
    "xss_scan": dalfox_adapter.scan,
    "waf_scan": wafw00f_adapter.scan,
    "dns_scan": dnsrecon_adapter.scan,
    "cmdi_scan": commix_adapter.scan,
    "web_scan": nikto_adapter.scan,
    "fast_port_scan": naabu_adapter.scan,
    "probe_scan": httpx_adapter.scan,
    "history_scan": waybackurls_adapter.scan,
    "takeover_scan": subzy_adapter.scan,
    "cors_scan": corsy_adapter.scan,
    "screenshot_scan": gowitness_adapter.scan,
    "jwt_scan": jwt_tool_adapter.scan,
    "ssti_scan": tplmap_adapter.scan,
    "api_scan": kiterunner_adapter.scan,
    "git_scan": git_dumper_adapter.scan,
    "cms_scan": cmseek_adapter.scan,
    "redirect_scan": oralyzer_adapter.scan,
    "bucket_scan": s3scanner_adapter.scan,
    "metadata_scan": metagoofil_adapter.scan,
    "joomla_scan": joomscan_adapter.scan,
    "headers_scan": shcheck_adapter.scan,
    "drupal_scan": droopescan_adapter.scan,
    "jslib_scan": retire_adapter.scan,
    "quick_tls_scan": sslscan_adapter.scan,
    "nosqli_scan": nosqlmap_adapter.scan,
    "robots_scan": parsero_adapter.scan,
    "xxe_scan": xxexploiter_adapter.scan,
    "email_scan": holehe_adapter.scan,
    "zap_scan": zap_adapter.scan,
    "verified_secret_scan": trufflehog_adapter.scan,
    "default_creds_scan": changeme_adapter.scan,
    "typosquat_scan": dnstwist_adapter.scan,
    "deep_crawl_scan": photon_adapter.scan,
    "origin_ip_scan": cloudfail_adapter.scan,
    "vhost_scan": gobuster_vhost_adapter.scan,
    "smb_scan": enum4linux_adapter.scan,
    "cert_scan": sslyze_adapter.scan,
    "bruteforce_scan": hydra_adapter.scan,
    "graphql_scan": graphql_cop_adapter.scan,
    "oob_scan": interactsh_adapter.scan,
    "ssrf_scan": ssrfmap_adapter.scan,
    "container_scan": trivy_adapter.scan,
    "code_scan": semgrep_adapter.scan,
    "k8s_scan": kubehunter_adapter.scan,
    "cloud_scan": prowler_adapter.scan,
    "ad_scan": crackmapexec_adapter.scan,
    "hash_crack_scan": hashcat_adapter.scan,
    "cloud_config_scan": scoutsuite_adapter.scan,
    "iac_scan": checkov_adapter.scan,
    "api_fuzz_scan": schemathesis_adapter.scan,
    "mobile_scan": mobsfscan_adapter.scan,
    "ldap_dump_scan": ldapdomaindump_adapter.scan,
    "secrets_dump_scan": secretsdump_adapter.scan,
    "ad_map_scan": bloodhound_adapter.scan,
    "js_endpoint_scan": linkfinder_adapter.scan,
    "js_secret_scan": secretfinder_adapter.scan,
    "username_scan": sherlock_adapter.scan,
    "phone_scan": phoneinfoga_adapter.scan,
    "cloud_bucket_scan": cloudbrute_adapter.scan,
    "dependency_scan": osvscanner_adapter.scan,
    "python_code_scan": bandit_adapter.scan,
    "go_code_scan": gosec_adapter.scan,
    "k8s_compliance_scan": kubebench_adapter.scan,
    "iam_risk_scan": cloudsplaining_adapter.scan,
    "node_code_scan": njsscan_adapter.scan,
    "ruby_code_scan": brakeman_adapter.scan,
    "docker_host_scan": dockerbench_adapter.scan,
    "reflected_param_scan": kxss_adapter.scan,
    "github_leak_scan": gitgraber_adapter.scan,
    "webapp_fuzz_scan": wapiti_adapter.scan,
    "passive_param_scan": paramspider_adapter.scan,
    "whois_scan": whois_adapter.scan,
    "exposure_scan": internetdb_adapter.scan,
    "firebase_scan": firebase_scan_adapter.scan,
    "ssl_grade_scan": ssllabs_adapter.scan,
    "exposed_files_scan": snallygaster_adapter.scan,
    "smtp_enum_scan": smtpuserenum_adapter.scan,
    "dnssec_scan": dnssec_adapter.scan,
    "cert_transparency_scan": crtsh_adapter.scan,
    "security_grade_scan": observatory_adapter.scan,
    "subdomain_permutation_scan": altdns_adapter.scan,
    "dom_webapp_scan": zap_full_scan_adapter.scan,
    "smart_directory_scan": dirhunt_adapter.scan,
    "vpn_scan": ikescan_adapter.scan,
    "ssh_audit_scan": sshaudit_adapter.scan,
    "rdp_scan": rdpseccheck_adapter.scan,
    "ultra_fast_port_scan": rustscan_adapter.scan,
    "archive_url_scan": gau_adapter.scan,
    "spider_scan": gospider_adapter.scan,
    "dns_toolkit_scan": dnsx_adapter.scan,
    "waf_bypass_scan": whatwaf_adapter.scan,
    "proto_pollution_scan": ppmap_adapter.scan,
    "kerberoast_scan": getuserspns_adapter.scan,
}

# tool name (intent key) -> actual binary name to check/install
_BINARY_NAMES = {
    "port_scan": "nmap",
    "subdomain_scan": "subfinder",
    "vuln_scan": "nuclei",
    "secret_scan": "gitleaks",
    "tls_scan": "testssl.sh",
    "directory_scan": "ffuf",
    "crawl_scan": "katana",
    "param_scan": "arjun",
    "tech_scan": "whatweb",
    "osint_scan": "theHarvester",
    "wordpress_scan": "wpscan",
    "sqli_scan": "sqlmap",
    "deep_subdomain_scan": "amass",
    "xss_scan": "dalfox",
    "waf_scan": "wafw00f",
    "dns_scan": "dnsrecon",
    "cmdi_scan": "commix",
    "web_scan": "nikto",
    "fast_port_scan": "naabu",
    "probe_scan": "httpx",
    "history_scan": "waybackurls",
    "takeover_scan": "subzy",
    "cors_scan": "corsy",
    "screenshot_scan": "gowitness",
    "jwt_scan": "jwt_tool",
    "ssti_scan": "tplmap",
    "api_scan": "kr",
    "git_scan": "git-dumper",
    "cms_scan": "cmseek",
    "redirect_scan": "oralyzer",
    "bucket_scan": "s3scanner",
    "metadata_scan": "metagoofil",
    "joomla_scan": "joomscan",
    "headers_scan": "shcheck",
    "drupal_scan": "droopescan",
    "jslib_scan": "retire",
    "quick_tls_scan": "sslscan",
    "nosqli_scan": "nosqlmap",
    "robots_scan": "parsero",
    "xxe_scan": "xxexploiter",
    "email_scan": "holehe",
    "zap_scan": "zap-baseline.py",
    "verified_secret_scan": "trufflehog",
    "default_creds_scan": "changeme",
    "typosquat_scan": "dnstwist",
    "deep_crawl_scan": "photon",
    "origin_ip_scan": "cloudfail",
    "vhost_scan": "gobuster",
    "smb_scan": "enum4linux-ng",
    "cert_scan": "sslyze",
    "bruteforce_scan": "hydra",
    "graphql_scan": "graphql-cop",
    "oob_scan": "interactsh-client",
    "ssrf_scan": "ssrfmap",
    "container_scan": "trivy",
    "code_scan": "semgrep",
    "k8s_scan": "kube-hunter",
    "cloud_scan": "prowler",
    "ad_scan": "crackmapexec",
    "hash_crack_scan": "hashcat",
    "cloud_config_scan": "scout",
    "iac_scan": "checkov",
    "api_fuzz_scan": "schemathesis",
    "mobile_scan": "mobsfscan",
    "ldap_dump_scan": "ldapdomaindump",
    "secrets_dump_scan": "secretsdump.py",
    "ad_map_scan": "bloodhound-python",
    "js_endpoint_scan": "linkfinder",
    "js_secret_scan": "secretfinder",
    "username_scan": "sherlock",
    "phone_scan": None,  # paused pending number-specific consent; no installer should offer it
    "cloud_bucket_scan": "cloudbrute",
    "dependency_scan": "osv-scanner",
    "python_code_scan": "bandit",
    "go_code_scan": "gosec",
    "k8s_compliance_scan": "kube-bench",
    "iam_risk_scan": "cloudsplaining",
    "node_code_scan": "njsscan",
    "ruby_code_scan": "brakeman",
    "docker_host_scan": "docker-bench-security.sh",
    "reflected_param_scan": "kxss",
    "github_leak_scan": "gitgraber",
    "webapp_fuzz_scan": "wapiti",
    "passive_param_scan": "paramspider",
    "whois_scan": "whois",
    "exposure_scan": None,  # pure Python, no local binary needed
    "firebase_scan": "firebase-scanner",
    "ssl_grade_scan": "ssllabs-scan",
    "exposed_files_scan": "snallygaster",
    "smtp_enum_scan": "smtp-user-enum",
    "dnssec_scan": "dig",
    "cert_transparency_scan": None,  # pure Python, no local binary needed
    "security_grade_scan": "observatory",
    "subdomain_permutation_scan": "altdns",
    "dom_webapp_scan": "zap-full-scan.py",
    "smart_directory_scan": "dirhunt",
    "vpn_scan": "ike-scan",
    "ssh_audit_scan": "ssh-audit",
    "rdp_scan": "rdp-sec-check",
    "ultra_fast_port_scan": "rustscan",
    "archive_url_scan": "gau",
    "spider_scan": "gospider",
    "dns_toolkit_scan": "dnsx",
    "waf_bypass_scan": "whatwaf",
    "proto_pollution_scan": "ppmap",
    "kerberoast_scan": "GetUserSPNs.py",
}


# Preserve every original catalogue entry in Standard. New Pro and Pro Max
# tools must be separate, audited Red Team additions with their own adapters.
_TIERS = {tool: "standard" for tool in _REGISTRY}

# Internal worker shard for each existing binary. These names are not customer pricing tiers.
# Worker shard labels preserve the current container-image layout. Product
# access is controlled separately by _WORKER_TIERS and must not affect placement.
_WORKER_TIERS = {tool: "standard" for tool in _REGISTRY}
_WORKER_TIERS.update({
    # Pro Max - advanced/specialist tooling
    "bruteforce_scan": "pro_max",
    "graphql_scan": "pro_max",
    "oob_scan": "pro_max",
    "ssrf_scan": "pro_max",
    "container_scan": "pro_max",
    "code_scan": "pro_max",
    "k8s_scan": "pro_max",
    "cloud_scan": "pro_max",
    "ad_scan": "pro_max",
    "hash_crack_scan": "pro_max",
    "cloud_config_scan": "pro_max",
    "iac_scan": "pro_max",
    "api_fuzz_scan": "pro_max",
    "mobile_scan": "pro_max",
    "ldap_dump_scan": "pro_max",
    "secrets_dump_scan": "pro_max",
    "ad_map_scan": "pro_max",
    "k8s_compliance_scan": "pro_max",
    "iam_risk_scan": "pro_max",
    "docker_host_scan": "pro_max",
    # Pro - everything else beyond standard
    "js_endpoint_scan": "pro",
    "js_secret_scan": "pro",
    "username_scan": "pro",
    "phone_scan": "pro",
    "cloud_bucket_scan": "pro_max",
    "dependency_scan": "pro",
    "python_code_scan": "pro",
    "go_code_scan": "pro",
    "node_code_scan": "pro",
    "ruby_code_scan": "pro",
    "reflected_param_scan": "pro",
    "github_leak_scan": "pro",
    "webapp_fuzz_scan": "pro",
    "passive_param_scan": "pro",
    "whois_scan": "pro",
    "exposure_scan": "pro",
    "firebase_scan": "pro",
    "ssl_grade_scan": "pro",
    "exposed_files_scan": "pro",
    "smtp_enum_scan": "pro",
    "dnssec_scan": "pro",
    "cert_transparency_scan": "pro",
    "security_grade_scan": "pro",
    "subdomain_permutation_scan": "pro",
    "dom_webapp_scan": "pro",
    "smart_directory_scan": "pro",
    "vpn_scan": "pro",
    "ssh_audit_scan": "pro",
    "rdp_scan": "pro",
    "ultra_fast_port_scan": "pro",
    "archive_url_scan": "pro",
    "spider_scan": "pro",
    "dns_toolkit_scan": "pro",
    "waf_bypass_scan": "pro",
    "proto_pollution_scan": "pro",
    "kerberoast_scan": "pro",
})



def worker_tier_for(tool: str) -> str:
    """Return the internal container-worker shard, not the customer's product tier."""
    return _WORKER_TIERS.get(tool, "standard")


# Internal worker shard for each existing binary. These names are not customer pricing tiers.
# Worker shard labels preserve the existing container-image layout. Customer
# access is controlled independently by _WORKER_TIERS and must not change placement.
_WORKER_TIERS = {tool: "standard" for tool in _REGISTRY}
_WORKER_TIERS.update({
    # Pro Max - advanced/specialist tooling
    "bruteforce_scan": "pro_max",
    "graphql_scan": "pro_max",
    "oob_scan": "pro_max",
    "ssrf_scan": "pro_max",
    "container_scan": "pro_max",
    "code_scan": "pro_max",
    "k8s_scan": "pro_max",
    "cloud_scan": "pro_max",
    "ad_scan": "pro_max",
    "hash_crack_scan": "pro_max",
    "cloud_config_scan": "pro_max",
    "iac_scan": "pro_max",
    "api_fuzz_scan": "pro_max",
    "mobile_scan": "pro_max",
    "ldap_dump_scan": "pro_max",
    "secrets_dump_scan": "pro_max",
    "ad_map_scan": "pro_max",
    "k8s_compliance_scan": "pro_max",
    "iam_risk_scan": "pro_max",
    "docker_host_scan": "pro_max",
    # Pro - everything else beyond standard
    "js_endpoint_scan": "pro",
    "js_secret_scan": "pro",
    "username_scan": "pro",
    "phone_scan": "pro",
    "cloud_bucket_scan": "pro_max",
    "dependency_scan": "pro",
    "python_code_scan": "pro",
    "go_code_scan": "pro",
    "node_code_scan": "pro",
    "ruby_code_scan": "pro",
    "reflected_param_scan": "pro",
    "github_leak_scan": "pro",
    "webapp_fuzz_scan": "pro",
    "passive_param_scan": "pro",
    "whois_scan": "pro",
    "exposure_scan": "pro",
    "firebase_scan": "pro",
    "ssl_grade_scan": "pro",
    "exposed_files_scan": "pro",
    "smtp_enum_scan": "pro",
    "dnssec_scan": "pro",
    "cert_transparency_scan": "pro",
    "security_grade_scan": "pro",
    "subdomain_permutation_scan": "pro",
    "dom_webapp_scan": "pro",
    "smart_directory_scan": "pro",
    "vpn_scan": "pro",
    "ssh_audit_scan": "pro",
    "rdp_scan": "pro",
    "ultra_fast_port_scan": "pro",
    "archive_url_scan": "pro",
    "spider_scan": "pro",
    "dns_toolkit_scan": "pro",
    "waf_bypass_scan": "pro",
    "proto_pollution_scan": "pro",
    "kerberoast_scan": "pro",
    "dom_webapp_scan": "pro",
})


def worker_tier_for(tool: str) -> str:
    """Return the internal container-worker shard, not the customer's product tier."""
    return _WORKER_TIERS.get(tool, "standard")


def tier_for(tool: str) -> str:
    """Which pricing tier a tool belongs to. Defaults to 'standard' for
    anything not explicitly marked otherwise."""
    return _TIERS.get(tool, "standard")


def binary_for(tool: str) -> str | None:
    """The actual executable name backing this intent, for the installer."""
    return _BINARY_NAMES.get(tool)


# Only these adapters have a documented, typed operation-options contract.
_OPTION_CAPABLE_TOOLS = frozenset({
    "port_scan", "vuln_scan", "tech_scan", "probe_scan", "directory_scan", "param_scan", "deep_subdomain_scan", "deep_crawl_scan", "smart_directory_scan", "archive_url_scan", "ultra_fast_port_scan", "dns_scan", "wordpress_scan", "web_scan", "drupal_scan", "joomla_scan",
    "crawl_scan", "python_code_scan", "container_scan",
    "fast_port_scan", "subdomain_scan", "iac_scan", "spider_scan",
    "dns_toolkit_scan", "code_scan", "tls_scan", "go_code_scan", "quick_tls_scan", "ruby_code_scan", "metadata_scan", "dependency_scan", "osint_scan", "jslib_scan", "typosquat_scan", "waf_scan", "cloud_bucket_scan", "screenshot_scan", "subdomain_permutation_scan", "ssh_audit_scan",
})


def run(tool: str, target: str, options: dict | None = None) -> ToolResult:
    """
    Execute the adapter registered for this tool name.
    Returns a ToolResult even on failure (never raises) so the CLI can
    always display something sensible.
    """
    handler = _REGISTRY.get(tool)
    if handler is None:
        return ToolResult(
            tool=tool,
            target=target,
            ok=False,
            raw_output="",
            error=f"No adapter registered for '{tool}' yet.",
        )

    if is_protected_target(target):
        record_blocked_attempt(target, "registry")
        return ToolResult(
            tool=tool, target=target, ok=False, raw_output="",
            error=protected_target_message(),
        )

    active_target_token = ACTIVE_TARGET.set(target)
    try:
        options = dict(options or {})
        max_findings = options.pop("max_findings", None)
        if max_findings is not None and (isinstance(max_findings, bool) or max_findings not in (10, 25, 50, 100)):
            return ToolResult(tool=tool, target=target, ok=False, raw_output="", error="The findings display limit must be 10, 25, 50, or 100.")
        if options:
            # Only tools with an explicitly implemented option contract may
            # receive modifiers. Never forward arbitrary flags to a binary.
            if tool not in _OPTION_CAPABLE_TOOLS:
                return ToolResult(
                    tool=tool, target=target, ok=False, raw_output="",
                    error=f"Custom operation options are not implemented for '{tool}'.",
                )
            result = handler(target, options=options)
        else:
            result = handler(target)
        if max_findings is not None and result.findings:
            result.findings = result.findings[:max_findings]
            result.raw_output = (result.raw_output + f"\nDisplayed at most {max_findings} findings.").strip()
        return result
    except Exception:
        # Keep internal exception details out of user-visible tool output.
        return ToolResult(
            tool=tool, target=target, ok=False, raw_output="",
            error="The tool failed unexpectedly. Check server diagnostics and try again.",
        )
    finally:
        ACTIVE_TARGET.reset(active_target_token)


def is_registered(tool: str) -> bool:
    return tool in _REGISTRY


# Explicitly paused tools are visible in registry metadata but cannot be
# requested through integrations until their additional consent requirements
# are implemented. Keep this separate from binary availability: some tools
# are pure Python and do not need a local executable.
_PAUSED_TOOLS = {"phone_scan", "default_creds_scan"}


def list_registered() -> list[str]:
    """Return registered tool identifiers without implying runtime availability."""
    return sorted(_REGISTRY)


def is_paused(tool: str) -> bool:
    """Whether a registered tool is administratively paused."""
    return tool in _PAUSED_TOOLS
