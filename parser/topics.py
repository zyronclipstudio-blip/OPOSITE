"""
Plain-English topic words -> the logical tool key they refer to.

Shared by two places that both need "what tool is this person talking
about": the "explain <topic>" help path in cli.py, and the
free-form fallback matcher in dictionary.py that kicks in when
someone's exact wording doesn't match one of the strict phrase
patterns there.
"""


import re


_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|must\s+not|don't|don’t|cannot|can't|can’t|"
    r"never|without|avoid|exclude|no|not(?!\s+only\b))\b",
    re.IGNORECASE,
)
_CONTRAST_RE = re.compile(r"\b(?:but|however|instead|rather|except)\b", re.IGNORECASE)
_CLAUSE_BOUNDARY_RE = re.compile(r"[.!?;\n]")


TOPIC_TO_TOOL = {
    "subdomain": "subdomain_scan", "subdomains": "subdomain_scan", "subdomain scan": "subdomain_scan",
    "nmap": "port_scan", "port scan": "port_scan", "port": "port_scan", "ports": "port_scan", "open ports": "port_scan",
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
    "host hardening": "docker_host_scan",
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
    "archive urls": "archive_url_scan", "gau": "archive_url_scan", "getallurls": "archive_url_scan",
    "spider": "spider_scan", "gospider": "spider_scan", "second crawler": "spider_scan",
    "dns records": "dns_toolkit_scan", "dnsx": "dns_toolkit_scan", "dns toolkit": "dns_toolkit_scan",
    "waf bypass": "waf_bypass_scan", "whatwaf": "waf_bypass_scan",
    "prototype pollution": "proto_pollution_scan", "ppmap": "proto_pollution_scan",
    "kerberoast": "kerberoast_scan", "kerberoasting": "kerberoast_scan", "getuserspns": "kerberoast_scan",
    "ad cs": "adcs_scan", "adcs": "adcs_scan", "certificate templates": "adcs_scan", "certipy": "adcs_scan",
    "writable ad objects": "ad_writable_scan", "writable active directory objects": "ad_writable_scan", "writable directory objects": "ad_writable_scan", "bloodyad writable": "ad_writable_scan",
    "active directory trusts": "ad_trusts_scan", "directory trusts": "ad_trusts_scan", "bloodyad trusts": "ad_trusts_scan",
    "aws iam permissions": "aws_iam_map_scan", "iam permission mapping": "aws_iam_map_scan", "cloudfox permissions": "aws_iam_map_scan",
    "aws role trusts": "aws_role_trusts_scan", "iam role trusts": "aws_role_trusts_scan", "cloudfox role trusts": "aws_role_trusts_scan",
    "aws resource trusts": "aws_resource_trusts_scan", "resource based trusts": "aws_resource_trusts_scan",
    "aws public endpoints": "aws_public_endpoints_scan", "cloud endpoints": "aws_public_endpoints_scan",
    "aws network ports": "aws_network_ports_scan", "cloud network ports": "aws_network_ports_scan",
    "aws eks": "aws_eks_inventory_scan", "eks cluster inventory": "aws_eks_inventory_scan",
    "aws ecr": "aws_ecr_inventory_scan", "ecr repository inventory": "aws_ecr_inventory_scan",
    "aws iam principals": "aws_iam_principals_scan", "iam users and roles": "aws_iam_principals_scan",
    "aws access keys": "aws_access_key_inventory_scan", "access key inventory": "aws_access_key_inventory_scan",
    "aws organization accounts": "aws_org_accounts_scan", "aws organizations": "aws_org_accounts_scan",
    "aws buckets": "aws_buckets_scan", "cloudfox buckets": "aws_buckets_scan",
    "aws codebuild": "aws_codebuild_scan", "cloudfox codebuild": "aws_codebuild_scan",
    "aws databases": "aws_databases_scan", "cloudfox databases": "aws_databases_scan",
    "aws ecs tasks": "aws_ecs_tasks_scan", "cloudfox ecs tasks": "aws_ecs_tasks_scan",
    "aws elastic network interfaces": "aws_elastic_network_interfaces_scan", "cloudfox elastic network interfaces": "aws_elastic_network_interfaces_scan",
    "aws filesystems": "aws_filesystems_scan", "cloudfox filesystems": "aws_filesystems_scan",
    "aws instances": "aws_instances_scan", "cloudfox instances": "aws_instances_scan",
    "aws inventory": "aws_inventory_scan", "cloudfox inventory": "aws_inventory_scan",
    "aws lambda": "aws_lambda_scan", "cloudfox lambda": "aws_lambda_scan",
    "aws outbound assumed roles": "aws_outbound_assumed_roles_scan", "cloudfox outbound assumed roles": "aws_outbound_assumed_roles_scan",
    "aws ram": "aws_ram_scan", "cloudfox ram": "aws_ram_scan",
    "aws route53": "aws_route53_scan", "cloudfox route53": "aws_route53_scan",
    "aws tags": "aws_tags_scan", "cloudfox tags": "aws_tags_scan",
    "aws workloads": "aws_workloads_scan", "cloudfox workloads": "aws_workloads_scan",
    "aws ds": "aws_ds_scan", "cloudfox ds": "aws_ds_scan",
    "aws sns": "aws_sns_scan", "cloudfox sns": "aws_sns_scan",
    "aws sqs": "aws_sqs_scan", "cloudfox sqs": "aws_sqs_scan",
    "aws secrets": "aws_secrets_scan", "cloudfox secrets": "aws_secrets_scan",
    "aws cape": "aws_cape_scan", "cloudfox cape": "aws_cape_scan",
    "aws pmapper": "aws_pmapper_scan", "cloudfox pmapper": "aws_pmapper_scan",
    "configmanbearpig": "sccm_attack_path_scan", "sccm attack paths": "sccm_attack_path_scan", "sccm attack surface": "sccm_attack_path_scan",
    "crassus": "crassus_local_privesc_scan", "procmon trace": "crassus_local_privesc_scan", "dll hijacking trace": "crassus_local_privesc_scan",
    "sharphound": "ad_bloodhound_collect_scan", "bloodhound collector": "ad_bloodhound_collect_scan", "dc only bloodhound": "ad_bloodhound_collect_scan",
    "objection": "android_runtime_enum_scan", "android runtime activities": "android_runtime_enum_scan", "app activity enumeration": "android_runtime_enum_scan",
    "winpeas": "winpeas_local_enum_scan", "windows privilege enumeration": "winpeas_local_enum_scan", "local system enumeration": "winpeas_local_enum_scan",
    "snaffler": "snaffler_share_hunt_scan", "smb file hunting": "snaffler_share_hunt_scan", "interesting smb files": "snaffler_share_hunt_scan",
    "kerberos delegation": "ad_delegation_scan", "active directory delegation": "ad_delegation_scan", "finddelegation": "ad_delegation_scan",
    "sqlrecon": "mssql_info_scan", "sql server info": "mssql_info_scan", "mssql instance info": "mssql_info_scan",
    "linked sql servers": "mssql_linked_servers_scan", "sql server links": "mssql_linked_servers_scan",
    "sql impersonation permissions": "mssql_impersonation_enum_scan", "sql server impersonation": "mssql_impersonation_enum_scan",
    "sql server databases": "mssql_databases_scan", "mssql databases": "mssql_databases_scan",
    "sql server users": "mssql_users_scan", "mssql users": "mssql_users_scan",
    "sql server audit status": "mssql_audit_status_scan", "mssql auditing": "mssql_audit_status_scan",
    "sql server rpc status": "mssql_rpc_status_scan", "linked server rpc": "mssql_rpc_status_scan",
    "sql server privileges": "mssql_whoami_scan", "mssql whoami": "mssql_whoami_scan",
    "sql server spns": "mssql_spn_enum_scan", "mssql spn enumeration": "mssql_spn_enum_scan",
    "enumerate aws buckets using profile": "aws_buckets_scan",
    "enumerate aws codebuild using profile": "aws_codebuild_scan",
    "enumerate aws databases using profile": "aws_databases_scan",
    "enumerate aws ecs tasks using profile": "aws_ecs_tasks_scan",
    "enumerate aws elastic network interfaces using profile": "aws_elastic_network_interfaces_scan",
    "enumerate aws filesystems using profile": "aws_filesystems_scan",
    "enumerate aws instances using profile": "aws_instances_scan",
    "enumerate aws inventory using profile": "aws_inventory_scan",
    "enumerate aws lambda using profile": "aws_lambda_scan",
    "enumerate aws outbound assumed roles using profile": "aws_outbound_assumed_roles_scan",
    "enumerate aws ram using profile": "aws_ram_scan",
    "enumerate aws route53 using profile": "aws_route53_scan",
    "enumerate aws tags using profile": "aws_tags_scan",
    "enumerate aws workloads using profile": "aws_workloads_scan",
    "enumerate aws ds using profile": "aws_ds_scan",
    "enumerate aws sns using profile": "aws_sns_scan",
    "enumerate aws sqs using profile": "aws_sqs_scan",
    "enumerate aws secrets using profile": "aws_secrets_scan",
    "enumerate aws cape using profile": "aws_cape_scan",
    "enumerate aws pmapper using profile": "aws_pmapper_scan",
    "aws public endpoints": "aws_public_endpoints_scan",
    "aws network ports": "aws_network_ports_scan",
    "aws organization accounts": "aws_org_accounts_scan",
    "websocket endpoint": "websocket_scan",
    "websocket security issues": "websocket_scan",
}


def _topic_is_negated(text: str, start: int) -> bool:
    """Ignore topic words in a clause that explicitly rules them out."""
    boundaries = [match.end() for match in _CLAUSE_BOUNDARY_RE.finditer(text, 0, start)]
    clause_start = boundaries[-1] if boundaries else 0
    prefix = text[clause_start:start]
    negations = list(_NEGATION_RE.finditer(prefix))
    if not negations:
        return False
    # A contrast such as "but use X instead" starts a new positive intent.
    return _CONTRAST_RE.search(prefix, negations[-1].end()) is None


def _matching_topic_keys(text: str) -> list[tuple[str, str]]:
    """Strict matching for command parsing; overlapping tool intents stay ambiguous."""
    normalized = text.strip().lower()
    profile_topics = [
        (key, tool) for key, tool in TOPIC_TO_TOOL.items()
        if key.startswith("enumerate aws ") and key.endswith(" using profile")
    ]
    for key, tool in sorted(profile_topics, key=lambda item: len(item[0]), reverse=True):
        if normalized.startswith(key + " "):
            return [(key, tool)]

    matches: list[tuple[str, str]] = []
    for key, tool in TOPIC_TO_TOOL.items():
        pattern = r"(?<![a-z0-9])" + re.escape(key) + r"(?![a-z0-9])"
        for match in re.finditer(pattern, normalized):
            if not _topic_is_negated(normalized, match.start()):
                matches.append((key, tool))
    matched_tools = {tool for _key, tool in matches}
    if len(matched_tools) != 1:
        return []
    return sorted(matches, key=lambda item: len(item[0]), reverse=True)


def _matching_help_topic_keys(text: str) -> list[tuple[str, str]]:
    """Prefer a specific help topic over generic words nested inside it."""
    normalized = text.strip().lower()
    profile_topics = [
        (key, tool) for key, tool in TOPIC_TO_TOOL.items()
        if key.startswith("enumerate aws ") and key.endswith(" using profile")
    ]
    for key, tool in sorted(profile_topics, key=lambda item: len(item[0]), reverse=True):
        if normalized.startswith(key + " "):
            return [(key, tool)]

    matches: list[tuple[str, str, int, int]] = []
    for key, tool in TOPIC_TO_TOOL.items():
        pattern = r"(?<![a-z0-9])" + re.escape(key) + r"(?![a-z0-9])"
        for match in re.finditer(pattern, normalized):
            if not _topic_is_negated(normalized, match.start()):
                matches.append((key, tool, match.start(), match.end()))

    # Help queries commonly contain a specific phrase plus its generic
    # component (for example, "active directory trusts"). Ignore only
    # fully-contained shorter matches. Separate topics remain ambiguous.
    specific = [
        candidate for candidate in matches
        if not any(
            other[2] <= candidate[2]
            and other[3] >= candidate[3]
            and (other[3] - other[2]) > (candidate[3] - candidate[2])
            for other in matches
        )
    ]
    matched_tools = {tool for _key, tool, _start, _end in specific}
    if len(matched_tools) != 1:
        return []
    return sorted(
        [(key, tool) for key, tool, _start, _end in specific],
        key=lambda item: len(item[0]),
        reverse=True,
    )


def resolve_topic(topic: str) -> str | None:
    """Resolve an exact topic or one unambiguous, complete topic phrase."""
    topic = topic.strip().rstrip("?").lower()
    if topic in TOPIC_TO_TOOL:
        return TOPIC_TO_TOOL[topic]
    matches = _matching_help_topic_keys(topic)
    return matches[0][1] if matches else None


def find_tool_in_text(text: str) -> str | None:
    """Find one unambiguous, positive tool topic in a free-form sentence."""
    matches = _matching_topic_keys(text)
    return matches[0][1] if matches else None
