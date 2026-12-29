"""Named, typed operation choices for the desktop Tools panel.

Each selection is translated through the same deterministic English parser
used by the terminal. This keeps parser validation and risk classification
as the source of truth rather than introducing a second command executor.
"""

from parser.dictionary import Intent, parse, risk_for


LOCAL_NO_TARGET_TOOLS = frozenset({"winpeas_local_enum_scan"})


TOOL_OPERATION_COMMANDS: dict[str, tuple[tuple[str, str], ...]] = {
    "port_scan": (
        ("Quick TCP scan", "scan {target} for open ports"),
        ("All TCP ports", "scan {target} for all ports"),
        ("Top 100 TCP ports", "scan {target} for top 100 ports"),
        ("Selected ports", "scan {target} ports 22,80,443"),
        ("UDP ports", "scan {target} for udp ports"),
        ("Service and version detection", "scan {target} for open ports and service version detection"),
        ("Operating-system detection", "scan {target} for open ports and operating system detection"),
        ("Slower scan timing", "scan {target} for open ports with a slow scan"),
    ),
    "vuln_scan": (
        ("Default template scan", "check {target} for common web vulnerabilities"),
        ("High severity", "check {target} for high severity vulnerabilities"),
        ("Critical severity", "check {target} for critical severity vulnerabilities"),
        ("CVE templates", "check {target} for cve vulnerabilities"),
        ("Misconfiguration templates", "check {target} for misconfiguration templates"),
        ("Exposure templates", "check {target} for exposure templates"),
    ),
    "tech_scan": (
        ("Standard fingerprint", "find the technology on {target}"),
        ("Low-impact fingerprint", "identify technology on {target} using a low-impact request"),
    ),
    "probe_scan": (
        ("Default live-host details", "check {target} alive"),
        ("Content length", "probe {target} and include content length"),
        ("Content type", "probe {target} and include content type"),
        ("Response time", "probe {target} and include response time"),
        ("Redirect location", "probe {target} and include redirect location"),
    ),
    "crawl_scan": (
        ("Quick crawl", "crawl {target}"),
        ("Depth four", "crawl {target} to depth 4"),
        ("JavaScript endpoint parsing", "crawl {target} and include javascript endpoints"),
        ("Known discovery files", "crawl {target} and include robots.txt"),
    ),
    "python_code_scan": (
        ("All Bandit findings", "check my python code at {target}"),
        ("High severity only", "scan python code at {target} and show high severity findings"),
        ("High confidence only", "scan python code at {target} and show high confidence findings"),
    ),
    "container_scan": (
        ("Default image scan", "scan the container image {target}"),
        ("Misconfiguration scan", "scan the container image {target} for misconfigurations"),
        ("Secret scan", "scan the container image {target} for secrets"),
        ("License scan", "scan the container image {target} for licenses"),
        ("Misconfiguration and secret scan", "scan the container image {target} for misconfigurations and secrets"),
    ),
    "fast_port_scan": (
        ("Top 100 TCP ports", "do a quick port scan on {target}"),
        ("Top 1,000 TCP ports", "do a fast port scan on {target} for top 1000 ports"),
        ("All TCP ports", "do a fast port scan on {target} for all ports"),
        ("Selected TCP ports", "do a fast port scan on {target} ports 22,80,443"),
        ("Service labels", "do a fast port scan on {target} with service discovery"),
        ("Rate-limited scan", "do a fast port scan on {target} at 250 probes per second"),
    ),
    "web_scan": (
        ("Full Nikto scan", "run a full web scan on {target}"),
        ("Restricted safe baseline", "run a nikto scan on {target} using safe baseline checks"),
        ("Misconfiguration only", "check {target} for nikto misconfiguration only"),
        ("Interesting files only", "check {target} for nikto interesting files only"),
        ("Information disclosure only", "check {target} for nikto information disclosure only"),
        ("Software identification only", "check {target} for nikto software identification only"),
    ),
    "joomla_scan": (
        ("Default Joomla scan", "check {target} for joomla"),
        ("Component enumeration", "check {target} for joomla components"),
        ("Fifteen-second request timeout", "check {target} for joomla with 15 second timeout"),
    ),
    "drupal_scan": (
        ("Full Drupal scan", "check {target} drupal"),
        ("Plugins only", "check {target} for drupal plugins only"),
        ("Themes only", "check {target} for drupal themes only"),
        ("Version only", "check {target} for drupal versions only"),
        ("Interesting URLs only", "check {target} for interesting drupal urls only"),
        ("Plugin scan with two threads", "check {target} for drupal plugins with 2 threads"),
    ),
    "wordpress_scan": (
        ("Default WordPress scan", "check {target} for wordpress issues"),
        ("Vulnerable plugins", "check {target} for vulnerable wordpress plugins"),
        ("All plugins, passive detection", "check {target} for all wordpress plugins using passive detection"),
        ("All plugins, mixed detection", "check {target} for all wordpress plugins using mixed detection"),
        ("Vulnerable themes", "check {target} for vulnerable wordpress themes"),
        ("All themes", "check {target} for all wordpress themes"),
        ("Configuration backups", "find {target} for wordpress config backups"),
        ("Database exports", "find {target} for wordpress database exports"),
        ("Backup folders", "find {target} for wordpress backup folders"),
    ),
    "dns_scan": (
        ("Standard DNS records", "check dns records for {target}"),
        ("SRV service records", "check srv records for {target}"),
        ("Certificate-transparency subdomains", "find subdomains for {target} using certificate transparency"),
        ("Custom DNS resolver", "check dns records for {target} using dns server 8.8.8.8"),
        ("DNS over TCP", "check dns records for {target} over tcp"),
        ("Two worker threads", "check dns records for {target} with 2 threads"),
        ("Three-second query timeout", "check dns records for {target} with 3 second timeout"),
    ),
    "ultra_fast_port_scan": (
        ("Default full-range scan", "run an ultra-fast port scan on {target}"),
        ("Selected ports", "run an ultra-fast port scan on {target} for ports 22,80,443"),
        ("Selected port range", "run an ultra-fast port scan on {target} for port range 8000-9000"),
        ("Smaller batches", "run an ultra-fast port scan on {target} using 250 port batches"),
        ("Ports only", "run an ultra-fast port scan on {target} and only list open ports"),
    ),
    "smart_directory_scan": (
        ("Default smart discovery", "do a smart directory search on {target}"),
        ("Maximum depth four", "do a smart directory search on {target} to depth 4"),
        ("Page limit 100", "do a smart directory search on {target} with page limit 100"),
        ("Two-second request delay", "do a smart directory search on {target} with 2 second delay"),
        ("Do not follow subdomains", "do a smart directory search on {target} without following subdomains"),
    ),
    "archive_url_scan": (
        ("All archive sources", "collect archived urls for {target} from multiple sources"),
        ("Wayback only", "collect archived urls for {target} from wayback only"),
        ("Common Crawl only", "collect archived urls for {target} from commoncrawl only"),
        ("Wayback and Common Crawl", "collect archived urls for {target} from wayback and commoncrawl"),
        ("Collapse query variants", "collect archived urls for {target} and collapse query parameters"),
        ("Exclude subdomains", "collect archived urls for {target} without subdomains"),
        ("Skip static files", "collect archived urls for {target} and skip static files"),
        ("Three workers", "collect archived urls for {target} using 3 workers"),
    ),
    "deep_crawl_scan": (
        ("Standard deep crawl", "do a deep crawl of {target}"),
        ("Depth four", "do a deep crawl of {target} to depth 4"),
        ("Archived URL seeds", "do a deep crawl of {target} using archived urls"),
        ("URL-only collection", "do a deep crawl of {target} and only extract urls"),
        ("Four-thread crawl", "do a deep crawl of {target} with 4 threads"),
    ),
    "deep_subdomain_scan": (
        ("Passive subdomain enumeration", "do a deep subdomain scan for {target}"),
        ("Show data-source attribution", "do a deep subdomain scan for {target} and include data sources"),
        ("Five-minute passive window", "do a deep subdomain scan for {target} for 5 minutes"),
    ),
    "subdomain_scan": (
        ("Standard passive enumeration", "find subdomains for {target}"),
        ("Recursive passive enumeration", "find subdomains for {target} recursively"),
        ("All configured passive sources", "find subdomains for {target} using all passive sources"),
    ),
    "iac_scan": (
        ("Auto-detect frameworks", "check my infrastructure code at {target}"),
        ("Terraform", "check my terraform at {target}"),
        ("Kubernetes", "check my kubernetes at {target}"),
        ("Dockerfile", "check my dockerfile at {target}"),
        ("CloudFormation", "check my cloudformation at {target}"),
        ("Helm", "check my helm at {target}"),
        ("Serverless", "check my serverless at {target}"),
        ("OpenAPI", "check my openapi at {target}"),
    ),
    "spider_scan": (
        ("Default crawl", "run a spider on {target}"),
        ("Depth four", "run a spider on {target} to depth 4"),
        ("Sitemap discovery", "run a spider on {target} and include sitemap"),
        ("Mobile user agent", "run a spider on {target} with mobile user agent"),
    ),
    "dns_toolkit_scan": (
        ("Common DNS records", "look up all dns records for {target}"),
        ("A and MX records", "look up A and MX DNS records for {target}"),
        ("SRV and SOA records", "look up SRV and SOA records for {target}"),
        ("Rate-limited lookup", "look up all dns records for {target} at 25 queries per second"),
    ),
    "code_scan": (
        ("Auto rules", "scan my code at {target}"),
        ("Security audit rules", "scan my code at {target} with security audit rules"),
        ("OWASP Top 10 rules", "scan my code at {target} with owasp top ten rules"),
        ("Secrets rules", "scan my code at {target} with secrets rules"),
        ("Default ruleset", "scan my code at {target} with default rules"),
    ),
    "quick_tls_scan": (
        ("Quick TLS scan", "do a quick tls check on {target}"),
        ("Full certificate chain", "check {target} and show the full certificate chain"),
        ("Include rejected ciphers", "check {target} and include rejected ciphers"),
        ("IANA cipher names", "check {target} and show iana cipher names"),
        ("Force IPv6", "check {target} using ipv6"),
        ("Accepted client certificate authorities", "check {target} and show accepted client certificate authorities"),
        ("Key exchange details", "check {target} and show key exchange details"),
        ("RDP TLS mode", "check {target} as an rdp service"),
    ),
    "tls_scan": (
        ("Quick TLS audit", "check tls for {target}"),
        ("Protocol support", "check tls for {target} and protocols"),
        ("Cipher suites", "check tls for {target} and cipher suites"),
        ("Forward secrecy", "check tls for {target} and forward secrecy"),
        ("Server cipher preference", "check tls for {target} and server preference"),
        ("Server defaults", "check tls for {target} and server defaults"),
        ("HTTP security headers", "check tls for {target} and security headers"),
    ),
    "ssh_audit_scan": (
        ("Full SSH configuration audit", "audit ssh on {target}"),
        ("Warnings only", "audit ssh on {target} with warnings only"),
        ("Failures only", "audit ssh on {target} with failures only"),
        ("Custom port 2222", "audit ssh on port 2222 for {target}"),
    ),
    "subdomain_permutation_scan": (
        ("Generate and resolve permutations", "find subdomain permutations for {target}"),
        ("Generate candidates without DNS lookups", "generate subdomain permutations for {target} without resolving them"),
    ),
    "screenshot_scan": (
        ("Viewport screenshot", "take a screenshot of {target}"),
        ("Full-page screenshot", "take a full-page screenshot of {target}"),
        ("PNG screenshot", "take a PNG screenshot of {target}"),
    ),
    "cloud_bucket_scan": (
        ("Storage discovery across configured providers", "find cloud storage for {target}"),
        ("Application resource discovery", "find cloud apps for {target}"),
        ("Amazon only", "find AWS cloud storage for {target}"),
        ("Google only", "find GCP cloud storage for {target}"),
        ("Microsoft only", "find Azure cloud storage for {target}"),
        ("DigitalOcean only", "find DigitalOcean cloud storage for {target}"),
    ),
    "waf_scan": (
        ("Detect a WAF", "check if {target} is behind a WAF"),
        ("Find all matching WAFs", "detect all WAFs for {target}"),
    ),
    "typosquat_scan": (
        ("Registered lookalike domains", "find lookalike domains for {target}"),
        ("Add WHOIS details", "find lookalike domains for {target} with whois details"),
    ),
    "jslib_scan": (
        ("Vulnerable JavaScript library scan", "check {target} for vulnerable JavaScript libraries"),
        ("Generate CycloneDX SBOM", "check {target} for vulnerable JavaScript libraries and generate an SBOM"),
    ),
    "osint_scan": (
        ("Default passive sources", "find emails for {target}"),
        ("crt.sh only", "find emails for {target} using crtsh only"),
        ("Cert Spotter only", "find emails for {target} using certspotter only"),
        ("Limit to 100 results", "find emails for {target} with a limit of 100 results"),
        ("Limit to 250 results", "find emails for {target} with a limit of 250 results"),
    ),
    "dependency_scan": (
        ("Recursive project scan", "check dependencies at {target}"),
        ("Single lockfile scan", "scan dependencies using lockfile at {target}"),
    ),
    "metadata_scan": (
        ("All supported document types", "find document metadata for {target}"),
        ("PDF files only", "find document metadata for {target} using pdf files"),
        ("Word files only", "find document metadata for {target} using word files"),
        ("Spreadsheets only", "find document metadata for {target} using spreadsheet files"),
        ("Presentations only", "find document metadata for {target} using presentation files"),
        ("Limit to 10 documents", "find document metadata for {target} with a limit of 10 documents"),
        ("Limit to 50 documents", "find document metadata for {target} with a limit of 50 documents"),
    ),
    "ruby_code_scan": (
        ("All Brakeman findings", "check my ruby code at {target}"),
        ("High confidence findings", "check my ruby code at {target} and show high confidence findings"),
        ("Medium confidence findings", "check my ruby code at {target} and show medium confidence findings"),
    ),
    "go_code_scan": (
        ("Full Go security scan", "check my go code at {target}"),
        ("High severity findings", "check my go code at {target} and show high severity findings"),
        ("High confidence findings", "check my go code at {target} and show high confidence findings"),
        ("Include test files", "check my go code at {target} and include tests"),
        ("Exclude generated files", "check my go code at {target} and exclude generated code"),
    ),
    "param_scan": (
        ("GET parameter discovery", "find hidden parameters on {target}"),
        ("POST parameter discovery", "find hidden parameters on {target} using post"),
        ("JSON parameter discovery", "find hidden parameters on {target} using json"),
        ("XML parameter discovery", "find hidden parameters on {target} using xml"),
        ("Rate-limited discovery", "find hidden parameters on {target} at 2 requests per second"),
        ("Stable low-rate mode", "find hidden parameters on {target} with a stable request mode"),
        ("Passive public-source hints", "find hidden parameters on {target} with passive sources"),
        ("Smaller request chunks", "find hidden parameters on {target} with a chunk size 250"),
        ("Two-second request delay", "find hidden parameters on {target} with a 2 second delay"),
    ),
    "directory_scan": (
        ("Common paths", "check {target} for hidden files"),
        ("API route wordlist", "scan {target} for hidden files using the api wordlist"),
        ("Admin path wordlist", "scan {target} for hidden files using the admin wordlist"),
        ("Backup path wordlist", "scan {target} for hidden files using the backup wordlist"),
        ("Web file extensions", "scan {target} for hidden files with the web extension profile"),
        ("Script and data extensions", "scan {target} for hidden files with the scripts extension profile"),
        ("Backup extensions", "scan {target} for hidden files with the backup extension profile"),
        ("Gentle request rate", "scan {target} for hidden files at 5 requests per second"),
    ),
}


# The remaining adapters are single-mode by design: expose their real default
# operation in Studio, but do not invent scanner flags or unsupported modes.
SINGLE_MODE_OPERATION_LABELS: dict[str, str] = {
    "secret_scan": "Scan a repository for leaked secrets",
    "sqli_scan": "Test for SQL injection",
    "xss_scan": "Test for cross-site scripting",
    "cmdi_scan": "Test for command injection",
    "history_scan": "Find historical URLs",
    "takeover_scan": "Check for subdomain takeover",
    "cors_scan": "Check CORS configuration",
    "jwt_scan": "Audit a JWT token",
    "ssti_scan": "Test for server-side template injection",
    "api_scan": "Discover API endpoints",
    "git_scan": "Check for exposed Git metadata",
    "cms_scan": "Identify the content management system",
    "redirect_scan": "Check for open redirects",
    "bucket_scan": "Check cloud storage bucket exposure",
    "headers_scan": "Check HTTP security headers",
    "nosqli_scan": "Test for NoSQL injection",
    "robots_scan": "Read robots.txt directives",
    "xxe_scan": "Test for XML external entity issues",
    "email_scan": "Check public email account registrations",
    "zap_scan": "Run the OWASP ZAP baseline scan",
    "verified_secret_scan": "Verify repository secrets exposure",
    "default_creds_scan": "Check for default credentials",
    "origin_ip_scan": "Find possible origin IP addresses",
    "vhost_scan": "Discover virtual hosts",
    "smb_scan": "Enumerate SMB shares",
    "cert_scan": "Analyze the TLS certificate chain",
    "bruteforce_scan": "Run the configured login-strength check",
    "graphql_scan": "Check GraphQL endpoint security",
    "oob_scan": "Start a one-time callback listener",
    "ssrf_scan": "Test for server-side request forgery",
    "k8s_scan": "Check Kubernetes exposure",
    "cloud_scan": "Audit the configured cloud account",
    "ad_scan": "Audit authorized Active Directory services",
    "hash_crack_scan": "Audit supplied password hashes",
    "cloud_config_scan": "Audit local cloud configuration",
    "api_fuzz_scan": "Test an API schema",
    "mobile_scan": "Statically scan mobile application source",
    "ldap_dump_scan": "Audit an authorized LDAP directory",
    "secrets_dump_scan": "Audit credentials on an authorized host",
    "ad_map_scan": "Map an authorized Active Directory environment",
    "js_endpoint_scan": "Find endpoints in JavaScript files",
    "js_secret_scan": "Check JavaScript for exposed secrets",
    "username_scan": "Check a public username footprint",
    "phone_scan": "Look up a phone number",
    "k8s_compliance_scan": "Check Kubernetes CIS compliance",
    "iam_risk_scan": "Audit AWS IAM privilege risks",
    "node_code_scan": "Scan a Node.js project",
    "docker_host_scan": "Audit the local Docker host",
    "reflected_param_scan": "Find reflected URL parameters",
    "github_leak_scan": "Search public GitHub for exposed data",
    "webapp_fuzz_scan": "Run the configured web application scan",
    "passive_param_scan": "Find parameters in archived URLs",
    "whois_scan": "Look up domain registration details",
    "exposure_scan": "Look up known public service exposure",
    "firebase_scan": "Check Firebase database exposure",
    "ssl_grade_scan": "Get the SSL Labs grade",
    "exposed_files_scan": "Check for exposed sensitive files",
    "smtp_enum_scan": "Check mail server user responses",
    "dnssec_scan": "Verify DNSSEC configuration",
    "cert_transparency_scan": "Look up certificate transparency records",
    "security_grade_scan": "Get the Mozilla Observatory grade",
    "dom_webapp_scan": "Run the configured DOM-aware web scan",
    "vpn_scan": "Check VPN and IPSec exposure",
    "rdp_scan": "Audit RDP configuration",
    "waf_bypass_scan": "Run the configured WAF assessment",
    "proto_pollution_scan": "Check for prototype pollution",
    "kerberoast_scan": "Run an authorized Kerberoasting audit",
    "websocket_scan": "Check an authorized WebSocket endpoint",
    "adcs_scan": "Find vulnerable AD CS certificate templates (read-only)",
    "ad_writable_scan": "List writable Active Directory objects (read-only)",
    "ad_trusts_scan": "Map Active Directory trusts (read-only)",
    "aws_iam_map_scan": "Map AWS IAM permissions for a local profile (read-only)",
    "aws_role_trusts_scan": "Map AWS IAM role trust policies (read-only)",
    "aws_resource_trusts_scan": "Map AWS resource trust policies (read-only)",
    "aws_public_endpoints_scan": "List AWS public service endpoints (metadata only)",
    "aws_network_ports_scan": "Map AWS network port exposure (metadata only)",
    "aws_eks_inventory_scan": "List AWS EKS clusters (metadata only)",
    "aws_ecr_inventory_scan": "List AWS ECR repositories (metadata only)",
    "aws_iam_principals_scan": "List AWS IAM users and roles (metadata only)",
    "aws_access_key_inventory_scan": "List AWS access-key metadata only (no secrets)",
    "aws_org_accounts_scan": "List AWS Organizations accounts (metadata only)",
    "aws_buckets_scan": "Enumerate AWS buckets metadata (read-only)",
    "aws_codebuild_scan": "Enumerate AWS codebuild metadata (read-only)",
    "aws_databases_scan": "Enumerate AWS databases metadata (read-only)",
    "aws_ecs_tasks_scan": "Enumerate AWS ecs tasks metadata (read-only)",
    "aws_elastic_network_interfaces_scan": "Enumerate AWS elastic network interfaces metadata (read-only)",
    "aws_filesystems_scan": "Enumerate AWS filesystems metadata (read-only)",
    "aws_instances_scan": "Enumerate AWS instances metadata (read-only)",
    "aws_inventory_scan": "Enumerate AWS inventory metadata (read-only)",
    "aws_lambda_scan": "Enumerate AWS lambda metadata (read-only)",
    "aws_outbound_assumed_roles_scan": "Enumerate AWS outbound assumed roles metadata (read-only)",
    "aws_ram_scan": "Enumerate AWS ram metadata (read-only)",
    "aws_route53_scan": "Enumerate AWS route53 metadata (read-only)",
    "aws_tags_scan": "Enumerate AWS tags metadata (read-only)",
    "aws_workloads_scan": "Enumerate AWS workloads metadata (read-only)",
    "aws_ds_scan": "Enumerate AWS ds metadata (read-only)",
    "aws_sns_scan": "Enumerate AWS sns metadata (read-only)",
    "aws_sqs_scan": "Enumerate AWS sqs metadata (read-only)",
    "aws_secrets_scan": "Enumerate AWS secrets metadata (read-only)",
    "aws_cape_scan": "Enumerate AWS cape metadata (read-only)",
    "aws_pmapper_scan": "Enumerate AWS pmapper metadata (read-only)",
    "ad_bloodhound_collect_scan": "Collect Active Directory domain-controller data (DC-only)",
    "winpeas_local_enum_scan": "Inspect this PC using bounded WinPEAS system and user checks",
    "snaffler_share_hunt_scan": "Hunt for interesting files on one authorized SMB host",
    "ad_delegation_scan": "Find Kerberos delegation relationships (read-only)",
    "mssql_info_scan": "Read SQL Server instance information (read-only)",
    "mssql_linked_servers_scan": "List linked SQL Server instances (read-only)",
    "mssql_impersonation_enum_scan": "List SQL Server impersonation grants (read-only)",
    "mssql_databases_scan": "List SQL Server databases (read-only)",
    "mssql_users_scan": "List SQL Server users and groups (read-only)",
    "mssql_audit_status_scan": "Check SQL Server audit status (read-only)",
    "mssql_rpc_status_scan": "Check linked SQL Server RPC status (read-only)",
    "mssql_whoami_scan": "Show current SQL Server privileges (read-only)",
    "mssql_spn_enum_scan": "List SQL Server SPNs in an authorized domain (read-only)",
    "android_runtime_enum_scan": "List Android app activities on the connected USB device (read-only)",
    "crassus_local_privesc_scan": "Analyze a local Process Monitor trace for DLL-hijacking escalation paths",
    "sccm_attack_path_scan": "Discover SCCM attack paths in the authorized AD domain (DC-only LDAP/DNS)",
}



def operation_labels(tool: str) -> tuple[str, ...]:
    """Return scanner-specific choices plus safe result-display controls."""
    if tool in LOCAL_NO_TARGET_TOOLS:
        return (SINGLE_MODE_OPERATION_LABELS[tool],)
    labels = tuple(label for label, _phrase in TOOL_OPERATION_COMMANDS.get(tool, ()))
    if not labels and tool in SINGLE_MODE_OPERATION_LABELS:
        labels = (SINGLE_MODE_OPERATION_LABELS[tool],)
    return labels + ("Limit findings to 10", "Limit findings to 25", "Limit findings to 50", "Limit findings to 100")


def build_operation_intent(tool: str, target: str | None, label: str) -> Intent:
    """Resolve a selected GUI operation through the canonical English parser."""
    if tool in LOCAL_NO_TARGET_TOOLS:
        if label not in ("", SINGLE_MODE_OPERATION_LABELS.get(tool, "")):
            raise ValueError("Choose the supported local operation for this tool.")
        return Intent(tool=tool, target=None, description=SINGLE_MODE_OPERATION_LABELS[tool], risk=risk_for(tool), raw_phrase="[tools panel] local Windows inventory")
    target = str(target or "").strip()
    if not target:
        raise ValueError("Enter a target or local path first.")

    result_limit = {"Limit findings to 10": 10, "Limit findings to 25": 25, "Limit findings to 50": 50, "Limit findings to 100": 100}.get(label)
    if result_limit is not None:
        return Intent(tool=tool, target=target, description=f"Run {tool.replace('_', ' ')} on {target} (show at most {result_limit} findings)", risk=risk_for(tool), raw_phrase=f"[tools panel] {tool} {target} limit findings to {result_limit}", extra={"max_findings": result_limit})

    choices = dict(TOOL_OPERATION_COMMANDS.get(tool, ()))
    if choices:
        if label not in choices:
            raise ValueError("Choose one of the listed operations for this tool.")
        phrase = choices[label].format(target=target)
        intent = parse(phrase)
        if intent is None or intent.tool != tool or intent.target != target:
            raise ValueError("This operation could not be mapped safely. Nothing was run.")
        return intent

    single_mode_label = SINGLE_MODE_OPERATION_LABELS.get(tool)
    if single_mode_label:
        # Keep the existing programmatic/simple-run path: an empty label means
        # the tool's sole configured default operation, not a user-supplied mode.
        if label not in ("", single_mode_label):
            raise ValueError("Choose the supported operation for this tool.")
        return Intent(
            tool=tool,
            target=target,
            description=f"{single_mode_label} for {target}",
            risk=risk_for(tool),
            raw_phrase=f"[tools panel] {single_mode_label}: {target}",
        )

    return Intent(
        tool=tool,
        target=target,
        description=f"Run {tool.replace('_', ' ')} on {target}",
        risk=risk_for(tool),
        raw_phrase=f"[tools panel] {tool} {target}",
    )

# Targets for operations that are not website/domain scans. These examples
# remain local paths, image references, profiles, or other typed inputs.
LOCAL_OPERATION_TARGETS: dict[str, str] = {
    "python_code_scan": "./project",
    "iac_scan": "./infra",
    "code_scan": "./project",
    "go_code_scan": "./project",
    "ruby_code_scan": "./project",
    "dependency_scan": "./project",
    "container_scan": "nginx:latest",
}


def operation_copy_commands(
    tool: str, authorized_target: str | None = None
) -> tuple[tuple[str, str], ...]:
    """Return copy-ready operation phrases checked by the canonical parser."""
    choices = TOOL_OPERATION_COMMANDS.get(tool, ())
    if not choices:
        return ()

    target = LOCAL_OPERATION_TARGETS.get(tool)
    if target is None:
        if authorized_target is None:
            target = "example.com"
        elif isinstance(authorized_target, str):
            target = authorized_target.strip()
        else:
            raise ValueError("Choose one valid target before copying a command.")
    if (
        not target
        or any(ord(character) < 32 or ord(character) == 127 for character in target)
        or "\\" in target
    ):
        raise ValueError("Choose one valid target before copying a command.")

    commands = []
    for label, template in choices:
        command = template.format(target=target)
        intent = build_operation_intent(tool, target, label)
        if intent.tool != tool or intent.target != target:
            raise ValueError(
                f"The {label} example did not resolve to the selected tool and target."
            )
        commands.append((label, command))
    return tuple(commands)


_NON_WEBSITE_EXAMPLE_TOOLS = {
    "email_scan", "jwt_scan", "username_scan", "phone_scan",
    "hash_crack_scan", "cloud_scan", "cloud_config_scan", "iam_risk_scan",
    "ad_scan", "ldap_dump_scan", "secrets_dump_scan", "ad_map_scan",
    "mobile_scan", "node_code_scan", "python_code_scan", "ruby_code_scan",
    "go_code_scan", "code_scan", "iac_scan", "dependency_scan",
    "container_scan", "docker_host_scan", "k8s_scan", "k8s_compliance_scan",
    "kerberoast_scan", "oob_scan", "smtp_enum_scan", "vpn_scan",
    "bucket_scan", "cloud_bucket_scan", "smb_scan", "metadata_scan",
    "bruteforce_scan", "default_creds_scan",
}


def help_example_for_target(
    tool: str, example_phrase: str, authorized_target: str | None
) -> str:
    """Replace only plain website placeholders, never typed/local examples."""
    target = str(authorized_target or "").strip()
    if (
        not target
        or not example_phrase
        or "example.com" not in example_phrase
        or tool in _NON_WEBSITE_EXAMPLE_TOOLS
        or "@" in example_phrase
        or any(
            f"{subdomain}.example.com" in example_phrase
            for subdomain in ("mail", "vpn", "dc", "corp")
        )
        or (chr(13) in target or chr(10) in target)
    ):
        return example_phrase
    return example_phrase.replace("example.com", target)


def selected_help_target(authorized_targets, active_target=None):
    """Prefer the current target only while it remains in authorized scope."""
    targets = list(authorized_targets or ())
    if active_target and active_target in targets:
        return active_target
    return targets[-1] if targets else None
