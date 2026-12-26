"""Named, typed operation choices for the desktop Tools panel.

Each selection is translated through the same deterministic English parser
used by the terminal. This keeps parser validation and risk classification
as the source of truth rather than introducing a second command executor.
"""

from parser.dictionary import Intent, parse, risk_for


TOOL_OPERATION_COMMANDS: dict[str, tuple[tuple[str, str], ...]] = {
    "phone_scan": (
        ("Scan the only connected Android device", "scan connected android device {target}"),
    ),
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
    "sbom_scan": "Generate a software bill of materials",
    "image_vulnerability_scan": "Scan a local project for known vulnerabilities",
    "go_vulnerability_scan": "Check Go dependencies for known vulnerabilities",
    "terraform_policy_scan": "Check Terraform configuration against security policies",
    "kubernetes_manifest_scan": "Lint Kubernetes manifests",
    "kubernetes_schema_scan": "Validate Kubernetes manifests against schemas",
    "kubernetes_security_scan": "Scan Kubernetes configuration for security issues",
    "policy_test_scan": "Test configuration policies",
    "dockerfile_lint_scan": "Lint a Dockerfile",
    "container_image_audit": "Audit a local container image",
    "container_layer_scan": "Inspect local container image layers",
    "sbom_validate_scan": "Validate a CycloneDX software bill of materials",
    "sbom_generate_scan": "Generate a CycloneDX software bill of materials",
    "github_actions_scan": "Lint GitHub Actions workflows",
    "github_workflow_security_scan": "Audit GitHub Actions workflow security",
    "python_lint_scan": "Lint a Python project",
    "python_quality_scan": "Analyze Python code quality",
    "python_type_scan": "Check Python type annotations",
    "python_typecheck_scan": "Check Python project types with Pyright",
    "javascript_lint_scan": "Lint JavaScript code",
    "javascript_quality_scan": "Check JavaScript and TypeScript quality",
    "format_check_scan": "Check code formatting",
    "shell_security_scan": "Analyze shell scripts",
    "shell_format_scan": "Check shell script formatting",
    "yaml_lint_scan": "Lint YAML files",
    "markdown_lint_scan": "Lint Markdown files",
    "secret_history_scan": "Find secrets in local project history",
    "secret_exposure_scan": "Scan a local project for exposed secrets",
    "terraform_lint_scan": "Lint Terraform configuration",
    "kubernetes_score_scan": "Score Kubernetes manifests",
    "helm_chart_scan": "Lint a Helm chart",
    "kustomize_build_scan": "Build a Kustomize configuration",
    "makefile_lint_scan": "Lint a Makefile",
    "source_security_scan": "Scan source code for security issues",
    "rust_dependency_audit": "Audit Rust dependencies",
    "rust_policy_scan": "Check Rust dependency licenses and policies",
    "rust_unsafe_scan": "Measure unsafe Rust usage",
    "python_dependency_audit": "Audit Python dependencies",
    "python_package_safety_scan": "Check Python packages for known risks",
    "php_static_analysis": "Run PHP static analysis",
    "php_code_sniff_scan": "Check PHP coding standards",
    "php_security_analysis": "Run PHP static analysis and security checks",
    "go_license_audit": "Audit Go dependency licenses",
    "iac_security_scan": "Scan infrastructure-as-code for security issues",
}



def operation_labels(tool: str) -> tuple[str, ...]:
    """Return scanner-specific choices plus safe result-display controls."""
    labels = tuple(label for label, _phrase in TOOL_OPERATION_COMMANDS.get(tool, ()))
    if not labels and tool in SINGLE_MODE_OPERATION_LABELS:
        labels = (SINGLE_MODE_OPERATION_LABELS[tool],)
    return labels + ("Limit findings to 10", "Limit findings to 25", "Limit findings to 50", "Limit findings to 100")


def build_operation_intent(tool: str, target: str, label: str) -> Intent:
    """Resolve a selected GUI operation through the canonical English parser."""
    target = str(target).strip()
    if not target:
        raise ValueError("Enter a target or local path first.")

    result_limit = {"Limit findings to 10": 10, "Limit findings to 25": 25, "Limit findings to 50": 50, "Limit findings to 100": 100}.get(label)
    if result_limit is not None:
        return Intent(tool=tool, target=target, description=f"Run {tool.replace('_', ' ')} on {target} (show at most {result_limit} findings)", risk=risk_for(tool), raw_phrase=f"[tools panel] {tool} {target} limit findings to {result_limit}", extra={"max_findings": result_limit})

    choices = dict(TOOL_OPERATION_COMMANDS.get(tool, ()))
    if choices:
        if label not in choices:
            raise ValueError("Choose one of the listed operations for this tool.")
        # Windows paths often contain spaces and backslashes. Parse the
        # fixed operation template with a harmless placeholder, then bind
        # the selected local path as data instead of interpolating it into
        # a command phrase.
        local_path_tools = {
            "hash_crack_scan", "code_scan", "dependency_scan", "python_code_scan",
            "go_code_scan", "node_code_scan", "ruby_code_scan", "iac_scan",
            "mobile_scan", "secret_scan", "phone_scan",
        }
        parser_target = "__OPOSITE_LOCAL_WORKSPACE__" if tool in local_path_tools else target
        phrase = choices[label].format(target=parser_target)
        intent = parse(phrase)
        if intent is None or intent.tool != tool or intent.target != parser_target:
            raise ValueError("This operation could not be mapped safely. Nothing was run.")
        if parser_target != target:
            return Intent(
                tool=intent.tool,
                target=target,
                description=f"{intent.description} ({target})",
                risk=intent.risk,
                raw_phrase=f"[tools panel local path] {tool} {target}",
                extra=dict(intent.extra),
            )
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
