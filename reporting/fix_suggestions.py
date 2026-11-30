"""
Plain, general fix guidance shown alongside a scan's findings.

This is deliberately general-purpose, standard remediation advice for
each class of issue - never a guess at a specific finding's exact
fix, since OPOSITE doesn't have enough structured detail from most
tools' raw output to safely generate a precise, guaranteed-correct
command for every individual finding. Giving real, standard guidance
for the category (e.g. "rotate the credential, remove it from git
history" for a leaked secret) is honest and useful; inventing a fake
specific command would not be.
"""

# intent key -> short, standard remediation guidance for that category
# of issue. Kept to real, well-established advice - nothing invented
# per individual finding.
_FIX_GUIDANCE: dict[str, str] = {
    "port_scan": (
        "Close any port that doesn't need to be open to the internet. On "
        "Linux: 'sudo ufw deny <port>'. On a cloud host, remove the rule "
        "from its security group/firewall instead - don't rely on the "
        "OS firewall alone if the cloud provider's own firewall is open."
    ),
    "fast_port_scan": (
        "Same fix as a regular port scan: close anything that doesn't "
        "need to be open. Check your cloud provider's firewall/security "
        "group first, then the OS firewall."
    ),
    "tls_scan": (
        "Disable old TLS versions and weak ciphers in your web server "
        "config, then restart it. For nginx: set 'ssl_protocols TLSv1.2 "
        "TLSv1.3;'. Get a free, auto-renewing certificate with Let's "
        "Encrypt (certbot) if the certificate itself is the problem."
    ),
    "quick_tls_scan": (
        "Same fix as the full TLS scan: disable old protocol versions "
        "and weak ciphers in your web server config."
    ),
    "cert_scan": (
        "Renew the certificate before it expires, and make sure the "
        "full chain (not just the leaf certificate) is installed. "
        "'sudo certbot renew' if you're using Let's Encrypt."
    ),
    "secret_scan": (
        "Treat every exposed secret as compromised: rotate/revoke it "
        "immediately at the service that issued it, then remove it from "
        "git history (not just the latest commit) with a tool like "
        "git-filter-repo or BFG Repo-Cleaner."
    ),
    "verified_secret_scan": (
        "Same as above, but this one already confirmed the secret is "
        "live - rotate it now, don't wait to double check."
    ),
    "js_secret_scan": (
        "Remove the key from client-side JavaScript entirely - anything "
        "shipped to the browser is public. Move the call behind your "
        "own backend, and rotate the exposed key."
    ),
    "directory_scan": (
        "Remove any exposed folder or file that shouldn't be public "
        "(backups, config files, admin panels) or put it behind "
        "authentication. Don't rely on the path being 'hard to guess'."
    ),
    "xss_scan": (
        "Escape or sanitize anything from user input before it's "
        "written into a page, and add a Content-Security-Policy header "
        "as a second layer of defense."
    ),
    "sqli_scan": (
        "Use parameterized queries / prepared statements everywhere "
        "user input reaches a database query - never build SQL with "
        "string concatenation."
    ),
    "nosqli_scan": (
        "Validate and sanitize user input before it reaches a NoSQL "
        "query, and avoid passing raw user input as a query operator."
    ),
    "cmdi_scan": (
        "Never pass user input directly to a shell command. If you must "
        "run a system command, use a library call with arguments passed "
        "as a list, never a shell string built from user input."
    ),
    "ssti_scan": (
        "Never render a template built directly from user input. Keep "
        "user data as template VARIABLES, never as the template "
        "structure itself."
    ),
    "xxe_scan": (
        "Disable external entity processing in your XML parser - most "
        "languages have a one-line setting for this (e.g. "
        "'resolve_entities=False' in lxml)."
    ),
    "ssrf_scan": (
        "Validate and allow-list the destinations a server-side request "
        "is permitted to reach - never let user input fully control the "
        "URL a server fetches."
    ),
    "waf_scan": (
        "If there's no WAF in front of this site, consider adding one "
        "(Cloudflare's free tier includes basic WAF rules) as a second "
        "layer of defense - not a replacement for fixing the underlying "
        "issues themselves."
    ),
    "headers_scan": (
        "Add the missing security headers at your web server or app "
        "framework level: Content-Security-Policy, "
        "X-Content-Type-Options: nosniff, Strict-Transport-Security, "
        "and X-Frame-Options."
    ),
    "cors_scan": (
        "Set Access-Control-Allow-Origin to a specific trusted domain, "
        "never '*' combined with credentials. Don't reflect the "
        "request's Origin header back unchecked."
    ),
    "jwt_scan": (
        "Make sure your server actually verifies the JWT signature "
        "(not just decodes the payload), rejects the 'none' algorithm, "
        "and uses a strong, server-side-only signing secret."
    ),
    "default_creds_scan": (
        "Change the default credentials immediately - this is one of "
        "the easiest things for an attacker to find and the most "
        "urgent to fix."
    ),
    "bucket_scan": (
        "Set the storage bucket to private and remove public-read "
        "access. For AWS S3, enable 'Block Public Access' at the "
        "account level, not just the bucket level."
    ),
    "cloud_bucket_scan": (
        "Same fix across any provider: remove public read/list access "
        "from the storage container and verify no other buckets use "
        "the same predictable naming pattern."
    ),
    "takeover_scan": (
        "Remove the dangling DNS record pointing at a service you no "
        "longer control, or re-claim that service under your account "
        "before an attacker does."
    ),
    "smb_scan": (
        "Restrict share permissions to only the accounts that need "
        "them, and disable guest/anonymous access to shares entirely."
    ),
    "ad_scan": (
        "Same as SMB: lock down share permissions to specific accounts, "
        "disable anonymous/guest access, and review which accounts can "
        "see domain structure they don't need to."
    ),
    "git_scan": (
        "Remove the exposed .git folder from your web root entirely (it "
        "should never be served), and rotate any secrets found inside "
        "its history."
    ),
    "wordpress_scan": (
        "Update WordPress core, and every flagged plugin/theme, to "
        "their latest versions. Remove any plugin you no longer "
        "actively use instead of leaving it installed but inactive."
    ),
    "joomla_scan": (
        "Update Joomla core and every flagged extension to their "
        "latest versions."
    ),
    "drupal_scan": (
        "Update Drupal core and every flagged module to their latest "
        "versions."
    ),
    "cms_scan": (
        "Update the identified CMS and its plugins/themes to their "
        "latest versions, and remove anything you're not actively using."
    ),
    "jslib_scan": (
        "Update the flagged JavaScript library to a patched version. "
        "If it's no longer maintained, plan to replace it."
    ),
    "iac_scan": (
        "Fix each flagged rule in the infrastructure config file "
        "itself - the output includes the specific check ID and file; "
        "Checkov's own docs for that check ID show the exact setting to "
        "change."
    ),
    "code_scan": (
        "Fix each flagged pattern in the source file listed - Semgrep's "
        "output names the specific rule, which explains exactly what's "
        "unsafe about that code pattern."
    ),
    "container_scan": (
        "Rebuild the image from an updated base image, and update any "
        "flagged package to a patched version."
    ),
    "k8s_scan": (
        "Follow kube-hunter's specific recommendation for each finding "
        "- common fixes are restricting the Kubernetes API's network "
        "exposure and tightening RBAC permissions."
    ),
    "cloud_scan": (
        "Follow Prowler's specific recommendation for each finding - "
        "common fixes are removing public access from storage, "
        "narrowing over-broad IAM permissions, and enabling encryption."
    ),
    "cloud_config_scan": (
        "Follow ScoutSuite's specific recommendation for each finding - "
        "same categories as the AWS audit, across whichever provider "
        "was scanned."
    ),
}


def get_fix_guidance(intent_key: str) -> str | None:
    return _FIX_GUIDANCE.get(intent_key)


def format_fix_block(intent_key: str) -> str:
    guidance = get_fix_guidance(intent_key)
    if not guidance:
        return ""
    lines = [
        "",
        "  How to fix this (general guidance, not a guaranteed exact fix):",
        f"  {guidance}",
    ]
    return "\n".join(lines)
