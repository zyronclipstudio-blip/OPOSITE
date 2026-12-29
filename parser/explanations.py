"""
Plain-English explanations for every tool OPOSITE can run.

This is the thing that makes OPOSITE different from a raw CLI wrapper:
every tool gets explained like you're talking to a person who's
learning, not a man-page dump of flags. Used by the help system and
shown alongside results so people understand WHY something matters,
not just WHAT ran.
"""

from dataclasses import dataclass
import difflib


@dataclass
class ToolExplanation:
    name: str
    plain_summary: str      # one sentence: what it does, in plain English
    why_it_matters: str     # why a hacker/learner would care
    example_phrase: str     # a real phrase OPOSITE understands
    good_to_know: str = ""  # optional: common mistake / caveat


# Jargon words in the example phrases that a reader won't already know.
# This only labels them "a bug" at display time - it never changes the
# phrase itself, so "did you mean" matching (which compares against the
# real phrases) stays accurate.
_JARGON_HINTS: dict[str, str] = {
    "sql injection": "a bug",
    "nosql injection": "a bug",
    "xss": "a bug",
    "ssti": "a bug",
    "xxe": "a bug",
    "cors": "a bug",
    "waf": "a type of filter",
    "cms": "the software a site is built with",
}


def _with_jargon_hint(phrase: str) -> str:
    """Append a short, plain tag next to any jargon word in the phrase."""
    lowered = phrase.lower()
    for term, hint in _JARGON_HINTS.items():
        if term in lowered:
            return f"{phrase} ({hint})"
    return phrase


def annotate_jargon(text: str) -> str:
    """
    Public version of the jargon-hint helper above, for "explain more"
    / beginner mode: tags every jargon word found in a longer passage
    (not just a single short phrase) with its plain-English meaning in
    parentheses, the first time it appears.
    """
    result = text
    lowered = text.lower()
    for term, hint in _JARGON_HINTS.items():
        if term in lowered and f"({hint})" not in result:
            idx = lowered.find(term)
            # Insert right after the whole word, not mid-word.
            end = idx + len(term)
            result = result[:end] + f" ({hint})" + result[end:]
            lowered = result.lower()
    return result


EXPLANATIONS: dict[str, ToolExplanation] = {

    "subdomain_scan": ToolExplanation(
        name="Subdomain Discovery (Amass / subfinder)",
        plain_summary=(
            "Finds other websites and servers that belong to the same "
            "organization as your target, but that you might not know about."
        ),
        why_it_matters=(
            "Companies often forget about old subdomains like "
            "'test.example.com' or 'old-admin.example.com'. These are "
            "frequently less secure than the main site, which is exactly "
            "why attackers - and bug bounty hunters - check them first."
        ),
        example_phrase="find subdomains for example.com",
        good_to_know=(
            "This only finds subdomains - it doesn't tell you if any of "
            "them are vulnerable yet. Think of it as drawing the map "
            "before you explore it."
        ),
    ),

    "port_scan": ToolExplanation(
        name="Port & Service Scan (Nmap)",
        plain_summary=(
            "Checks which 'doors' (network ports) are open on a server, "
            "and tries to figure out what software is listening behind "
            "each one."
        ),
        why_it_matters=(
            "An open port running an old, unpatched version of software "
            "is one of the most common ways real break-ins happen. "
            "Knowing what's actually running is the first real look "
            "'under the hood' of a target."
        ),
        example_phrase="scan example.com for open ports",
        good_to_know=(
            "A port being open isn't automatically a problem - lots of "
            "normal web servers have ports 80/443 open on purpose. It's "
            "about what's running on the less expected ones."
        ),
    ),

    "directory_scan": ToolExplanation(
        name="Directory & File Discovery (feroxbuster)",
        plain_summary=(
            "Tries lots of common file and folder names against a "
            "website to find pages that exist but aren't linked anywhere "
            "visible."
        ),
        why_it_matters=(
            "Developers sometimes leave things like '/admin', "
            "'/backup.zip', or '/.env' sitting on a live server, "
            "thinking nobody will stumble onto them since there's no "
            "link to them. This is how you find those."
        ),
        example_phrase="find exposed directories on example.com",
        good_to_know=(
            "A 'found' page doesn't always mean something's wrong - "
            "always check what's actually inside it before assuming "
            "it's a real issue."
        ),
    ),

    "vuln_scan": ToolExplanation(
        name="Templated Vulnerability Scan (Nuclei)",
        plain_summary=(
            "Runs thousands of pre-written checks against a target, each "
            "one testing for a specific, already-known type of weakness "
            "or misconfiguration."
        ),
        why_it_matters=(
            "A lot of real-world vulnerabilities aren't exotic - they're "
            "known issues that just never got patched. This tool checks "
            "for all of those known patterns quickly, so you don't have "
            "to manually test each one yourself."
        ),
        example_phrase="check example.com for web vulnerabilities",
        good_to_know=(
            "A 'match' here means 'this pattern looks present' - it's a "
            "strong lead, not automatically a confirmed, reportable bug. "
            "Always verify manually before reporting it anywhere."
        ),
    ),

    "sqli_scan": ToolExplanation(
        name="SQL Injection Testing (sqlmap)",
        plain_summary=(
            "Tests whether a website's input fields (like search boxes "
            "or login forms) can be tricked into talking directly to its "
            "database in ways they shouldn't."
        ),
        why_it_matters=(
            "SQL injection is one of the oldest and most damaging web "
            "vulnerabilities - done right, it can let someone read or "
            "even change a site's entire database. It's a classic for a "
            "reason: it's still found constantly."
        ),
        example_phrase="test example.com for sql injection",
        good_to_know=(
            "This is an ACTIVE, intrusive test - it actually sends "
            "probing input to the target. Guardian will always ask you "
            "to confirm before this runs, and the target must already "
            "be in your authorized scope."
        ),
    ),

    "tls_scan": ToolExplanation(
        name="TLS/SSL Configuration Check (testssl.sh)",
        plain_summary=(
            "Checks how well a site's HTTPS encryption is set up - "
            "things like which versions of TLS it supports and whether "
            "its certificate is configured correctly."
        ),
        why_it_matters=(
            "Weak or outdated encryption settings can let an attacker "
            "intercept or tamper with traffic between a user and the "
            "site, even if everything else about the site looks fine."
        ),
        example_phrase="check tls for example.com",
        good_to_know=(
            "This is passive - it only observes how the server responds, "
            "it doesn't try to break anything."
        ),
    ),

    "secret_scan": ToolExplanation(
        name="Secret & Credential Scanning (gitleaks)",
        plain_summary=(
            "Searches through a project's code history for things that "
            "look like passwords, API keys, or other credentials that "
            "got accidentally committed."
        ),
        why_it_matters=(
            "It happens constantly - someone commits a real API key by "
            "mistake, and it sits in the git history forever, even after "
            "it's 'removed' from the latest version. This finds those."
        ),
        example_phrase="scan example.com for exposed secrets",
        good_to_know=(
            "If you find a real credential this way, the responsible "
            "move is to report it through proper disclosure - never use "
            "it yourself, even 'just to check.'"
        ),
    ),

    "crawl_scan": ToolExplanation(
        name="Site Crawling (katana)",
        plain_summary=(
            "Follows every link it can find on a site to build a map of "
            "its pages and endpoints - like exploring a building room by "
            "room instead of just looking at the front door."
        ),
        why_it_matters=(
            "Before testing anything specific, it helps to know what's "
            "actually there - pages, forms, API endpoints - that aren't "
            "obvious from the homepage alone. This is usually the step "
            "that comes right before a directory scan or injection test."
        ),
        example_phrase="crawl example.com",
        good_to_know=(
            "This only maps what exists - it doesn't test anything for "
            "vulnerabilities yet. Think of it as drawing the floor plan "
            "before deciding which rooms to check."
        ),
    ),
    "origin_ip_scan": ToolExplanation(
        name="Origin IP Discovery (CloudFail)",
        plain_summary=(
            "Tries to find a site's real server IP even when it's "
            "hidden behind Cloudflare or a similar CDN - often through "
            "old DNS records or misconfigured subdomains."
        ),
        why_it_matters=(
            "A CDN is supposed to hide and protect the real server. If "
            "the real IP leaks, an attacker can bypass the CDN "
            "entirely and hit the origin server directly."
        ),
        example_phrase="find the origin ip for example.com",
        good_to_know=(
            "A candidate IP here needs manual confirmation - it's a "
            "lead, not a guaranteed match."
        ),
    ),

    "vhost_scan": ToolExplanation(
        name="Virtual Host Discovery (gobuster)",
        plain_summary=(
            "Checks for other websites hiding on the same server "
            "under different hostnames - virtual hosts that aren't "
            "meant to be found."
        ),
        why_it_matters=(
            "Staging sites, internal admin panels, and old versions of "
            "an app often live as a vhost on the same server as the "
            "main site, completely invisible unless you know to look."
        ),
        example_phrase="find virtual hosts on example.com",
        good_to_know=(
            "A match here is a lead worth visiting directly, not an "
            "automatic finding."
        ),
    ),

    "smb_scan": ToolExplanation(
        name="SMB Network Enumeration (enum4linux-ng)",
        plain_summary=(
            "Pulls information from a Windows/Samba (SMB) service - "
            "user lists, shared folders, password policy, and other "
            "details a misconfigured service can leak."
        ),
        why_it_matters=(
            "SMB misconfigurations are a classic way to learn "
            "usernames and internal structure before anything else is "
            "even tested."
        ),
        example_phrase="check example.com for smb shares",
        good_to_know=(
            "Only relevant against targets actually running SMB "
            "services - most ordinary websites won't have anything to "
            "find here."
        ),
    ),

    "cert_scan": ToolExplanation(
        name="Certificate Chain Analysis (SSLyze)",
        plain_summary=(
            "Goes deep on one specific angle of TLS: validating the "
            "full certificate chain, trust store compatibility, and "
            "certificate transparency."
        ),
        why_it_matters=(
            "A broken or untrusted certificate chain can cause "
            "warnings or failures for some users even if the rest of "
            "the TLS setup looks fine - this is the sharper, "
            "certificate-focused check."
        ),
        example_phrase="check certificate for example.com",
        good_to_know=(
            "This complements the broader TLS config check rather than "
            "replacing it - each looks at a different angle."
        ),
    ),

    "verified_secret_scan": ToolExplanation(
        name="Verified Secret Scanning (TruffleHog)",
        plain_summary=(
            "Like the regular secret scan, but it goes a step further: "
            "it actually checks whether each found credential is still "
            "live and valid, not just pattern-shaped."
        ),
        why_it_matters=(
            "A lot of secret scanners flood you with matches that "
            "turn out to be expired or fake test keys. This cuts "
            "straight to the ones that are still real and usable."
        ),
        example_phrase="deep scan example.com for secrets",
        good_to_know=(
            "This takes longer than the regular secret scan, since "
            "each finding gets an extra verification check."
        ),
    ),

    "default_creds_scan": ToolExplanation(
        name="Default Credential Scanning (Changeme)",
        plain_summary=(
            "Checks a target against a huge database of known default "
            "username/password combos - the factory defaults for "
            "routers, dashboards, and admin panels."
        ),
        why_it_matters=(
            "It happens constantly - someone sets up a device or "
            "dashboard and never changes 'admin:admin'. This is one of "
            "the fastest wins in real-world security testing."
        ),
        example_phrase="check example.com for default credentials",
        good_to_know=(
            "This is an ACTIVE test - it actually tries logging in "
            "with known default combos. Guardian will ask you to "
            "confirm before this runs, and the target must already be "
            "in your authorized scope."
        ),
    ),

    "typosquat_scan": ToolExplanation(
        name="Typosquatting Domain Detection (dnstwist)",
        plain_summary=(
            "Generates likely typo and lookalike variations of a "
            "domain and checks which ones are actually registered - "
            "the same technique attackers use for phishing domains."
        ),
        why_it_matters=(
            "Run defensively, this flags lookalike domains before "
            "they get used to impersonate a brand or trick users into "
            "handing over credentials."
        ),
        example_phrase="find lookalike domains for example.com",
        good_to_know=(
            "This is fully passive - it only checks public domain "
            "registration, it doesn't visit or interact with any of "
            "the lookalike domains."
        ),
    ),

    "deep_crawl_scan": ToolExplanation(
        name="Deep OSINT Crawl (Photon)",
        plain_summary=(
            "Crawls a site like the basic crawler, but also pulls out "
            "emails, other domains, JS files, and form fields it comes "
            "across along the way."
        ),
        why_it_matters=(
            "When you want more than just a list of pages - exposed "
            "emails, interesting JS files worth reading, form fields "
            "worth testing - this gives you a richer pass in one go."
        ),
        example_phrase="do a deep crawl of example.com",
        good_to_know=(
            "This takes longer than the basic crawl, since it's "
            "extracting and organizing more than just links."
        ),
    ),

    "robots_scan": ToolExplanation(
        name="robots.txt Analysis (Parsero)",
        plain_summary=(
            "Reads a site's robots.txt and checks each disallowed path "
            "to see which ones are still actually reachable."
        ),
        why_it_matters=(
            "A robots.txt file telling search engines not to index "
            "'/admin' is also, unintentionally, a map showing exactly "
            "where to look - this checks those paths for you."
        ),
        example_phrase="check robots.txt for example.com",
        good_to_know=(
            "This is passive - robots.txt is a public file by design."
        ),
    ),

    "xxe_scan": ToolExplanation(
        name="XXE Testing (XXExploiter)",
        plain_summary=(
            "Tests whether a target's XML input processing can be "
            "tricked into reading local files or making outbound "
            "requests it shouldn't."
        ),
        why_it_matters=(
            "XXE can expose server files or internal network access "
            "through something as simple as a misconfigured XML "
            "parser - a serious, high-impact bug class."
        ),
        example_phrase="check example.com for xxe",
        good_to_know=(
            "This is an ACTIVE, intrusive test - it actually sends "
            "probing input to the target. Guardian will always ask you "
            "to confirm before this runs, and the target must already "
            "be in your authorized scope."
        ),
    ),

    "email_scan": ToolExplanation(
        name="Email Account Discovery (holehe)",
        plain_summary=(
            "Checks whether an email address is registered on dozens "
            "of popular websites and services, without needing a "
            "password."
        ),
        why_it_matters=(
            "Useful for building a picture of someone's online "
            "footprint during recon, or confirming whether a leaked "
            "email is actually tied to real, active accounts."
        ),
        example_phrase="check email someone@example.com",
        good_to_know=(
            "This only checks account existence - it never attempts to "
            "log in or access any account."
        ),
    ),

    "zap_scan": ToolExplanation(
        name="ZAP Baseline Scan (OWASP ZAP)",
        plain_summary=(
            "Spiders a site and passively checks everything it finds "
            "against OWASP ZAP's full vulnerability rule set - a "
            "broader pass than a single templated scanner."
        ),
        why_it_matters=(
            "ZAP is one of the most widely used, battle-tested web "
            "scanners out there, and the baseline mode runs safely "
            "without actively attacking anything."
        ),
        example_phrase="run a zap scan on example.com",
        good_to_know=(
            "A finding here is a lead, not a confirmed bug - always "
            "verify manually before reporting anything."
        ),
    ),

    "drupal_scan": ToolExplanation(
        name="Drupal Security Scan (droopescan)",
        plain_summary=(
            "Like the WordPress and Joomla scans, but for Drupal: "
            "checks for outdated core and module versions with known "
            "vulnerabilities."
        ),
        why_it_matters=(
            "Drupal powers a lot of government and enterprise sites, "
            "and the same pattern holds - most real breaks come from "
            "one outdated module, not something exotic."
        ),
        example_phrase="check example.com drupal",
        good_to_know=(
            "Only useful against sites actually running Drupal - it'll "
            "come back mostly empty against anything else."
        ),
    ),

    "jslib_scan": ToolExplanation(
        name="Vulnerable JS Library Detection (retire.js)",
        plain_summary=(
            "Scans a website's loaded JavaScript libraries for known "
            "versions with public vulnerabilities."
        ),
        why_it_matters=(
            "Sites often load an old copy of jQuery or another library "
            "and never update it - a very common, often-overlooked "
            "source of real client-side bugs."
        ),
        example_phrase="check example.com for vulnerable js libraries",
        good_to_know=(
            "This is passive - it just reads which library versions "
            "the page already loads."
        ),
    ),

    "quick_tls_scan": ToolExplanation(
        name="Quick TLS Check (sslscan)",
        plain_summary=(
            "A faster, lighter look at a site's supported ciphers and "
            "certificate details, compared to the full TLS audit."
        ),
        why_it_matters=(
            "Useful when you just want a quick sanity check instead of "
            "the full testssl.sh run - good for scanning a lot of "
            "hosts quickly."
        ),
        example_phrase="do a quick tls check on example.com",
        good_to_know=(
            "For a deeper, more thorough audit, use the full TLS scan "
            "instead."
        ),
    ),

    "nosqli_scan": ToolExplanation(
        name="NoSQL Injection Testing (NoSQLMap)",
        plain_summary=(
            "Like the SQL injection test, but for NoSQL databases "
            "(MongoDB and similar) - tests whether input can "
            "manipulate NoSQL queries in ways it shouldn't."
        ),
        why_it_matters=(
            "A lot of modern apps use NoSQL databases, and they have "
            "their own distinct injection patterns that a SQL-focused "
            "test won't catch."
        ),
        example_phrase="check example.com for nosql injection",
        good_to_know=(
            "This is an ACTIVE, intrusive test - it actually sends "
            "probing input to the target. Guardian will always ask you "
            "to confirm before this runs, and the target must already "
            "be in your authorized scope."
        ),
    ),

    "bucket_scan": ToolExplanation(
        name="Cloud Storage Bucket Check (S3Scanner)",
        plain_summary=(
            "Checks whether a cloud storage bucket tied to a name "
            "exists, and whether it's publicly readable or writable "
            "when it shouldn't be."
        ),
        why_it_matters=(
            "Misconfigured storage buckets are one of the most common "
            "real-world data leaks - company files, backups, and user "
            "data left wide open by a wrong permission setting."
        ),
        example_phrase="check example.com for open buckets",
        good_to_know=(
            "This only checks access permissions - it doesn't download "
            "or read the bucket's actual contents."
        ),
    ),

    "metadata_scan": ToolExplanation(
        name="Document Metadata Harvesting (metagoofil)",
        plain_summary=(
            "Finds public documents (PDFs, Word files, spreadsheets) "
            "tied to a domain and pulls their hidden metadata - "
            "usernames, software versions, internal paths."
        ),
        why_it_matters=(
            "Metadata in public documents often reveals internal "
            "usernames, software versions, and folder structures that "
            "were never meant to be shared."
        ),
        example_phrase="find document metadata for example.com",
        good_to_know=(
            "Everything this reads is from already-public documents - "
            "it just looks at the hidden fields inside them."
        ),
    ),

    "joomla_scan": ToolExplanation(
        name="Joomla Security Scan (JoomScan)",
        plain_summary=(
            "Like the WordPress scan, but for Joomla: checks for "
            "outdated core or component versions with known "
            "vulnerabilities."
        ),
        why_it_matters=(
            "Joomla still powers a meaningful share of the web, and "
            "the same pattern applies as with WordPress - most real "
            "breaks come from one outdated component."
        ),
        example_phrase="check example.com joomla",
        good_to_know=(
            "Only useful against sites actually running Joomla - it'll "
            "come back mostly empty against anything else."
        ),
    ),

    "headers_scan": ToolExplanation(
        name="Security Headers Check (shcheck)",
        plain_summary=(
            "Checks whether a site sends the security headers it "
            "should - things like Content-Security-Policy, HSTS, and "
            "X-Frame-Options - and flags the ones that are missing."
        ),
        why_it_matters=(
            "Missing security headers are small misconfigurations that "
            "can make other attacks (like clickjacking or XSS) much "
            "easier to pull off, and they're free to check."
        ),
        example_phrase="check example.com security headers",
        good_to_know=(
            "This is passive and very fast - it just reads the "
            "response headers from one request."
        ),
    ),

    "api_scan": ToolExplanation(
        name="API Endpoint Discovery (kiterunner)",
        plain_summary=(
            "Brute-forces likely API routes using real-world API "
            "wordlists - things like /api/v1/users or /internal/debug "
            "- instead of generic web wordlists."
        ),
        why_it_matters=(
            "Modern apps hide a lot of their real attack surface behind "
            "an API that isn't linked from any page. This finds routes "
            "a normal directory scan would miss entirely."
        ),
        example_phrase="find api routes on example.com",
        good_to_know=(
            "A route being found doesn't mean it's exploitable - it "
            "just means it exists and responds."
        ),
    ),

    "git_scan": ToolExplanation(
        name="Exposed .git Folder Check (git-dumper)",
        plain_summary=(
            "Checks whether a site has accidentally left its .git "
            "folder publicly accessible, and if so, reconstructs the "
            "source code and history from it."
        ),
        why_it_matters=(
            "A leaked .git folder can hand over a site's entire source "
            "code, including old commits that might still contain "
            "secrets or sensitive logic that was 'removed' later."
        ),
        example_phrase="check example.com for exposed git",
        good_to_know=(
            "This is passive - it only reads what's already publicly "
            "served, it doesn't attempt to access anything private."
        ),
    ),

    "cms_scan": ToolExplanation(
        name="CMS Detection (CMSeeK)",
        plain_summary=(
            "Identifies which content management system a site runs "
            "(WordPress, Joomla, Drupal, and 170+ others), plus its "
            "version."
        ),
        why_it_matters=(
            "Knowing the exact CMS and version lets you look up known "
            "issues for it specifically, and decide whether a more "
            "targeted scan (like the WordPress-specific one) is worth "
            "running next."
        ),
        example_phrase="check the cms on example.com",
        good_to_know=(
            "This is fully passive - it just reads publicly visible "
            "page signatures."
        ),
    ),

    "redirect_scan": ToolExplanation(
        name="Open Redirect Testing (Oralyzer)",
        plain_summary=(
            "Checks whether a target's redirect parameters (like "
            "?next=... or ?return_url=...) can be hijacked to send "
            "users somewhere the site never intended."
        ),
        why_it_matters=(
            "Open redirects are commonly used to make phishing links "
            "look trustworthy, since the link starts with the real, "
            "legitimate domain."
        ),
        example_phrase="check example.com for open redirects",
        good_to_know=(
            "This is an ACTIVE test - Guardian will ask you to confirm "
            "before it runs, and the target must already be in your "
            "authorized scope."
        ),
    ),

    "container_scan": ToolExplanation(
        name="Container Image Scanning (Trivy) - Pro",
        plain_summary=(
            "Scans a Docker/container image for known vulnerabilities "
            "in its OS packages and application dependencies."
        ),
        why_it_matters=(
            "A container built from an outdated base image can ship "
            "known, patchable vulnerabilities straight into production "
            "without anyone noticing - this catches that before it "
            "goes anywhere."
        ),
        example_phrase="scan the container image nginx:latest",
        good_to_know=(
            "This needs the image already pulled or reachable locally - "
            "it reads the image's contents, it doesn't scan a website."
        ),
    ),

    "code_scan": ToolExplanation(
        name="Static Code Security Scan (Semgrep) - Pro",
        plain_summary=(
            "Reads a codebase and flags dangerous patterns directly in "
            "the source - things like unsanitized input reaching a "
            "database query, hardcoded secrets, or unsafe "
            "deserialization."
        ),
        why_it_matters=(
            "This catches bugs before the code ever runs anywhere - no "
            "need to have a live target at all, since it's reading the "
            "source itself."
        ),
        example_phrase="scan my code at ./my-project",
        good_to_know=(
            "This points at a local folder of source code, not a "
            "website - it's reading files, not attacking a target."
        ),
    ),

    "k8s_scan": ToolExplanation(
        name="Kubernetes Security Scan (kube-hunter) - Pro",
        plain_summary=(
            "Hunts for security weaknesses in a Kubernetes cluster: "
            "exposed dashboards, open API servers, weak access "
            "controls, and other cluster-specific misconfigurations."
        ),
        why_it_matters=(
            "Kubernetes clusters have their own entirely different "
            "attack surface from a regular website, and a "
            "misconfigured one can expose an organization's whole "
            "infrastructure."
        ),
        example_phrase="check example.com for kubernetes issues",
        good_to_know=(
            "Only relevant against targets actually running a "
            "Kubernetes cluster - most ordinary websites won't have "
            "anything to find here."
        ),
    ),

    "cloud_scan": ToolExplanation(
        name="Cloud Security Audit (Prowler) - Pro",
        plain_summary=(
            "Audits a connected cloud account (AWS, with others "
            "supported) against security best practices: public "
            "storage buckets, overly broad permissions, unencrypted "
            "data, and more."
        ),
        why_it_matters=(
            "Most real-world cloud breaches come from misconfiguration, "
            "not some advanced exploit - a single public S3 bucket can "
            "expose an entire company's data."
        ),
        example_phrase="audit my aws account",
        good_to_know=(
            "This reads whatever cloud credentials are already set up "
            "on this machine - it doesn't scan a website, it audits an "
            "account's actual configuration."
        ),
    ),

    "ad_scan": ToolExplanation(
        name="Network Share Enumeration (CrackMapExec) - Pro",
        plain_summary=(
            "Checks what a Windows network will hand over to a "
            "connection without needing to break in first: shared "
            "folders, who's logged in, and basic domain info."
        ),
        why_it_matters=(
            "Office networks often expose far more than they should to "
            "anyone who can reach them - shared folders with no "
            "password, or a domain that reveals its structure for free. "
            "This finds that before an attacker does."
        ),
        example_phrase="check example.com for network shares",
        good_to_know=(
            "This is read-only enumeration, not an attack - it does not "
            "try to break in or guess passwords, it just reports what's "
            "already reachable."
        ),
    ),

    "hash_crack_scan": ToolExplanation(
        name="Password Hash Strength Check (hashcat) - Pro",
        plain_summary=(
            "Takes hashes you already have - from a secret scan, a "
            "database export, or similar - and checks them against a "
            "list of the most common weak passwords."
        ),
        why_it_matters=(
            "A hash looks unreadable, but if the actual password behind "
            "it is something like 'password1', it takes almost no effort "
            "to reverse. This shows which hashes are that weak."
        ),
        example_phrase="check the hashes in found_hashes.txt",
        good_to_know=(
            "This works entirely offline on a file you point it at - it "
            "never touches a live system or network."
        ),
    ),

    "cloud_config_scan": ToolExplanation(
        name="Multi-Cloud Config Audit (ScoutSuite) - Pro",
        plain_summary=(
            "Audits a connected cloud account's own settings - AWS, "
            "Azure, or GCP - for common misconfigurations like open "
            "storage or overly broad permissions."
        ),
        why_it_matters=(
            "Most real cloud breaches come from a setting left too open, "
            "not a clever exploit. This covers more cloud providers than "
            "the AWS-only cloud audit."
        ),
        example_phrase="audit my azure config",
        good_to_know=(
            "This reads whatever cloud credentials are already set up on "
            "this machine - it doesn't scan a website."
        ),
    ),

    "iac_scan": ToolExplanation(
        name="Infrastructure-as-Code Scan (Checkov) - Pro",
        plain_summary=(
            "Reads infrastructure config files - Terraform, Kubernetes "
            "manifests, Dockerfiles, and similar - sitting on disk and "
            "flags insecure settings before anything gets deployed."
        ),
        why_it_matters=(
            "Catching a misconfiguration in the config file itself is "
            "far cheaper than catching it after it's live - this checks "
            "the blueprint, not the finished building."
        ),
        example_phrase="scan my terraform at ./infra",
        good_to_know=(
            "This reads local files, not a live server - point it at the "
            "folder your infrastructure code lives in."
        ),
    ),

    "api_fuzz_scan": ToolExplanation(
        name="API Schema Fuzz Testing (Schemathesis) - Pro",
        plain_summary=(
            "Reads an API's own schema (OpenAPI/Swagger) and automatically "
            "generates edge-case and bad-input test requests from it, "
            "rather than needing each test written by hand."
        ),
        why_it_matters=(
            "An API spec often claims to validate input it actually "
            "doesn't - this finds the gap between what the spec promises "
            "and what the API really does."
        ),
        example_phrase="fuzz the api schema at example.com/openapi.json",
        good_to_know=(
            "Point this at the schema file itself (usually a URL ending "
            "in openapi.json or swagger.json), not the API's homepage."
        ),
    ),

    "mobile_scan": ToolExplanation(
        name="Mobile App Static Scan (mobsfscan) - Pro",
        plain_summary=(
            "Reads an Android or iOS app's source code or package file "
            "on disk and flags insecure patterns - hardcoded secrets, "
            "weak crypto, insecure storage."
        ),
        why_it_matters=(
            "Mobile apps often ship with secrets or weak security "
            "choices baked right into the code - this catches that "
            "without needing to install or run the app."
        ),
        example_phrase="scan the app at ./my-android-app",
        good_to_know=(
            "This reads a local file or folder, not a domain - point it "
            "at the app's source or package file."
        ),
    ),

    "ldap_dump_scan": ToolExplanation(
        name="LDAP Directory Dump (ldapdomaindump) - Pro",
        plain_summary=(
            "Using an authorized account's login, reads the parts of an "
            "Active Directory's LDAP directory that account can see: "
            "users, groups, computers, policies."
        ),
        why_it_matters=(
            "Shows a client exactly how much of their directory is "
            "readable to a regular account - often far more than they "
            "expect."
        ),
        example_phrase="dump the ldap for auditor:Secret123@dc.example.com",
        good_to_know=(
            "This needs a real, authorized login to work - give it as "
            "'username:password@host'. It only reads, it never changes "
            "anything in the directory."
        ),
    ),

    "secrets_dump_scan": ToolExplanation(
        name="Credential Audit (Impacket secretsdump) - Pro",
        plain_summary=(
            "Using an authorized account's login, reads what secrets - "
            "local password hashes, cached domain credentials - that "
            "account can access on a Windows machine."
        ),
        why_it_matters=(
            "Shows a client what an already-compromised or already-"
            "authorized account could reach, which is exactly the "
            "question a real attacker's foothold would answer."
        ),
        example_phrase="dump the secrets on auditor:Secret123@192.168.1.10",
        good_to_know=(
            "This needs a real, authorized login to work - give it as "
            "'username:password@host'. It's an audit of an account "
            "already in hand, not a way to gain one."
        ),
    ),

    "ad_map_scan": ToolExplanation(
        name="Domain Relationship Mapping (BloodHound collector) - Pro",
        plain_summary=(
            "Using an authorized account's login, maps how users, "
            "groups, and computers in a domain are connected - who can "
            "log in where, who has admin rights on what."
        ),
        why_it_matters=(
            "A domain can look secure account by account and still have "
            "a hidden chain of permissions that lets a low-level user "
            "reach admin. This maps that chain so it can be fixed."
        ),
        example_phrase="map the domain for auditor:Secret123@corp.example.com",
        good_to_know=(
            "This only collects and maps data - it does not use any "
            "discovered path to actually gain access. It needs a real, "
            "authorized login: 'username:password@domain'."
        ),
    ),

    "js_endpoint_scan": ToolExplanation(
        name="JavaScript Endpoint Discovery (LinkFinder) - Pro",
        plain_summary=(
            "Reads a site's loaded JavaScript files and pulls out URLs "
            "and API paths written into the code - endpoints that don't "
            "show up in a normal crawl."
        ),
        why_it_matters=(
            "Developers often leave API paths in JavaScript assuming "
            "nobody reads the code - but anyone can, and those paths "
            "often go straight to functionality that was never meant "
            "to be exposed."
        ),
        example_phrase="find hidden endpoints in example.com's javascript",
        good_to_know=(
            "This only reads what the browser already downloads from "
            "the site - it doesn't try to break into anything."
        ),
    ),

    "js_secret_scan": ToolExplanation(
        name="Live JavaScript Secret Scan (SecretFinder) - Pro",
        plain_summary=(
            "Reads a site's loaded JavaScript for patterns that look "
            "like API keys or tokens left in code that actually ships "
            "to visitors' browsers."
        ),
        why_it_matters=(
            "This is different from a git-history secret scan - it "
            "checks what's live on the site right now, which is often "
            "where real, currently-valid keys get accidentally exposed."
        ),
        example_phrase="check example.com's javascript for secrets",
        good_to_know=(
            "A match here is a strong signal, but still confirm it's a "
            "real, currently-active key before reporting it as a bug."
        ),
    ),

    "username_scan": ToolExplanation(
        name="Username OSINT (Sherlock) - Pro",
        plain_summary=(
            "Checks a given username against hundreds of websites to "
            "see where a public account with that name exists."
        ),
        why_it_matters=(
            "Useful for mapping an organization's public footprint - "
            "official accounts, forgotten old accounts, or accounts an "
            "impersonator could register to look legitimate."
        ),
        example_phrase="check the username examplecorp",
        good_to_know=(
            "This only looks at what's already public - it doesn't log "
            "into anything or guess any passwords."
        ),
    ),

    "phone_scan": ToolExplanation(
        name="Phone Number OSINT (PhoneInfoga) - Pro",
        plain_summary=(
            "Looks up publicly available information about a phone "
            "number: carrier, country, line type, and whether it shows "
            "up in public sources."
        ),
        why_it_matters=(
            "Useful for verifying a target organization's published "
            "contact numbers are genuinely theirs, as part of a wider "
            "OSINT picture."
        ),
        example_phrase="check the phone number +15551234567",
        good_to_know=(
            "Use this only for an organization's own published contact "
            "numbers within your authorized scope, never to look up a "
            "private individual."
        ),
    ),

    "cloud_bucket_scan": ToolExplanation(
        name="Multi-Cloud Storage Discovery (CloudBrute) - Pro",
        plain_summary=(
            "Given a company or project name, checks for publicly "
            "exposed cloud storage across AWS, Azure, Google Cloud, and "
            "DigitalOcean using common naming patterns."
        ),
        why_it_matters=(
            "The existing bucket check only covers AWS S3 - this adds "
            "the other major cloud storage providers, which get missed "
            "just as often."
        ),
        example_phrase="find examplecorp's cloud storage",
        good_to_know=(
            "This tries common naming patterns based on the name you "
            "give it - it doesn't guess randomly or brute-force every "
            "possible name."
        ),
    ),

    "dependency_scan": ToolExplanation(
        name="Dependency Vulnerability Scan (OSV-Scanner) - Pro",
        plain_summary=(
            "Reads a project's dependency files - package.json, "
            "requirements.txt, go.mod, and similar - and checks every "
            "listed dependency against a public vulnerability database."
        ),
        why_it_matters=(
            "Most real-world breaches come from an outdated dependency "
            "with a known, published vulnerability - not a custom bug. "
            "This catches that before it ships."
        ),
        example_phrase="check dependencies at ./my-project",
        good_to_know=(
            "This reads local manifest files, not a live server - "
            "point it at your project folder."
        ),
    ),

    "python_code_scan": ToolExplanation(
        name="Python Code Security Scan (Bandit) - Pro",
        plain_summary=(
            "Reads Python source code on disk and flags insecure "
            "patterns specific to Python: eval on untrusted input, "
            "hardcoded passwords, weak crypto, and similar."
        ),
        why_it_matters=(
            "Complements the general-purpose code scan with checks "
            "tuned specifically for common Python mistakes."
        ),
        example_phrase="scan my python code at ./my-project",
        good_to_know=(
            "This reads local source files, not a live server."
        ),
    ),

    "go_code_scan": ToolExplanation(
        name="Go Code Security Scan (gosec) - Pro",
        plain_summary=(
            "Reads Go source code on disk and flags insecure patterns "
            "specific to Go: SQL built from string concatenation, weak "
            "crypto, hardcoded credentials, and similar."
        ),
        why_it_matters=(
            "Complements the general-purpose code scan with checks "
            "tuned specifically for common Go mistakes."
        ),
        example_phrase="scan my go code at ./my-project",
        good_to_know=(
            "This reads local source files, not a live server."
        ),
    ),

    "k8s_compliance_scan": ToolExplanation(
        name="Kubernetes CIS Compliance Check (kube-bench) - Pro",
        plain_summary=(
            "Checks a Kubernetes cluster's configuration against the "
            "published CIS Kubernetes Benchmark - the standard "
            "checklist of recommended security settings."
        ),
        why_it_matters=(
            "This is a compliance check (is it configured the "
            "recommended way), different from the existing Kubernetes "
            "scan's attack-style checks (can it actually be broken into) "
            "- the two together give a fuller picture."
        ),
        example_phrase="check kubernetes compliance for my-cluster",
        good_to_know=(
            "This reads your currently configured cluster's settings, "
            "not a website."
        ),
    ),

    "iam_risk_scan": ToolExplanation(
        name="AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining) - Pro",
        plain_summary=(
            "Reads an AWS account's own IAM policies and flags "
            "permissions that could let an account escalate its own "
            "privileges or reach further than intended."
        ),
        why_it_matters=(
            "A focused complement to the broader AWS audit - "
            "privilege-escalation paths in IAM are one of the most "
            "common ways a small foothold turns into full account "
            "access."
        ),
        example_phrase="audit aws iam risk",
        good_to_know=(
            "This reads whatever AWS credentials are already "
            "configured on this machine - it doesn't scan a website."
        ),
    ),

    "node_code_scan": ToolExplanation(
        name="Node.js Code Security Scan (njsscan) - Pro",
        plain_summary=(
            "Reads Node.js/Express source code on disk and flags "
            "insecure patterns specific to that ecosystem: unsafe "
            "child_process use, missing route validation, hardcoded "
            "secrets."
        ),
        why_it_matters=(
            "Complements the general-purpose code scan with checks "
            "tuned specifically for common Node.js mistakes."
        ),
        example_phrase="scan my node code at ./my-project",
        good_to_know="This reads local source files, not a live server.",
    ),

    "ruby_code_scan": ToolExplanation(
        name="Rails Code Security Scan (Brakeman) - Pro",
        plain_summary=(
            "Reads a Ruby on Rails project on disk and flags insecure "
            "patterns specific to Rails: SQL from raw queries, mass "
            "assignment issues, unsafe deserialization."
        ),
        why_it_matters=(
            "Complements the general-purpose code scan with checks "
            "tuned specifically for common Rails mistakes."
        ),
        example_phrase="scan my rails code at ./my-project",
        good_to_know="This reads local source files, not a live server.",
    ),

    "docker_host_scan": ToolExplanation(
        name="Docker Host Compliance Check (Docker Bench) - Pro",
        plain_summary=(
            "Checks the Docker daemon and host configuration on this "
            "machine against the CIS Docker Benchmark - host-level "
            "settings, not a specific image's contents."
        ),
        why_it_matters=(
            "Complements the container image scan: that one checks "
            "what's inside an image, this one checks how the Docker "
            "host running it is configured."
        ),
        example_phrase="check docker host",
        good_to_know=(
            "This checks the local Docker daemon's own configuration, "
            "not a website or a specific image."
        ),
    ),

    "reflected_param_scan": ToolExplanation(
        name="Reflected Parameter Discovery (kxss) - Pro",
        plain_summary=(
            "Checks a URL's query parameters to see which ones get "
            "reflected back unescaped in the page - a fast first pass "
            "before a full XSS test."
        ),
        why_it_matters=(
            "Narrows down which parameters are actually worth testing "
            "further for XSS, instead of guessing blindly."
        ),
        example_phrase="find reflected params on example.com/search?q=test",
        good_to_know=(
            "A reflected parameter here is a lead to test further, not "
            "a confirmed vulnerability on its own."
        ),
    ),

    "github_leak_scan": ToolExplanation(
        name="GitHub Leak Search (GitGraber) - Pro",
        plain_summary=(
            "Searches public GitHub repositories for a company name or "
            "keyword and flags commits that look like leaked secrets."
        ),
        why_it_matters=(
            "An employee pushing a secret to a personal or unofficial "
            "public repo never shows up in a scan of the company's own "
            "code - this is the only way to catch that."
        ),
        example_phrase="check github for examplecorp",
        good_to_know=(
            "This only reads already-public GitHub repositories - it "
            "doesn't access anything private."
        ),
    ),

    "webapp_fuzz_scan": ToolExplanation(
        name="Full Active Web App Scan (Wapiti) - Pro",
        plain_summary=(
            "Crawls a site and actively tests every page it finds for a "
            "broad range of vulnerability classes at once, instead of "
            "one check at a time."
        ),
        why_it_matters=(
            "A good broad sweep to run alongside the individual, more "
            "targeted scans - it can catch combinations the single-"
            "purpose tools miss."
        ),
        example_phrase="do a full webapp scan on example.com",
        good_to_know=(
            "This is slower and more active than the individual scans - "
            "expect it to take a few minutes."
        ),
    ),

    "passive_param_scan": ToolExplanation(
        name="Passive Parameter Discovery (ParamSpider) - Pro",
        plain_summary=(
            "Finds URLs with query parameters for a domain by reading "
            "public archives (Wayback Machine, Common Crawl) instead of "
            "crawling the live site."
        ),
        why_it_matters=(
            "Surfaces parameters from pages that no longer exist live "
            "but are still worth checking for how the app used to "
            "handle them - the active parameter scan can't see those."
        ),
        example_phrase="find archived parameters for example.com",
        good_to_know=(
            "This never touches the live site - it only reads public "
            "web archives."
        ),
    ),

    "whois_scan": ToolExplanation(
        name="Domain Registration Lookup (whois) - Pro",
        plain_summary=(
            "Reads a domain's public registration record: registrar, "
            "creation date, expiry date, and name servers."
        ),
        why_it_matters=(
            "Confirms a domain is genuinely owned by who you think, and "
            "catches a domain close to expiring - an expired domain can "
            "be bought by anyone, which is a real, common takeover risk."
        ),
        example_phrase="check whois for example.com",
        good_to_know="This is a standard, purely informational lookup.",
    ),

    "exposure_scan": ToolExplanation(
        name="Public Exposure Lookup (Shodan InternetDB) - Pro",
        plain_summary=(
            "Looks up what Shodan's own internet-wide scanning has "
            "already seen on this IP: open ports, known CVEs already "
            "linked to it, and detected hostnames."
        ),
        why_it_matters=(
            "A free, instant way to see what's already publicly known "
            "about a target before running anything else - no account "
            "or API key needed."
        ),
        example_phrase="check example.com's exposure",
        good_to_know=(
            "This only reads data Shodan already collected - it doesn't "
            "scan the target itself."
        ),
    ),

    "firebase_scan": ToolExplanation(
        name="Firebase Database Exposure Check (Firebase Scanner) - Pro",
        plain_summary=(
            "Checks whether a site's Firebase Realtime Database or "
            "Firestore is left publicly readable or writable."
        ),
        why_it_matters=(
            "A very common, very real mistake in apps built on "
            "Firebase - the default rules are easy to leave open by "
            "accident, exposing every record in the database."
        ),
        example_phrase="check example.com's firebase",
        good_to_know="A finding here means user data may be fully exposed - treat it as urgent.",
    ),

    "ssl_grade_scan": ToolExplanation(
        name="SSL Labs Grade (ssllabs-scan) - Pro",
        plain_summary=(
            "Gets the widely-recognized A-F SSL Labs grade for a "
            "site's TLS setup - the same grading system used across "
            "the industry as a quick reference point."
        ),
        why_it_matters=(
            "A single, authoritative letter grade is easier to report "
            "to a non-technical client than a list of cipher names - "
            "use this alongside the detailed TLS scan, not instead of it."
        ),
        example_phrase="get the ssl grade for example.com",
        good_to_know=(
            "A first-time scan of a domain can take a few minutes - "
            "SSL Labs caches results afterward."
        ),
    ),

    "exposed_files_scan": ToolExplanation(
        name="Exposed Sensitive File Check (Snallygaster) - Pro",
        plain_summary=(
            "Checks a web server for a broad list of files that should "
            "never be public but often are by accident: .env files, "
            "backups, core dumps, database dumps."
        ),
        why_it_matters=(
            "Broader coverage than the git-specific or secret-specific "
            "scans alone - catches accidentally-exposed files those "
            "don't look for."
        ),
        example_phrase="check exposed files on example.com",
        good_to_know="A match here is usually an urgent fix - these files often contain credentials.",
    ),

    "smtp_enum_scan": ToolExplanation(
        name="Mail Server User Enumeration (smtp-user-enum) - Pro",
        plain_summary=(
            "Checks which usernames or email addresses a mail server "
            "will confirm as existing, through its own SMTP commands."
        ),
        why_it_matters=(
            "Shows how much a mail server leaks about valid accounts "
            "to anyone who asks - useful context for how attractive a "
            "target a company's mail system is for phishing."
        ),
        example_phrase="check users on mail.example.com",
        good_to_know=(
            "Point this at a mail server's hostname, not a general "
            "website domain."
        ),
    ),

    "dnssec_scan": ToolExplanation(
        name="DNSSEC Check (dig) - Pro",
        plain_summary=(
            "Checks whether a domain has DNSSEC set up - the mechanism "
            "that lets a resolver verify DNS answers haven't been "
            "tampered with."
        ),
        why_it_matters=(
            "A domain without DNSSEC is more exposed to DNS spoofing/"
            "cache poisoning attacks that DNSSEC specifically prevents."
        ),
        example_phrase="check dnssec for example.com",
        good_to_know=(
            "This only checks whether DNSSEC is published, not a full "
            "validation of the entire trust chain."
        ),
    ),

    "cert_transparency_scan": ToolExplanation(
        name="Certificate Transparency Lookup (crt.sh) - Pro",
        plain_summary=(
            "Looks up every publicly-logged TLS certificate ever "
            "issued for a domain, via crt.sh's free certificate "
            "transparency search."
        ),
        why_it_matters=(
            "Often reveals subdomains and internal hostnames that were "
            "never crawled or linked anywhere, but got exposed just by "
            "having a certificate issued for them."
        ),
        example_phrase="find certificate transparency for example.com",
        good_to_know="This only reads public certificate logs - nothing is scanned directly.",
    ),

    "security_grade_scan": ToolExplanation(
        name="Web Security Grade (Mozilla Observatory) - Pro",
        plain_summary=(
            "Gets Mozilla's A-F grade for a site's HTTP security "
            "configuration - content security policy, cookie flags, "
            "HSTS, and similar."
        ),
        why_it_matters=(
            "An authoritative, easy-to-report grade alongside the raw "
            "header listing from the existing headers check."
        ),
        example_phrase="get the security grade for example.com",
        good_to_know="Use this alongside the headers check, not instead of it.",
    ),

    "subdomain_permutation_scan": ToolExplanation(
        name="Subdomain Permutation Discovery (altdns) - Pro",
        plain_summary=(
            "Takes subdomains already found and generates likely "
            "variations of them (dev-api instead of api, staging-app "
            "instead of app), then checks which also resolve."
        ),
        why_it_matters=(
            "Finds subdomains plain enumeration tools miss because "
            "they were never referenced anywhere public - only guessed "
            "from common naming patterns."
        ),
        example_phrase="find subdomain permutations for example.com",
        good_to_know="Works best after a regular subdomain scan has already found a starting set.",
    ),

    "dom_webapp_scan": ToolExplanation(
        name="Full Active Web App Scan (OWASP ZAP Full Scan) - Pro",
        plain_summary=(
            "Runs the OWASP ZAP active scanner after crawling the target, "
            "sending controlled test requests to identify common web vulnerabilities."
        ),
        why_it_matters=(
            "Finds issues that passive-only scans miss, but active requests can "
            "affect the target. Only run it on systems you own or are "
            "explicitly authorized to test."
        ),
        example_phrase="run a full active web app scan on example.com",
        good_to_know="This is intrusive and requires explicit permission plus verified domain control.",
    ),

    "smart_directory_scan": ToolExplanation(
        name="Smart Directory Discovery (Dirhunt) - Pro",
        plain_summary=(
            "Finds hidden directories by following real links and "
            "inferring structure from what it already found, instead "
            "of pure wordlist brute forcing."
        ),
        why_it_matters=(
            "Adapts as it goes, often finding things a fixed wordlist "
            "never would - a good complement to the existing directory "
            "scan, not a replacement."
        ),
        example_phrase="run a smart directory search on example.com",
        good_to_know="Run both this and the regular directory scan for the broadest coverage.",
    ),

    "vpn_scan": ToolExplanation(
        name="VPN/IPSec Endpoint Check (ike-scan) - Pro",
        plain_summary=(
            "Checks a VPN gateway's IKE service and reports what it "
            "reveals: vendor, supported algorithms, and whether it "
            "accepts weak/legacy configurations."
        ),
        why_it_matters=(
            "A protocol most general-purpose scanners don't look at, "
            "but VPN gateways are a common, real-world exposed service."
        ),
        example_phrase="check vpn.example.com for vpn",
        good_to_know="Point this at a VPN gateway's hostname or IP, not a general website.",
    ),

    "ssh_audit_scan": ToolExplanation(
        name="SSH Configuration Check (ssh-audit) - Pro",
        plain_summary=(
            "Checks an SSH server's configuration for weak ciphers, "
            "outdated key exchange algorithms, and an outdated version."
        ),
        why_it_matters=(
            "The SSH equivalent of the TLS scans - covers a protocol "
            "those checks don't."
        ),
        example_phrase="check ssh on example.com",
        good_to_know="Point this at a server with SSH exposed, not a general website homepage.",
    ),

    "rdp_scan": ToolExplanation(
        name="RDP Configuration Check (rdp-sec-check) - Pro",
        plain_summary=(
            "Checks a Windows Remote Desktop server's security "
            "settings: whether Network Level Authentication is "
            "required, and which encryption level is in use."
        ),
        why_it_matters=(
            "RDP exposure is a very common real-world finding, and a "
            "protocol most general-purpose scanners don't look at."
        ),
        example_phrase="check rdp on example.com",
        good_to_know="Point this at a server with RDP exposed, not a general website homepage.",
    ),

    "ultra_fast_port_scan": ToolExplanation(
        name="Ultra-Fast Port Scan (RustScan) - Pro",
        plain_summary=(
            "A different, extremely fast scanning engine than the "
            "existing port scans - useful when speed matters more than "
            "nmap's level of detail."
        ),
        why_it_matters=(
            "Especially useful on a target with a very large port "
            "range to check quickly, as a first pass before a detailed "
            "nmap scan on whatever it finds open."
        ),
        example_phrase="run an ultra-fast port scan on example.com",
        good_to_know="Follow up with the regular port scan for full service detail on anything it finds.",
    ),

    "archive_url_scan": ToolExplanation(
        name="Multi-Source Archive URLs (gau) - Pro",
        plain_summary=(
            "Collects every URL recorded for a domain across several "
            "public archives at once (Wayback Machine, Common Crawl, "
            "AlienVault OTX, urlscan.io) - a wider net than relying on "
            "just one archive."
        ),
        why_it_matters=(
            "Old pages, forgotten API endpoints, and parameters that "
            "still work often only show up in one archive, not all of "
            "them - this catches what a single-source search would miss."
        ),
        example_phrase="collect archived urls for example.com from wayback and commoncrawl",
        good_to_know="Fully passive - it only reads public archives, never touches the live site.",
    ),

    "spider_scan": ToolExplanation(
        name="Second Web Crawler (GoSpider) - Pro",
        plain_summary=(
            "A second, independently-built crawler alongside the main "
            "one - different crawling logic can turn up different "
            "links, forms, and JS files on the same site."
        ),
        why_it_matters=(
            "No single crawler catches everything. Running a second, "
            "unrelated one is a cheap way to catch what the first missed."
        ),
        example_phrase="run a spider on example.com",
        good_to_know="This actively visits the site, same as the main crawl.",
    ),

    "dns_toolkit_scan": ToolExplanation(
        name="DNS Record Lookup (dnsx) - Pro",
        plain_summary=(
            "Looks up a domain's A, AAAA, CNAME, MX, TXT, and NS "
            "records in one pass, and flags wildcard DNS."
        ),
        why_it_matters=(
            "Confirms exactly what a domain actually resolves to and "
            "surfaces records that are easy to miss checking by hand."
        ),
        example_phrase="look up dns records for example.com",
        good_to_know="Fully passive - this only reads public DNS, nothing is sent to the target itself.",
    ),

    "waf_bypass_scan": ToolExplanation(
        name="WAF Bypass Testing (WhatWaf) - Pro",
        plain_summary=(
            "Goes a step further than basic WAF detection by trying "
            "known payload-encoding tricks to see if the firewall in "
            "front of a site can actually be slipped past."
        ),
        why_it_matters=(
            "Knowing a WAF exists isn't the same as knowing it actually "
            "works - this tells you how solid it really is."
        ),
        example_phrase="test example.com for a waf bypass",
        good_to_know="Run the regular WAF scan first to confirm a WAF is even present.",
    ),

    "proto_pollution_scan": ToolExplanation(
        name="Prototype Pollution Check (ppmap) - Pro",
        plain_summary=(
            "Checks a page's client-side JavaScript for prototype "
            "pollution - a vulnerability class caused by how JS "
            "objects get merged, not a classic injection point."
        ),
        why_it_matters=(
            "This is a real and increasingly common web vulnerability "
            "that none of the other scans here are built to catch."
        ),
        example_phrase="check example.com for prototype pollution",
        good_to_know="Works best against a specific page, not just a bare domain.",
    ),

    "kerberoast_scan": ToolExplanation(
        name="Kerberoasting Audit (Impacket GetUserSPNs) - Pro",
        plain_summary=(
            "Using an authorized domain account's credentials, "
            "requests service tickets for every account with a Service "
            "Principal Name set, and prints the crackable hash for each."
        ),
        why_it_matters=(
            "Kerberoasting is one of the most common real-world ways an "
            "attacker escalates from one authorized account to a far "
            "more privileged one in Active Directory."
        ),
        example_phrase="run a kerberoast check on corp.local",
        good_to_know=(
            "This needs a real, already-authorized domain account to log in with - "
            "give it as 'username:password@domain'. It only shows what that account "
            "could request; cracking the printed hash is a separate step."
        ),
    ),

    "bruteforce_scan": ToolExplanation(
        name="Login Brute-Forcing (Hydra) - Pro",
        plain_summary=(
            "Tests a login form or service against common weak "
            "username/password combinations to see if it accepts any "
            "of them."
        ),
        why_it_matters=(
            "Weak or default logins are still one of the most common "
            "ways accounts get taken over - this checks for exactly "
            "that, instead of assuming nobody would still be using "
            "'admin/admin'."
        ),
        example_phrase="check example.com for weak login",
        good_to_know=(
            "This is an ACTIVE, higher-risk test - it actually attempts "
            "logins. Guardian will always ask you to confirm before "
            "this runs, and the target must already be in your "
            "authorized scope."
        ),
    ),

    "graphql_scan": ToolExplanation(
        name="GraphQL Security Check (graphql-cop) - Pro",
        plain_summary=(
            "Checks a GraphQL API for common misconfigurations, like "
            "introspection being left on, which exposes the entire API "
            "schema to anyone who asks."
        ),
        why_it_matters=(
            "GraphQL APIs are increasingly common and have their own "
            "distinct ways of leaking information that a normal REST "
            "API scan wouldn't catch."
        ),
        example_phrase="check example.com graphql",
        good_to_know=(
            "Only useful against targets actually running a GraphQL "
            "endpoint - it'll come back empty against anything else."
        ),
    ),

    "oob_scan": ToolExplanation(
        name="Out-of-Band Interaction Testing (interactsh) - Pro",
        plain_summary=(
            "Generates a one-time, disposable URL and listens for "
            "anything that calls it - used to catch 'blind' bugs that "
            "don't show any visible response but still quietly reach "
            "out to a URL you control."
        ),
        why_it_matters=(
            "Some SSRF and XXE bugs never show up in the page you're "
            "looking at - the only proof they exist is that something, "
            "somewhere, secretly made a request. This is how you catch "
            "that."
        ),
        example_phrase="get a callback url",
        good_to_know=(
            "This generates the URL and listens for a short window - "
            "paste the URL into whatever you're testing during that "
            "window, then check back here for a hit."
        ),
    ),

    "ssrf_scan": ToolExplanation(
        name="SSRF Testing (SSRFmap) - Pro",
        plain_summary=(
            "Tests whether a target's input can make the server send "
            "requests to places it shouldn't - internal services, "
            "cloud metadata endpoints, anywhere not meant to be "
            "reachable from outside."
        ),
        why_it_matters=(
            "SSRF can be used to reach internal systems that are "
            "otherwise completely walled off from the public internet "
            "- a single vulnerable parameter can expose an entire "
            "internal network."
        ),
        example_phrase="check example.com for ssrf",
        good_to_know=(
            "This is an ACTIVE, intrusive test - it actually sends "
            "probing input to the target. Guardian will always ask you "
            "to confirm before this runs, and the target must already "
            "be in your authorized scope. This quick pass only checks "
            "the single most common SSRF entry point (a 'url' "
            "parameter), not every possible one."
        ),
    ),

    "cors_scan": ToolExplanation(
        name="CORS Misconfiguration Check (Corsy)",
        plain_summary=(
            "Checks whether a site's Cross-Origin Resource Sharing "
            "settings are too permissive about which other websites "
            "can read its data."
        ),
        why_it_matters=(
            "A loose CORS setup can let an attacker's website quietly "
            "read data from a logged-in victim's session on the real "
            "site - a surprisingly common and impactful mistake."
        ),
        example_phrase="check example.com for cors issues",
        good_to_know=(
            "This is passive - it just sends normal requests with "
            "different Origin headers and watches how the server "
            "responds."
        ),
    ),

    "screenshot_scan": ToolExplanation(
        name="Website Screenshotting (gowitness)",
        plain_summary=(
            "Takes a screenshot of a target so you can see what's "
            "actually there at a glance, instead of reading raw HTML."
        ),
        why_it_matters=(
            "When you're going through a long list of hosts, a quick "
            "visual scan is often the fastest way to spot something "
            "unusual - an admin panel, an error page, a login form "
            "that shouldn't be public."
        ),
        example_phrase="take a screenshot of example.com",
        good_to_know=(
            "This just visits the page like a browser would - it "
            "doesn't test anything."
        ),
    ),

    "jwt_scan": ToolExplanation(
        name="JWT Security Testing (jwt_tool)",
        plain_summary=(
            "Checks a JSON Web Token for common weaknesses - weak "
            "signing secrets, algorithm confusion, and other classic "
            "implementation mistakes."
        ),
        why_it_matters=(
            "JWTs are used everywhere for login sessions, and a weak "
            "implementation can let an attacker forge a token and act "
            "as any user."
        ),
        example_phrase="check this jwt <token>",
        good_to_know=(
            "This is an ACTIVE test - Guardian will ask you to confirm "
            "before it runs, and the target must already be in your "
            "authorized scope."
        ),
    ),

    "ssti_scan": ToolExplanation(
        name="Server-Side Template Injection Testing (tplmap)",
        plain_summary=(
            "Tests whether a target's input gets passed into a "
            "template engine unsafely, which can let an attacker run "
            "code on the server."
        ),
        why_it_matters=(
            "SSTI can escalate all the way to full remote code "
            "execution - it's one of the more severe bugs this kind of "
            "testing can uncover."
        ),
        example_phrase="check example.com for ssti",
        good_to_know=(
            "This is an ACTIVE, intrusive test - it actually sends "
            "probing input to the target. Guardian will always ask you "
            "to confirm before this runs, and the target must already "
            "be in your authorized scope."
        ),
    ),

    "fast_port_scan": ToolExplanation(
        name="Fast Port Scan (naabu)",
        plain_summary=(
            "A much faster scan of the top 100 common ports - trades "
            "deep service detection for speed."
        ),
        why_it_matters=(
            "Useful as a quick first look before running a full nmap "
            "scan, especially across many hosts at once."
        ),
        example_phrase="do a quick port scan on example.com",
        good_to_know=(
            "For deep service/version detection, follow up with a full "
            "port scan afterward."
        ),
    ),

    "probe_scan": ToolExplanation(
        name="Live Host Probing (httpx)",
        plain_summary=(
            "Checks whether a host actually answers over HTTP/HTTPS, "
            "and grabs its status code, page title, and detected tech."
        ),
        why_it_matters=(
            "After finding a pile of subdomains, this is how you "
            "quickly tell which ones are actually alive and worth "
            "looking at further."
        ),
        example_phrase="check if example.com is alive",
        good_to_know=(
            "This is passive - it just makes a normal HTTP request, "
            "the same as visiting the page in a browser."
        ),
    ),

    "history_scan": ToolExplanation(
        name="Historical URL Discovery (waybackurls)",
        plain_summary=(
            "Pulls every URL the Wayback Machine has archived for a "
            "domain - old pages, forgotten endpoints, parameters that "
            "might still work."
        ),
        why_it_matters=(
            "Old, unlinked endpoints are often less maintained and "
            "less tested than current ones, which makes them a common "
            "place to find real bugs."
        ),
        example_phrase="find old urls for example.com",
        good_to_know=(
            "This only lists URLs - it doesn't check if they still "
            "work or are still vulnerable."
        ),
    ),

    "takeover_scan": ToolExplanation(
        name="Subdomain Takeover Check (subzy)",
        plain_summary=(
            "Checks whether any of a domain's subdomains point to a "
            "service (like a deleted cloud app) that someone else "
            "could now claim and serve content from."
        ),
        why_it_matters=(
            "A taken-over subdomain lets an attacker serve their own "
            "content under a trusted domain name - a classic, "
            "high-impact bug bounty finding."
        ),
        example_phrase="check example.com for subdomain takeover",
        good_to_know=(
            "A match here is a strong lead, not a confirmed takeover - "
            "always verify manually before reporting it."
        ),
    ),

    "waf_scan": ToolExplanation(
        name="WAF Detection (wafw00f)",
        plain_summary=(
            "Checks whether a site is sitting behind a Web Application "
            "Firewall (like Cloudflare or Akamai), and tries to "
            "identify which one."
        ),
        why_it_matters=(
            "A WAF changes what active tests will actually show you - "
            "it can block or disguise real findings. Knowing it's "
            "there before you test saves confusion later."
        ),
        example_phrase="check if example.com is behind a waf",
        good_to_know=(
            "This is passive - it only observes responses, it doesn't "
            "try to bypass anything."
        ),
    ),

    "dns_scan": ToolExplanation(
        name="DNS Reconnaissance (dnsrecon)",
        plain_summary=(
            "Pulls a domain's DNS records (A, MX, TXT, NS, and more) "
            "and checks for common DNS misconfigurations."
        ),
        why_it_matters=(
            "DNS records often reveal infrastructure details - mail "
            "servers, other internal hosts, cloud providers in use - "
            "that aren't visible anywhere else."
        ),
        example_phrase="check dns records for example.com",
        good_to_know=(
            "This is fully passive - DNS records are public information "
            "by design."
        ),
    ),

    "cmdi_scan": ToolExplanation(
        name="Command Injection Testing (commix)",
        plain_summary=(
            "Tests whether a target's input can be used to run "
            "operating-system commands directly on the server behind "
            "it."
        ),
        why_it_matters=(
            "Command injection is one of the most severe web bugs "
            "possible - a successful one can mean full control of the "
            "server, not just the application."
        ),
        example_phrase="check example.com for command injection",
        good_to_know=(
            "This is an ACTIVE, intrusive test - it actually sends "
            "probing input to the target. Guardian will always ask you "
            "to confirm before this runs, and the target must already "
            "be in your authorized scope."
        ),
    ),

    "web_scan": ToolExplanation(
        name="Web Server Vulnerability Scan (nikto)",
        plain_summary=(
            "Checks a web server for thousands of known issues: "
            "dangerous leftover files, outdated server software, and "
            "common misconfigurations."
        ),
        why_it_matters=(
            "It's an older, well-tested scanner that still catches "
            "basic, easy-to-miss server-level mistakes that newer "
            "tools sometimes skip over."
        ),
        example_phrase="run a full web scan on example.com",
        good_to_know=(
            "A finding here is a lead, not a confirmed bug - always "
            "verify manually before reporting anything."
        ),
    ),

    "deep_subdomain_scan": ToolExplanation(
        name="Deep Subdomain Discovery (amass)",
        plain_summary=(
            "A slower, more thorough version of subdomain discovery - "
            "pulls from many more data sources to find a bigger slice "
            "of an organization's footprint."
        ),
        why_it_matters=(
            "A quick scan finds the obvious subdomains; this one digs "
            "further and often turns up the forgotten ones that a "
            "quick pass misses - usually the more interesting targets."
        ),
        example_phrase="do a deep subdomain scan on example.com",
        good_to_know=(
            "This takes noticeably longer than a normal subdomain scan "
            "- use the quick one first, and this when you want to go "
            "deeper."
        ),
    ),

    "xss_scan": ToolExplanation(
        name="Cross-Site Scripting Test (dalfox)",
        plain_summary=(
            "Tests a page's inputs to see if attacker-controlled script "
            "can get reflected back and run in a visitor's browser."
        ),
        why_it_matters=(
            "XSS is one of the most common web vulnerabilities still "
            "found today, and it can let an attacker steal sessions or "
            "act as another user without ever touching the server "
            "itself."
        ),
        example_phrase="check example.com for xss",
        good_to_know=(
            "This is an ACTIVE test - it actually sends probing input "
            "to the target. Guardian will ask you to confirm before "
            "this runs, and the target must already be in your "
            "authorized scope."
        ),
    ),

    "param_scan": ToolExplanation(
        name="Hidden Parameter Discovery (arjun)",
        plain_summary=(
            "Finds parameters a web page quietly accepts - like "
            "?debug=true or ?user_id=1 - that aren't visible anywhere "
            "in the page's links or forms."
        ),
        why_it_matters=(
            "Hidden parameters are a common place bugs like IDOR or "
            "injection end up hiding, exactly because nobody else is "
            "looking at them - they're not linked anywhere obvious."
        ),
        example_phrase="find hidden parameters on example.com",
        good_to_know=(
            "Finding a parameter isn't a bug by itself - it just tells "
            "you where to look closer next."
        ),
    ),

    "tech_scan": ToolExplanation(
        name="Technology Fingerprinting (whatweb)",
        plain_summary=(
            "Looks at a website from the outside and figures out what "
            "it's built with - CMS, server software, frameworks, "
            "analytics tools, and more."
        ),
        why_it_matters=(
            "Knowing exactly what software a target runs lets you look "
            "up known issues for that specific version, instead of "
            "guessing blind. It's usually one of the first things to "
            "check."
        ),
        example_phrase="check the technology on example.com",
        good_to_know=(
            "This is fully passive - it just reads what the site "
            "already shows publicly."
        ),
    ),

    "osint_scan": ToolExplanation(
        name="Public Info Gathering (theHarvester)",
        plain_summary=(
            "Collects emails, names, and related hosts tied to an "
            "organization from public sources like search engines and "
            "certificate logs."
        ),
        why_it_matters=(
            "This is the recon step that usually happens before "
            "anything else - understanding who and what you're dealing "
            "with before testing a single thing."
        ),
        example_phrase="find emails for example.com",
        good_to_know=(
            "Everything this finds is already public - it doesn't "
            "access anything private or hidden."
        ),
    ),

    "wordpress_scan": ToolExplanation(
        name="WordPress Security Scan (wpscan)",
        plain_summary=(
            "Checks a WordPress site for outdated plugins, themes, and "
            "core versions with known vulnerabilities, plus exposed "
            "usernames."
        ),
        why_it_matters=(
            "WordPress powers a huge share of the web, and most real "
            "WordPress break-ins come from one outdated plugin, not "
            "some exotic exploit. This checks for exactly that."
        ),
        example_phrase="check example.com for wordpress issues",
        good_to_know=(
            "Only useful against sites actually running WordPress - "
            "it'll come back mostly empty against anything else."
        ),
    ),
    "adcs_scan": ToolExplanation(name="AD CS Template Discovery (Certipy) - Pro", plain_summary="Finds enabled Active Directory certificate templates that appear vulnerable, using an existing Kerberos ticket.", why_it_matters="Misconfigured certificate templates can create paths to higher privileges. This mode only queries the domain controller and does not request certificates or perform relay actions.", example_phrase="find vulnerable certificate templates on dc01.example.internal", good_to_know="Requires an existing KRB5CCNAME ticket cache and a domain-controller hostname. No password is accepted or stored."),
    "ad_writable_scan": ToolExplanation(name="Writable AD Object Discovery (BloodyAD) - Pro", plain_summary="Lists Active Directory objects the current authenticated identity can modify, without changing them.", why_it_matters="Unexpected write permissions can expose privilege-escalation paths. This operation only reads directory permissions and object metadata.", example_phrase="find writable Active Directory objects on dc01.example.internal", good_to_know="Requires an existing Kerberos ticket cache. It does not modify any directory objects."),
    "ad_trusts_scan": ToolExplanation(name="Active Directory Trust Mapping (BloodyAD) - Pro", plain_summary="Maps the trust relationships visible from an authorized domain controller.", why_it_matters="Trust relationships show where authentication boundaries connect between domains. This operation only reads trust metadata.", example_phrase="enumerate Active Directory trusts on dc01.example.internal", good_to_know="Requires an existing Kerberos ticket cache. It does not alter trust settings."),
    "aws_iam_map_scan": ToolExplanation(name="AWS IAM Permission Mapping (CloudFox) - Pro", plain_summary="Lists IAM permissions attached to users and roles in a selected local AWS CLI profile.", why_it_matters="It helps identify excessive permissions and potential attack paths without changing AWS resources.", example_phrase="map AWS IAM permissions using profile audit-readonly", good_to_know="Uses credentials from the selected local AWS CLI profile. Use a read-only audit profile; no credentials are passed in command-line arguments."),
    "ad_bloodhound_collect_scan": ToolExplanation(name="Active Directory DC-only Collection (SharpHound) - Pro", plain_summary="Collects domain-controller-only Active Directory relationships for a local BloodHound analysis, using the current Windows logon.", why_it_matters="It provides a structured view of domain users, groups, computers, and trust relationships without running remote session collection or changing directory settings.", example_phrase="run SharpHound DC-only collection for example.internal", good_to_know="Requires a domain-joined or otherwise authorized Windows session. The collection ZIP is saved locally under .oposite/reports. DCOnly is intentionally selected to avoid broader computer/session collection."),
    "winpeas_local_enum_scan": ToolExplanation(name="Local Windows Inventory (WinPEAS) - Pro", plain_summary="Collects bounded system and user context from this Windows PC using WinPEAS.", why_it_matters="Local system details and user context help identify misconfigurations during an authorized assessment. OPOSITE runs only the systeminfo and userinfo checks, not credential searches or remote collection.", example_phrase="run local Windows system and user enumeration with WinPEAS", good_to_know="Runs on this PC and needs no network target. The restricted profile does not run WinPEAS full mode, domain collection, or optional online lookups."),
    "aws_role_trusts_scan": ToolExplanation(name="AWS IAM Role Trust Mapping (CloudFox) - Pro", plain_summary="Lists trust policies that determine which principals can assume roles in a selected AWS account profile.", why_it_matters="Role trust policies define cross-account and service-to-role access paths. This mode reads trust metadata only and does not assume roles or change policies.", example_phrase="enumerate AWS IAM role trusts using profile audit-readonly", good_to_know="Uses the selected local AWS CLI profile. Use a read-only audit profile; role assumption and credential retrieval are not performed."),
    "aws_resource_trusts_scan": ToolExplanation(name="AWS Resource Trust Mapping (CloudFox) - Pro", plain_summary="Lists resource-based trust relationships exposed by the selected AWS account profile.", why_it_matters="Resource policies can grant access across accounts or to external principals. This operation reads policy metadata only and does not access the trusted resources.", example_phrase="enumerate AWS resource trusts using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It does not retrieve resource contents or modify policies."),
    "aws_public_endpoints_scan": ToolExplanation(name="AWS Public Endpoint Inventory (CloudFox) - Pro", plain_summary="Enumerates service endpoints that CloudFox identifies in the selected AWS account.", why_it_matters="A concise endpoint inventory helps prioritize externally reachable cloud services for authorized validation. This operation only reads AWS configuration metadata.", example_phrase="enumerate AWS public endpoints using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It does not send probes to the discovered endpoints."),
    "aws_network_ports_scan": ToolExplanation(name="AWS Network Port Exposure Mapping (CloudFox) - Pro", plain_summary="Maps potentially accessible network ports based on AWS network configuration.", why_it_matters="It highlights cloud network paths that deserve authorized validation without directly connecting to the workloads.", example_phrase="enumerate AWS network ports using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile and analyzes cloud metadata only; it does not probe discovered hosts."),
    "snaffler_share_hunt_scan": ToolExplanation(name="Single-host SMB File Discovery (Snaffler) - Pro", plain_summary="Searches readable SMB shares on one specified Windows host for files that match credential and sensitive-file indicators.", why_it_matters="It helps an authorized red team identify exposed configuration and credential artifacts in network shares. This operation is limited to one named host and does not copy files to another location.", example_phrase="hunt for interesting files on SMB shares on files01.example.internal with Snaffler", good_to_know="Runs locally on a domain-authenticated Windows machine. Snaffler reads matching files to inspect content and may print sensitive snippets; no file-copy option is enabled."),
    "aws_eks_inventory_scan": ToolExplanation(name="AWS EKS Cluster Inventory (CloudFox) - Pro", plain_summary="Enumerates EKS clusters visible to the selected AWS profile and reports their metadata.", why_it_matters="Cluster inventory helps identify Kubernetes environments that need authorized configuration and exposure review. OPOSITE does not authenticate to or modify the clusters.", example_phrase="enumerate AWS EKS clusters using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It does not run the generated cluster authentication commands."),
    "aws_ecr_inventory_scan": ToolExplanation(name="AWS ECR Repository Inventory (CloudFox) - Pro", plain_summary="Lists ECR repositories and image metadata visible to the selected AWS profile.", why_it_matters="Container registry inventory helps identify images and repositories that should be included in an authorized assessment. OPOSITE does not pull or modify images.", example_phrase="enumerate AWS ECR repositories using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It does not pull image layers or run containers."),
    "aws_iam_principals_scan": ToolExplanation(name="AWS IAM Principal Inventory (CloudFox) - Pro", plain_summary="Enumerates IAM users and roles in the selected AWS account profile.", why_it_matters="An identity inventory is the starting point for reviewing trust relationships and excessive permissions. This operation only reads IAM metadata.", example_phrase="enumerate AWS IAM principals using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It does not create, delete, or assume identities."),
    "ad_delegation_scan": ToolExplanation(name="Kerberos Delegation Discovery (Impacket) - Pro", plain_summary="Finds unconstrained, constrained, and resource-based Kerberos delegation relationships in an Active Directory domain.", why_it_matters="Delegation settings can create paths between accounts and systems. This operation only queries LDAP metadata and does not request tickets for other users or modify delegation settings.", example_phrase="find Active Directory delegation paths on example.internal", good_to_know="Requires an existing local Kerberos ticket cache. No password, hash, ticket request, or write operation is exposed."),
    "mssql_info_scan": ToolExplanation(name="Microsoft SQL Server Information (SQLRecon) - Pro", plain_summary="Reads SQL Server instance information from one explicitly named SQL Server host.", why_it_matters="Identifying SQL Server version and configuration helps prioritize authorized database assessments. This mode uses SQLRecon's unauthenticated Info enumeration only.", example_phrase="enumerate Microsoft SQL Server info on sql01.example.internal", good_to_know="Windows-only. It does not authenticate, query application tables, or execute SQL commands."),
    "mssql_linked_servers_scan": ToolExplanation(name="SQL Server Linked Instance Discovery (SQLRecon) - Pro", plain_summary="Lists SQL Server linked instances visible to the current Windows logon token.", why_it_matters="Linked servers can create trust paths between database environments. This operation only enumerates link metadata and does not connect through or execute on linked instances.", example_phrase="enumerate linked SQL servers on sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not accept SQL passwords or follow linked-server chains."),
    "mssql_impersonation_enum_scan": ToolExplanation(name="SQL Server Impersonation Permission Discovery (SQLRecon) - Pro", plain_summary="Lists SQL Server principals the current Windows identity is permitted to impersonate.", why_it_matters="Unexpected impersonation grants can reveal database privilege boundaries. This operation enumerates permissions only; it does not impersonate another principal.", example_phrase="find SQL Server impersonation permissions on sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not run impersonation or execute SQL commands."),
    "mssql_databases_scan": ToolExplanation(name="SQL Server Database Inventory (SQLRecon) - Pro", plain_summary="Lists databases visible to the current Windows identity on one SQL Server host.", why_it_matters="Database inventory helps identify which data stores should be included in an authorized assessment. It does not query table contents or change databases.", example_phrase="enumerate databases on SQL Server sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not accept SQL passwords or read application data."),
    "mssql_users_scan": ToolExplanation(name="SQL Server User Inventory (SQLRecon) - Pro", plain_summary="Lists SQL Server users and groups visible to the current Windows identity.", why_it_matters="Identity inventory helps review database access boundaries. This operation reads account metadata only.", example_phrase="enumerate SQL Server users on sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not authenticate as or impersonate listed users."),
    "mssql_audit_status_scan": ToolExplanation(name="SQL Server Audit Status (SQLRecon) - Pro", plain_summary="Checks whether SQL Server auditing is configured and reports its status.", why_it_matters="Audit coverage affects detection and incident investigation. This operation reads configuration status only.", example_phrase="check SQL Server audit status on sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not enable, disable, or alter auditing."),
    "mssql_rpc_status_scan": ToolExplanation(name="SQL Server Linked RPC Status (SQLRecon) - Pro", plain_summary="Lists linked SQL Server instances and their RPC/RPC-out configuration status.", why_it_matters="Linked-server RPC settings can widen database trust boundaries. This operation reads metadata and does not enable or disable RPC.", example_phrase="check linked SQL Server RPC status on sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not execute commands through linked servers."),
    "mssql_whoami_scan": ToolExplanation(name="SQL Server Current Privileges (SQLRecon) - Pro", plain_summary="Shows the SQL Server privileges available to the current Windows identity.", why_it_matters="A permission snapshot helps identify excessive database access. It does not change roles or impersonate another principal.", example_phrase="show my SQL Server privileges on sql01.example.internal", good_to_know="Uses Windows integrated authentication only. It does not execute SQL commands beyond the read-only identity/permission checks."),
    "mssql_spn_enum_scan": ToolExplanation(name="MSSQL Service Principal Discovery (SQLRecon) - Pro", plain_summary="Enumerates SQL Server service principal names in the specified Active Directory domain using the current Windows identity.", why_it_matters="MSSQL SPNs help identify database services for authorized Kerberos exposure review. This operation only queries directory metadata and does not request service tickets or extract hashes.", example_phrase="enumerate SQL Server SPNs in domain example.internal", good_to_know="Windows-only and uses the current Windows token. It does not accept passwords or perform Kerberoasting."),
    "android_runtime_enum_scan": ToolExplanation(name="Android Runtime Activity Enumeration (Objection) - Pro", plain_summary="Lists the registered Activity components for one Android application running on the locally USB-connected device.", why_it_matters="The Activity surface helps a tester identify app screens and entry points that deserve authorized runtime review.", example_phrase="run Objection activity listing for com.example.app", good_to_know="Runs Objection locally over USB only. Requires Python 3.11+, a connected Android device with Frida Server or Gadget available, and the app already running. This mode only lists Activity names; it does not spawn the app, run scripts, bypass protections, or modify the app. Objection is an external GPL-3.0 component installed separately from its upstream package."),
    "crassus_local_privesc_scan": ToolExplanation(name="Windows Privilege Escalation Trace Analysis (Crassus) - Pro", plain_summary="Analyzes a local Windows Process Monitor .PML trace for DLL-hijacking opportunities and writable paths used by privileged processes.", why_it_matters="This helps a red team identify local privilege-escalation paths in software running on an authorized Windows machine, using evidence from a trace rather than blindly trying exploits.", example_phrase="analyze procmon trace C:/security/ProcMon Boot Log.PML", good_to_know="Windows only. Create a Process Monitor boot trace first. Crassus writes results.csv and proxy-DLL source templates to a new local folder under ~/.oposite/reports/crassus. Its source templates use a benign calc.exe placeholder; OPOSITE does not compile or execute them. The adapter reads only the selected .PML file and never sends it to a remote service."),
    "sccm_attack_path_scan": ToolExplanation(name="SCCM Attack-Path Discovery (ConfigManBearPig) - Pro", plain_summary="Collects SCCM/Microsoft Configuration Manager relationships from one authorized Active Directory domain and converts them into a local BloodHound OpenGraph dataset.", why_it_matters="SCCM infrastructure can carry privileged deployment rights across many Windows endpoints. Mapping the relationships helps a red team identify misconfigurations and plausible paths to sensitive systems.", example_phrase="collect sccm attack paths for example.internal", good_to_know="Windows local execution only. Requires system Python 3.13 or 3.14 and the official OpenHound/ConfigManBearPig package. Uses the current Windows identity; OPOSITE does not accept or store passwords, hashes, tickets, or proxy credentials. It forces upstream --dc-only mode (LDAP + DNS discovery only), skips per-host probing, and saves the graph under ~/.oposite/reports/configmanbearpig. It does not upload data to BloodHound or any remote service. The upstream package is Apache-2.0."),
    "aws_access_key_inventory_scan": ToolExplanation(name="AWS Access Key Metadata Inventory (CloudFox) - Pro", plain_summary="Lists IAM access-key identifiers and last-used metadata for users in the selected AWS account.", why_it_matters="Stale or unexpectedly active keys can indicate credential-management risks. This operation never retrieves secret access-key values.", example_phrase="enumerate AWS access key metadata using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It returns metadata only and does not rotate, disable, or delete keys."),
    "aws_org_accounts_scan": ToolExplanation(name="AWS Organizations Account Inventory (CloudFox) - Pro", plain_summary="Lists member accounts and organization metadata visible to the selected AWS profile.", why_it_matters="Account inventory helps identify the full authorized cloud assessment boundary. This operation reads organization metadata only.", example_phrase="enumerate AWS organization accounts using profile audit-readonly", good_to_know="Uses a local read-only AWS CLI profile. It does not invite, move, suspend, or modify accounts."),
    "aws_buckets_scan": ToolExplanation(name="AWS Buckets Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS buckets visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws buckets using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Lists bucket metadata only and never lists or downloads objects."),
    "aws_codebuild_scan": ToolExplanation(name="AWS Codebuild Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS codebuild visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws codebuild using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_databases_scan": ToolExplanation(name="AWS Databases Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS databases visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws databases using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_ecs_tasks_scan": ToolExplanation(name="AWS Ecs Tasks Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS ecs tasks visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws ecs tasks using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_elastic_network_interfaces_scan": ToolExplanation(name="AWS Elastic Network Interfaces Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS elastic network interfaces visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws elastic network interfaces using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_filesystems_scan": ToolExplanation(name="AWS Filesystems Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS filesystems visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws filesystems using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_instances_scan": ToolExplanation(name="AWS Instances Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS instances visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws instances using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_inventory_scan": ToolExplanation(name="AWS Inventory Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS inventory visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws inventory using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_lambda_scan": ToolExplanation(name="AWS Lambda Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS lambda visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws lambda using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_outbound_assumed_roles_scan": ToolExplanation(name="AWS Outbound Assumed Roles Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS outbound assumed roles visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws outbound assumed roles using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_ram_scan": ToolExplanation(name="AWS Ram Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS ram visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws ram using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_route53_scan": ToolExplanation(name="AWS Route53 Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS route53 visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws route53 using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_tags_scan": ToolExplanation(name="AWS Tags Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS tags visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws tags using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_workloads_scan": ToolExplanation(name="AWS Workloads Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS workloads visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws workloads using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_ds_scan": ToolExplanation(name="AWS Ds Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS ds visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws ds using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_sns_scan": ToolExplanation(name="AWS Sns Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS sns visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws sns using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_sqs_scan": ToolExplanation(name="AWS Sqs Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS sqs visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws sqs using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Reads cloud metadata only and does not modify resources or retrieve resource contents."),
    "aws_secrets_scan": ToolExplanation(name="AWS Secrets Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS secrets visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws secrets using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Lists metadata only and never retrieves secret values."),
    "aws_cape_scan": ToolExplanation(name="AWS Cape Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS cape visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws cape using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Analyzes existing local graph data and does not change cloud resources."),
    "aws_pmapper_scan": ToolExplanation(name="AWS Pmapper Inventory (CloudFox) - Pro", plain_summary="Enumerates AWS pmapper visible to the selected local AWS CLI profile.", why_it_matters="This inventory helps map the authorized cloud attack surface and identify paths for controlled validation.", example_phrase="enumerate aws pmapper using profile audit-readonly", good_to_know="Uses a local AWS CLI profile. Analyzes existing local graph data and does not change cloud resources."),
    "websocket_scan": ToolExplanation(
        name="WebSocket Security Assessment (WSHawk)",
        plain_summary=(
            "Checks a WebSocket endpoint for security issues in its initial "
            "connection and protocol behavior."
        ),
        why_it_matters=(
            "Realtime apps often use WebSockets for chat, notifications, "
            "and live data. Their persistent connections can expose risks "
            "that ordinary page scans miss."
        ),
        example_phrase="check websocket endpoint wss://owned.example/ws for security issues",
        good_to_know=(
            "This sends active test traffic. Add the exact endpoint to "
            "Guardian scope first and only test systems you are authorized to assess."
        ),
    ),

}


def get_explanation(tool: str) -> ToolExplanation | None:
    return EXPLANATIONS.get(tool)


def format_help(tool: str) -> str:
    """Render a tool's explanation as friendly, readable help text."""
    exp = get_explanation(tool)
    if not exp:
        return "I don't have an explanation for that one yet."

    lines = [
        f"\n{exp.name}",
        "-" * len(exp.name),
        exp.plain_summary,
        "",
        f"Why it matters: {exp.why_it_matters}",
        "",
        f"Try saying: \"{exp.example_phrase}\"",
    ]
    if exp.good_to_know:
        lines += ["", f"Good to know: {exp.good_to_know}"]
    return "\n".join(lines)


def format_unrecognized_help(supported_phrases: list[str], raw_input: str = "") -> str:
    """
    Friendly fallback when input doesn't match anything.

    This stays deterministic, not AI-guessed: difflib just measures how
    textually close the raw input is to phrases we already know, the
    same way a spell-checker suggests a correction. It never invents a
    new meaning or runs anything - it only ever points at phrases
    already in the dictionary.
    """
    lines = ["\nI didn't quite catch that one."]

    if raw_input:
        close = difflib.get_close_matches(
            raw_input.strip().lower(), [p.lower() for p in supported_phrases],
            n=2, cutoff=0.5,
        )
        if close:
            lines.append("")
            lines.append("Did you mean:")
            for phrase in close:
                lines.append(f"  - \"{phrase}\"")

    lines.append("")
    lines.append("Here's what I can help you do right now:")
    lines.append("")
    for phrase in supported_phrases:
        lines.append(f"  - \"{_with_jargon_hint(phrase)}\"")
    lines.append("\nJust describe what you want to check, in plain English.")
    lines.append("Want the why behind one of these? Try: \"explain port scan\"")
    return "\n".join(lines)
