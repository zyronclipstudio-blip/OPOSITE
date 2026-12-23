import Head from "next/head";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";

const CATALOG = {
  standard: ["API Endpoint Discovery (kiterunner)", "Certificate Chain Analysis (SSLyze)", "Cloud Storage Bucket Check (S3Scanner)", "CMS Detection (CMSeeK)", "Command Injection Testing (commix)", "CORS Misconfiguration Check (Corsy)", "Cross-Site Scripting Test (dalfox)", "Deep OSINT Crawl (Photon)", "Deep Subdomain Discovery (amass)", "Default Credential Scanning (Changeme)", "Directory & File Discovery (ffuf)", "DNS Reconnaissance (dnsrecon)", "Document Metadata Harvesting (metagoofil)", "Drupal Security Scan (droopescan)", "Email Account Discovery (holehe)", "Exposed .git Folder Check (git-dumper)", "Fast Port Scan (naabu)", "Hidden Parameter Discovery (arjun)", "Historical URL Discovery (waybackurls)", "Joomla Security Scan (JoomScan)", "JWT Security Testing (jwt_tool)", "Live Host Probing (httpx)", "NoSQL Injection Testing (NoSQLMap)", "Open Redirect Testing (Oralyzer)", "Origin IP Discovery (CloudFail)", "Port & Service Scan (Nmap)", "Public Info Gathering (theHarvester)", "Quick TLS Check (sslscan)", "robots.txt Analysis (Parsero)", "Secret & Credential Scanning (gitleaks)", "Security Headers Check (shcheck)", "Server-Side Template Injection Testing (tplmap)", "Site Crawling (katana)", "SMB Network Enumeration (enum4linux-ng)", "SQL Injection Testing (sqlmap)", "Subdomain Discovery (Amass / subfinder)", "Subdomain Takeover Check (subzy)", "Technology Fingerprinting (whatweb)", "Templated Vulnerability Scan (Nuclei)", "TLS/SSL Configuration Check (testssl.sh)", "Typosquatting Domain Detection (dnstwist)", "Verified Secret Scanning (TruffleHog)", "Virtual Host Discovery (gobuster)", "Vulnerable JS Library Detection (retire.js)", "WAF Detection (wafw00f)", "Web Server Vulnerability Scan (nikto)", "Website Screenshotting (gowitness)", "WordPress Security Scan (wpscan)", "XXE Testing (XXExploiter)", "ZAP Baseline Scan (OWASP ZAP)"],
  pro: ["Certificate Transparency Lookup (crt.sh)","Dependency Vulnerability Scan (OSV-Scanner)","DNSSEC Check (dig)","Full Active Web App Scan (OWASP ZAP)","Domain Registration Lookup (whois)","Exposed Sensitive File Check (Snallygaster)","Firebase Database Exposure Check (Firebase Scanner)","Full Active Web App Scan (Wapiti)","GitHub Leak Search (GitGraber)","Go Code Security Scan (gosec)","JavaScript Endpoint Discovery (LinkFinder)","Live JavaScript Secret Scan (SecretFinder)","Mail Server User Enumeration (smtp-user-enum)","Node.js Code Security Scan (njsscan)","Passive Parameter Discovery (ParamSpider)","Phone Number OSINT (PhoneInfoga)","Public Exposure Lookup (Shodan InternetDB)","Python Code Security Scan (Bandit)","Rails Code Security Scan (Brakeman)","RDP Configuration Check (rdp-sec-check)","Reflected Parameter Discovery (kxss)","Smart Directory Discovery (Dirhunt)","SSH Configuration Check (ssh-audit)","SSL Labs Grade (ssllabs-scan)","Subdomain Permutation Discovery (altdns)","Ultra-Fast Port Scan (RustScan)","Username OSINT (Sherlock)","VPN/IPSec Endpoint Check (ike-scan)","Web Security Grade (Mozilla Observatory)", "Archived URL Collection (gau)", "Independent Spider Crawl (GoSpider)", "DNS Toolkit Lookup (dnsx)", "WAF Bypass Assessment (WhatWaf)", "Prototype Pollution Check (PPMap)", "Kerberoasting Audit (GetUserSPNs.py)"],
  pro_max: ["API Schema Fuzz Testing (Schemathesis)","AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)","Cloud Security Audit (Prowler)","Container Image Scanning (Trivy)","Credential Audit (Impacket secretsdump)","Docker Host Compliance Check (Docker Bench)","Domain Relationship Mapping (BloodHound collector)","GraphQL Security Check (graphql-cop)","Infrastructure-as-Code Scan (Checkov)","Kubernetes CIS Compliance Check (kube-bench)","Kubernetes Security Scan (kube-hunter)","LDAP Directory Dump (ldapdomaindump)","Login Brute-Forcing (Hydra)","Mobile App Static Scan (mobsfscan)","Multi-Cloud Config Audit (ScoutSuite)","Multi-Cloud Storage Discovery (CloudBrute)","Network Share Enumeration (CrackMapExec)","Out-of-Band Interaction Testing (interactsh)","Password Hash Strength Check (hashcat)","SSRF Testing (SSRFmap)","Static Code Security Scan (Semgrep)"],
};

function redactWorkspaceText(value) {
  return String(value ?? "")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [redacted]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[redacted JWT]")
    .replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, "[redacted AWS key]")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[redacted token]")
    .replace(/\b(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*([^\s,;]+)/gi, "$1=[redacted]")
    .replace(/\b([^@\s/:]+):([^@\s]+)@/g, "$1:[redacted]@");
}


function buildPersistedLines(lines) {
  let remaining = 1_000_000;
  const source = Array.isArray(lines) ? lines.slice(-200) : [];
  const kept = [];
  for (let index = source.length - 1; index >= 0 && remaining > 0; index -= 1) {
    const line = source[index];
    if (!line || typeof line.text !== "string") continue;
    const text = redactWorkspaceText(line.text).slice(0, Math.min(12000, remaining));
    kept.push({ kind: String(line.kind || "system"), text });
    remaining -= text.length;
  }
  return kept.reverse();
}

const EXAMPLES = [
  "check example.com for open ports",
  "look for leaked api keys on example.com",
  "check dnssec for example.com",
];

// One verified, working example phrase per tool — each has actually been
// run through the real parser, so copying it in always does something.
const TOOL_HELP = {
  "API Endpoint Discovery (kiterunner)": { example: "find api endpoints on example.com", description: "Discover API routes on example.com", risk: "active" },
  "Certificate Chain Analysis (SSLyze)": { example: "check example.com's certificate", description: "Analyze the certificate chain for example.com", risk: "passive" },
  "Cloud Storage Bucket Check (S3Scanner)": { example: "check a cloud storage bucket for example.com", description: "Check for a cloud storage bucket named example.com", risk: "passive" },
  "CMS Detection (CMSeeK)": { example: "what cms does example.com use?", description: "Identify the CMS used by example.com", risk: "passive" },
  "Command Injection Testing (commix)": { example: "check example.com for command injection", description: "Test example.com for command injection", risk: "intrusive" },
  "CORS Misconfiguration Check (Corsy)": { example: "check example.com for cors issues", description: "Check example.com for CORS misconfigurations", risk: "passive" },
  "Cross-Site Scripting Test (dalfox)": { example: "check example.com for xss", description: "Test example.com for cross-site scripting (XSS)", risk: "active" },
  "Deep OSINT Crawl (Photon)": { example: "do a deep crawl of example.com", description: "Deep crawl example.com for emails, JS files, and forms", risk: "active" },
  "Deep Subdomain Discovery (amass)": { example: "do a deep subdomain scan for example.com", description: "Run a deep subdomain scan for example.com", risk: "passive" },
  "Default Credential Scanning (Changeme)": { example: "test example.com for default credentials", description: "Paused until the isolated runtime and safety review are complete. This scanner cannot currently be run.", risk: "active" },
  "Directory & File Discovery (ffuf)": { example: "check example.com for hidden files", description: "Discover exposed directories/files on example.com", risk: "active" },
  "DNS Reconnaissance (dnsrecon)": { example: "check dns records for example.com", description: "Check DNS records for example.com", risk: "passive" },
  "Document Metadata Harvesting (metagoofil)": { example: "find document metadata for example.com", description: "Harvest public document metadata for example.com", risk: "passive" },
  "Drupal Security Scan (droopescan)": { example: "check example.com drupal", description: "Scan example.com for Drupal-specific issues", risk: "active" },
  "Email Account Discovery (holehe)": { example: "check which sites analyst@example.com is registered on", description: "Check which services are registered to an email address you control or are authorized to assess.", risk: "passive" },
  "Exposed .git Folder Check (git-dumper)": { example: "check example.com for an exposed git folder", description: "Check example.com for an exposed .git folder", risk: "passive" },
  "Fast Port Scan (naabu)": { example: "do a quick port scan on example.com", description: "Run a quick port scan on example.com", risk: "active" },
  "Hidden Parameter Discovery (arjun)": { example: "find hidden parameters on example.com", description: "Discover hidden parameters on example.com", risk: "active" },
  "Historical URL Discovery (waybackurls)": { example: "find old urls for example.com", description: "Find historical/archived URLs for example.com", risk: "passive" },
  "Joomla Security Scan (JoomScan)": { example: "check example.com for joomla vulnerability", description: "Scan example.com for Joomla-specific issues", risk: "active" },
  "JWT Security Testing (jwt_tool)": { example: "check this jwt <paste-your-jwt>", description: "Check a JWT token you control for common weaknesses. Paste the token itself, not a domain.", risk: "active" },
  "Live Host Probing (httpx)": { example: "check example.com alive", description: "Check if example.com is alive and responding", risk: "passive" },
  "NoSQL Injection Testing (NoSQLMap)": { example: "check example.com for nosql injection", description: "Test example.com for NoSQL injection vulnerabilities", risk: "intrusive" },
  "Open Redirect Testing (Oralyzer)": { example: "check example.com for open redirects", description: "Test example.com for open redirect vulnerabilities", risk: "active" },
  "Origin IP Discovery (CloudFail)": { example: "find the real ip for example.com", description: "Find the origin IP behind example.com", risk: "passive" },
  "Port & Service Scan (Nmap)": { example: "scan example.com for open ports", description: "Scan example.com for open ports and services", risk: "active" },
  "Public Info Gathering (theHarvester)": { example: "find emails for example.com", description: "Gather public emails and hosts for example.com", risk: "passive" },
  "Quick TLS Check (sslscan)": { example: "do a quick tls check for example.com", description: "Run a quick TLS check on example.com", risk: "passive" },
  "robots.txt Analysis (Parsero)": { example: "check robots.txt for example.com", description: "Check robots.txt for example.com", risk: "passive" },
  "Secret & Credential Scanning (gitleaks)": { example: "scan ./repo for exposed secrets", description: "Scan an uploaded local Git repository for exposed secrets. If .git metadata is included, history is scanned; otherwise only current files are checked.", risk: "passive" },
  "Security Headers Check (shcheck)": { example: "check example.com for security headers", description: "Check security headers for example.com", risk: "passive" },
  "Server-Side Template Injection Testing (tplmap)": { example: "check example.com for ssti", description: "Test example.com for server-side template injection", risk: "intrusive" },
  "Site Crawling (katana)": { example: "crawl example.com", description: "Crawl example.com to map its pages and endpoints", risk: "active" },
  "SMB Network Enumeration (enum4linux-ng)": { example: "check example.com for smb shares", description: "Check example.com for SMB shares and info", risk: "active" },
  "SQL Injection Testing (sqlmap)": { example: "check example.com for sql injection", description: "Test example.com for SQL injection vulnerabilities", risk: "intrusive" },
  "Subdomain Discovery (Amass / subfinder)": { example: "find subdomains for example.com", description: "Enumerate subdomains for example.com", risk: "passive" },
  "Subdomain Takeover Check (subzy)": { example: "check example.com for subdomain takeover", description: "Check example.com for subdomain takeover", risk: "active" },
  "Technology Fingerprinting (whatweb)": { example: "find the technology on example.com", description: "Identify technology used by example.com", risk: "passive" },
  "Templated Vulnerability Scan (Nuclei)": { example: "check example.com for common web vulnerability", description: "Run templated vulnerability checks against example.com", risk: "active" },
  "TLS/SSL Configuration Check (testssl.sh)": { example: "check tls for example.com", description: "Audit TLS/SSL configuration for example.com", risk: "passive" },
  "Typosquatting Domain Detection (dnstwist)": { example: "find lookalike domains for example.com", description: "Find lookalike/typosquatting domains for example.com", risk: "passive" },
  "Verified Secret Scanning (TruffleHog)": { example: "deep scan https://github.com/owner/repo for secrets", description: "Scan a public Git repository URL or an uploaded repository for verified secrets. Only use repositories you own or are authorized to review.", risk: "passive" },
  "Virtual Host Discovery (gobuster)": { example: "find virtual hosts on example.com", description: "Discover virtual hosts on example.com", risk: "active" },
  "Vulnerable JS Library Detection (retire.js)": { example: "check example.com for vulnerable js library", description: "Check example.com for vulnerable JavaScript libraries", risk: "passive" },
  "WAF Detection (wafw00f)": { example: "check example.com behind a waf", description: "Check if example.com is behind a WAF", risk: "passive" },
  "Web Server Vulnerability Scan (nikto)": { example: "run a full web scan on example.com", description: "Run a full web server scan against example.com", risk: "active" },
  "Website Screenshotting (gowitness)": { example: "take a screenshot of example.com", description: "Take a screenshot of example.com", risk: "passive" },
  "WordPress Security Scan (wpscan)": { example: "check example.com for wordpress vulnerability", description: "Scan example.com for WordPress-specific issues", risk: "active" },
  "XXE Testing (XXExploiter)": { example: "check example.com for xxe", description: "Test example.com for XXE (XML External Entity) vulnerabilities", risk: "intrusive" },
  "ZAP Baseline Scan (OWASP ZAP)": { example: "run a zap baseline scan on example.com", description: "Run an OWASP ZAP baseline scan against example.com", risk: "active" },
  "API Schema Fuzz Testing (Schemathesis)": { example: "fuzz the api schema at https://example.com/openapi.json", description: "Generate test cases from an OpenAPI or Swagger schema URL. Supply the schema URL, not just the API homepage.", risk: "active" },
  "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)": { example: "check aws iam risk", description: "Audit AWS IAM policies using credentials configured on the local machine. Not available in hosted mode.", risk: "passive" },
  "Certificate Transparency Lookup (crt.sh)": { example: "check certificate transparency for example.com", description: "Look up certificate transparency logs for example.com", risk: "passive" },
  "Cloud Security Audit (Prowler)": { example: "audit my aws account", description: "Audit an AWS account using credentials configured on the local machine. Not available in hosted mode.", risk: "passive" },
  "Container Image Scanning (Trivy)": { example: "scan the container image nginx:latest", description: "Scan a container image reference such as nginx:latest for known vulnerabilities.", risk: "passive" },
  "Credential Audit (Impacket secretsdump)": { example: "dump the secrets on auditor:<password>@192.0.2.10", description: "Local-only credential audit. Requires an authorized account; never paste real passwords into the hosted terminal.", risk: "active" },
  "Dependency Vulnerability Scan (OSV-Scanner)": { example: "check my dependencies in ./project", description: "Scan dependency manifests in an uploaded project folder. Attach the project folder first.", risk: "passive" },
  "DNSSEC Check (dig)": { example: "check dnssec for example.com", description: "Check whether DNSSEC is set up for example.com", risk: "passive" },
  "Docker Host Compliance Check (Docker Bench)": { example: "check my docker host", description: "Check the local Docker host's configuration", risk: "passive" },
  "Full Active Web App Scan (OWASP ZAP)": { example: "run a full active web app scan on example.com", description: "Run OWASP ZAP Full Scan against example.com", risk: "intrusive" },
  "Domain Registration Lookup (whois)": { example: "check whois for example.com", description: "Look up registration info for example.com", risk: "passive" },
  "Domain Relationship Mapping (BloodHound collector)": { example: "map the active directory for auditor:<password>@corp.example.com", description: "Local-only Active Directory mapping. Requires an authorized domain account and a machine with the necessary network access.", risk: "active" },
  "Exposed Sensitive File Check (Snallygaster)": { example: "check exposed files on example.com", description: "Check example.com for commonly-exposed sensitive files", risk: "passive" },
  "Firebase Database Exposure Check (Firebase Scanner)": { example: "check example.com's firebase", description: "Check example.com for an exposed Firebase database", risk: "passive" },
  "Full Active Web App Scan (Wapiti)": { example: "run a full web app scan on example.com", description: "Run a full active web app vulnerability scan on example.com", risk: "intrusive" },
  "GitHub Leak Search (GitGraber)": { example: "check github for example.com", description: "Search public GitHub for leaks mentioning example.com", risk: "passive" },
  "Go Code Security Scan (gosec)": { example: "check my go code at ./project", description: "Scan Go source code in an uploaded project folder. Attach the project folder first.", risk: "passive" },
  "GraphQL Security Check (graphql-cop)": { example: "check example.com graphql", description: "Check example.com's GraphQL endpoint for issues", risk: "passive" },
  "Infrastructure-as-Code Scan (Checkov)": { example: "check my infrastructure code at ./infra", description: "Scan uploaded Terraform, Kubernetes, CloudFormation, or Docker configuration. Attach the project folder first.", risk: "passive" },
  "JavaScript Endpoint Discovery (LinkFinder)": { example: "find hidden endpoints in example.com's javascript", description: "Find hidden endpoints in example.com's JavaScript", risk: "passive" },
  "Kubernetes CIS Compliance Check (kube-bench)": { example: "check kubernetes compliance for current-context", description: "Run kube-bench against the currently configured local Kubernetes context. This is not a website scan.", risk: "passive" },
  "Kubernetes Security Scan (kube-hunter)": { example: "check example.com for kubernetes issues", description: "Scan a Kubernetes cluster reachable via example.com for security issues", risk: "active" },
  "LDAP Directory Dump (ldapdomaindump)": { example: "dump the ldap for auditor:<password>@dc.example.com", description: "Local-only LDAP directory audit. Requires an authorized directory account and must not be run from the shared hosted worker.", risk: "active" },
  "Live JavaScript Secret Scan (SecretFinder)": { example: "check example.com's javascript for secrets", description: "Check example.com's live JavaScript for leaked secrets", risk: "passive" },
  "Login Brute-Forcing (Hydra)": { example: "test example.com for weak login", description: "Test example.com's login for weak passwords", risk: "intrusive" },
  "Mail Server User Enumeration (smtp-user-enum)": { example: "check mail server users on example.com", description: "Check which usernames the mail server at example.com confirms", risk: "active" },
  "Mobile App Static Scan (mobsfscan)": { example: "check the mobile app at ./app-source", description: "Scan an uploaded Android or iOS source-code folder. This adapter does not scan compiled APK or IPA packages.", risk: "passive" },
  "Multi-Cloud Config Audit (ScoutSuite)": { example: "audit my aws config", description: "Audit AWS, Azure, or GCP credentials configured on the local machine. Not available in hosted mode.", risk: "passive" },
  "Multi-Cloud Storage Discovery (CloudBrute)": { example: "check example.com's cloud storage", description: "Check for exposed cloud storage matching example.com", risk: "active" },
  "Network Share Enumeration (CrackMapExec)": { example: "check example.com for shared network shares", description: "Enumerate network shares and domain info for example.com", risk: "active" },
  "Node.js Code Security Scan (njsscan)": { example: "check node.js code at ./project", description: "Scan Node.js source code in an uploaded project folder. Attach the project folder first.", risk: "passive" },
  "Out-of-Band Interaction Testing (interactsh)": { example: "listen for a callback", description: "Generate a one-time callback URL and listen for interactions", risk: "passive" },
  "Passive Parameter Discovery (ParamSpider)": { example: "find archived parameters for example.com", description: "Find archived parameters for example.com", risk: "passive" },
  "Password Hash Strength Check (hashcat)": { example: "check the hashes in ./hashes.txt", description: "Check an uploaded text file containing one password hash per line. Attach the hash file first.", risk: "passive" },
  "Phone Number OSINT (PhoneInfoga)": { example: "look up phone number +1-202-555-0100", description: "Paused until number-specific ownership or consent checks exist. This command is not executable yet.", risk: "passive" },
  "Public Exposure Lookup (Shodan InternetDB)": { example: "check example.com's exposure", description: "Look up example.com's public exposure via Shodan InternetDB", risk: "passive" },
  "Python Code Security Scan (Bandit)": { example: "check my python code at ./project", description: "Scan Python source code in an uploaded project folder. Attach the project folder first.", risk: "passive" },
  "Rails Code Security Scan (Brakeman)": { example: "check my ruby code at ./project", description: "Scan a Ruby on Rails project in an uploaded folder. Attach the project folder first.", risk: "passive" },
  "RDP Configuration Check (rdp-sec-check)": { example: "check rdp on example.com", description: "Check the RDP configuration on example.com", risk: "passive" },
  "Reflected Parameter Discovery (kxss)": { example: "find reflected params on example.com", description: "Find reflected parameters on example.com", risk: "active" },
  "Smart Directory Discovery (Dirhunt)": { example: "do a smart directory scan on example.com", description: "Run a smart directory search on example.com", risk: "active" },
  "SSH Configuration Check (ssh-audit)": { example: "check ssh on example.com", description: "Check the SSH configuration on example.com", risk: "passive" },
  "SSL Labs Grade (ssllabs-scan)": { example: "get the ssl grade for example.com", description: "Get the SSL Labs grade for example.com", risk: "passive" },
  "SSRF Testing (SSRFmap)": { example: "check example.com for ssrf", description: "Test example.com for server-side request forgery (SSRF)", risk: "intrusive" },
  "Static Code Security Scan (Semgrep)": { example: "check ./project for code issues", description: "Scan a local codebase in an uploaded project folder, not a website. Attach the project folder first.", risk: "passive" },
  "Subdomain Permutation Discovery (altdns)": { example: "find subdomain permutations for example.com", description: "Find subdomain permutations for example.com", risk: "passive" },
  "Ultra-Fast Port Scan (RustScan)": { example: "run an ultra-fast port scan on example.com", description: "Run an ultra-fast port scan on example.com", risk: "active" },
  "Username OSINT (Sherlock)": { example: "check the username sampleuser", description: "Check where a public username has accounts across supported platforms.", risk: "passive" },
  "VPN/IPSec Endpoint Check (ike-scan)": { example: "check example.com for a vpn", description: "Check example.com for an exposed VPN/IPSec service", risk: "passive" },
  "Web Security Grade (Mozilla Observatory)": { example: "get the security grade for example.com", description: "Get the Mozilla Observatory security grade for example.com", risk: "passive" },
  "Archived URL Collection (gau)": { example: "collect archived urls for example.com from multiple sources", description: "Collect archived URLs for example.com from multiple sources", risk: "passive" },
  "Independent Spider Crawl (GoSpider)": { example: "run a spider on example.com", description: "Crawl example.com with an independent crawler", risk: "active" },
  "DNS Toolkit Lookup (dnsx)": { example: "look up all dns records for example.com", description: "Look up DNS records for example.com", risk: "passive" },
  "WAF Bypass Assessment (WhatWaf)": { example: "test example.com for waf bypass", description: "Test whether example.com’s WAF can be bypassed", risk: "active" },
  "Prototype Pollution Check (PPMap)": { example: "check example.com for prototype pollution", description: "Check example.com for prototype pollution", risk: "active" },
  "Kerberoasting Audit (GetUserSPNs.py)": { example: "run a kerberoasting check against auditor:<password>@corp.example.com", description: "Local-only Kerberoasting audit using an account you are authorized to use. Never paste real passwords into the hosted terminal.", risk: "active" },
};

// Parser-backed English command forms, grouped by the tool whose ? button opens them.

const PAUSED_TOOL_NAMES = new Set([
  "Default Credential Scanning (Changeme)",
  "Phone Number OSINT (PhoneInfoga)",
]);
const LOCAL_ONLY_TOOL_NAMES = new Set([
  "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)",
  "Cloud Security Audit (Prowler)",
  "Credential Audit (Impacket secretsdump)",
  "Docker Host Compliance Check (Docker Bench)",
  "Domain Relationship Mapping (BloodHound collector)",
  "Kerberoasting Audit (GetUserSPNs.py)",
  "Kubernetes CIS Compliance Check (kube-bench)",
  "LDAP Directory Dump (ldapdomaindump)",
  "Multi-Cloud Config Audit (ScoutSuite)",
]);
const UPLOAD_REQUIRED_TOOL_NAMES = new Set([
  "Dependency Vulnerability Scan (OSV-Scanner)",
  "Go Code Security Scan (gosec)",
  "Infrastructure-as-Code Scan (Checkov)",
  "Mobile App Static Scan (mobsfscan)",
  "Node.js Code Security Scan (njsscan)",
  "Password Hash Strength Check (hashcat)",
  "Python Code Security Scan (Bandit)",
  "Rails Code Security Scan (Brakeman)",
  "Secret & Credential Scanning (gitleaks)",
  "Static Code Security Scan (Semgrep)",
]);

const TOOL_COMMANDS = {
  "API Endpoint Discovery (kiterunner)": [
    "find api endpoints on example.com",
    "find api routes on <target>",
    "find api routes for <target>",
    "find api endpoints on <target>",
    "find api endpoints for <target>",
    "discover api routes on <target>",
    "discover api routes for <target>",
    "discover api endpoints on <target>",
    "discover api endpoints for <target>"
  ],
  "Certificate Chain Analysis (SSLyze)": [
    "check example.com's certificate",
    "check <target>'s certificate",
    "check <target> certificate",
    "analyze <target>'s certificate",
    "analyze <target> certificate",
    "check certificate for <target>",
    "check certificate on <target>",
    "analyze certificate for <target>",
    "analyze certificate on <target>"
  ],
  "Cloud Storage Bucket Check (S3Scanner)": [
    "check a cloud storage bucket for example.com",
    "check a cloud storage bucket for <target>",
    "check a cloud storage bucket named <target>",
    "check a storage bucket for <target>",
    "check a storage bucket named <target>",
    "check cloud storage bucket for <target>",
    "check cloud storage bucket named <target>",
    "check storage bucket for <target>",
    "check storage bucket named <target>",
    "find a cloud storage bucket for <target>",
    "find a cloud storage bucket named <target>",
    "find a storage bucket for <target>",
    "find a storage bucket named <target>",
    "find cloud storage bucket for <target>",
    "find cloud storage bucket named <target>",
    "find storage bucket for <target>",
    "find storage bucket named <target>",
    "check <target> for open buckets",
    "check <target> for open bucket",
    "scan <target> for open buckets",
    "scan <target> for open bucket"
  ],
  "CMS Detection (CMSeeK)": [
    "what cms does example.com use?",
    "what cms does <target> use?",
    "what cms does <target> use",
    "which cms does <target> use?",
    "which cms does <target> use",
    "check the cms on <target>",
    "check the cms for <target>",
    "check cms on <target>",
    "check cms for <target>",
    "find the cms on <target>",
    "find the cms for <target>",
    "find cms on <target>",
    "find cms for <target>"
  ],
  "Command Injection Testing (commix)": [
    "check example.com for command injection",
    "check <target> for command injection",
    "test <target> for command injection",
    "inspect <target> for command injection",
    "look for command injection on <target>",
    "identify command injection on <target>",
    "run a command injection check on <target>",
    "check command injection on <target>"
  ],
  "CORS Misconfiguration Check (Corsy)": [
    "check example.com for cors issues",
    "check <target> for cors issues",
    "check <target> for cors misconfigurations",
    "check <target> for cors misconfiguration",
    "test <target> for cors issues",
    "test <target> for cors misconfigurations",
    "test <target> for cors misconfiguration",
    "inspect <target> for cors configuration"
  ],
  "Cross-Site Scripting Test (dalfox)": [
    "check example.com for xss",
    "check <target> for xss",
    "test <target> for xss",
    "check <target> for cross.site scripting",
    "test <target> for cross.site scripting",
    "inspect <target> for xss",
    "look for cross-site scripting on <target>",
    "run an xss check on <target>"
  ],
  "Deep OSINT Crawl (Photon)": [
    "do a deep crawl of example.com",
    "do a deep crawl of <target>",
    "do a deep crawl on <target>",
    "do deep crawl of <target>",
    "do deep crawl on <target>",
    "a deep crawl of <target>",
    "a deep crawl on <target>",
    "deep crawl of <target>",
    "deep crawl on <target>",
    "do a deep crawl of <target> to depth 4",
    "do a deep crawl of <target> using archived urls",
    "do a deep crawl of <target> and only extract urls",
    "do a deep crawl of <target> with 4 threads"
  ],
  "Deep Subdomain Discovery (amass)": [
    "do a deep subdomain scan for example.com",
    "do a deep subdomain scan for <target>",
    "do a deep subdomain scan on <target>",
    "do deep subdomain scan for <target>",
    "do deep subdomain scan on <target>",
    "a deep subdomain scan for <target>",
    "a deep subdomain scan on <target>",
    "deep subdomain scan for <target>",
    "deep subdomain scan on <target>",
    "find all subdomains for <target>",
    "do a deep subdomain scan for <target> and include data sources",
    "do a deep subdomain scan for <target> for 5 minutes"
  ],
  "Default Credential Scanning (Changeme)": [
    "test example.com for default credentials",
    "check <target> for default credentials",
    "check <target> for default passwords",
    "check <target> for default logins",
    "check <target> for default login",
    "test <target> for default credentials",
    "test <target> for default passwords",
    "test <target> for default logins",
    "test <target> for default login"
  ],
  "Directory & File Discovery (ffuf)": [
    "check example.com for hidden files",
    "find exposed services on <target>",
    "find exposed directories on <target>",
    "check for exposed services on <target>",
    "check for exposed directories on <target>",
    "look for exposed services on <target>",
    "look for exposed directories on <target>",
    "find hidden pages on <target>",
    "find hidden files on <target>",
    "find hidden folders on <target>",
    "look for hidden pages on <target>",
    "look for hidden files on <target>",
    "look for hidden folders on <target>",
    "check <target> for hidden pages",
    "check <target> for hidden files",
    "check <target> for hidden folders",
    "scan <target> for hidden pages",
    "scan <target> for hidden files",
    "scan <target> for hidden folders",
    "scan <target> for hidden files using the api wordlist",
    "scan <target> for hidden files using the admin wordlist",
    "scan <target> for hidden files using the backup wordlist",
    "scan <target> for hidden files with the web extension profile",
    "scan <target> for hidden files with the scripts extension profile",
    "scan <target> for hidden files with the backup extension profile",
    "scan <target> for hidden files at 5 requests per second"
  ],
  "DNS Reconnaissance (dnsrecon)": [
    "check dns records for example.com",
    "check dns records for <target>",
    "check dns records on <target>",
    "get dns records for <target>",
    "get dns records on <target>",
    "find dns records for <target>",
    "find dns records on <target>",
    "scan <target> dns",
    "check <target> dns",
    "check srv records for <target>",
    "find subdomains for <target> using certificate transparency",
    "check dns records for <target> using dns server 8.8.8.8",
    "check dns records for <target> over tcp",
    "check dns records for <target> with 2 threads",
    "check dns records for <target> with 3 second timeout"
  ],
  "Document Metadata Harvesting (metagoofil)": [
    "find document metadata for example.com",
    "find document metadata for <target>",
    "find document metadata on <target>",
    "check document metadata for <target>",
    "check document metadata on <target>",
    "find document metadata for <target> using pdf files",
    "find document metadata for <target> using word files",
    "find document metadata for <target> using spreadsheet files",
    "find document metadata for <target> using presentation files",
    "find document metadata for <target> with a limit of 10 documents",
    "find document metadata for <target> with a limit of 50 documents"
  ],
  "Drupal Security Scan (droopescan)": [
    "check example.com drupal",
    "check <target> drupal",
    "scan <target> drupal",
    "check <target> for drupal issues",
    "check <target> for drupal vulnerability",
    "check <target> for drupal vulnerabilities",
    "scan <target> for drupal issues",
    "scan <target> for drupal vulnerability",
    "scan <target> for drupal vulnerabilities",
    "check <target> for drupal plugins only",
    "check <target> for drupal themes only",
    "check <target> for drupal versions only",
    "check <target> for interesting drupal urls only",
    "check <target> for drupal plugins with 2 threads"
  ],
  "Email Account Discovery (holehe)": [
    "check which sites analyst@example.com is registered on",
    "check which sites <target> is registered on",
    "check which sites <target> is used on",
    "check which services <target> is registered on",
    "check which services <target> is used on",
    "check sites <target> is registered on",
    "check sites <target> is used on",
    "check services <target> is registered on",
    "check services <target> is used on",
    "find which sites <target> is registered on",
    "find which sites <target> is used on",
    "find which services <target> is registered on",
    "find which services <target> is used on",
    "find sites <target> is registered on",
    "find sites <target> is used on",
    "find services <target> is registered on",
    "find services <target> is used on",
    "check email <target>"
  ],
  "Exposed .git Folder Check (git-dumper)": [
    "check example.com for an exposed git folder",
    "check <target> for an exposed git folder",
    "check <target> for an exposed git",
    "check <target> for a exposed git folder",
    "check <target> for a exposed git",
    "check <target> for exposed git folder",
    "check <target> for exposed git",
    "scan <target> for an exposed git folder",
    "scan <target> for an exposed git",
    "scan <target> for a exposed git folder",
    "scan <target> for a exposed git",
    "scan <target> for exposed git folder",
    "scan <target> for exposed git"
  ],
  "Fast Port Scan (naabu)": [
    "do a quick port scan on example.com",
    "do a quick port scan on <target>",
    "do a quick port scan for <target>",
    "do a fast port scan on <target>",
    "do a fast port scan for <target>",
    "do quick port scan on <target>",
    "do quick port scan for <target>",
    "do fast port scan on <target>",
    "do fast port scan for <target>",
    "a quick port scan on <target>",
    "a quick port scan for <target>",
    "a fast port scan on <target>",
    "a fast port scan for <target>",
    "quick port scan on <target>",
    "quick port scan for <target>",
    "fast port scan on <target>",
    "fast port scan for <target>",
    "do a fast port scan on <target> for all ports",
    "do a fast port scan on <target> for top 1000 ports",
    "do a fast port scan on <target> ports 22,80,443",
    "do a fast port scan on <target> with service discovery",
    "do a fast port scan on <target> at 250 probes per second"
  ],
  "Hidden Parameter Discovery (arjun)": [
    "find hidden parameters on example.com",
    "find hidden parameters on <target>",
    "find hidden parameters for <target>",
    "check hidden parameters on <target>",
    "check hidden parameters for <target>",
    "scan <target> for hidden parameters",
    "check <target> for hidden parameters",
    "find hidden parameters on <target> using post",
    "find hidden parameters on <target> using json",
    "find hidden parameters on <target> using xml",
    "find hidden parameters on <target> at 2 requests per second",
    "find hidden parameters on <target> with a stable request mode",
    "find hidden parameters on <target> with passive sources",
    "find hidden parameters on <target> with a chunk size 250",
    "find hidden parameters on <target> with a 2 second delay"
  ],
  "Historical URL Discovery (waybackurls)": [
    "find old urls for example.com",
    "find old urls for <target>",
    "find old urls on <target>",
    "find historical urls for <target>",
    "find historical urls on <target>",
    "find archived urls for <target>",
    "find archived urls on <target>",
    "show old urls for <target>",
    "show old urls on <target>",
    "show historical urls for <target>",
    "show historical urls on <target>",
    "show archived urls for <target>",
    "show archived urls on <target>"
  ],
  "Joomla Security Scan (JoomScan)": [
    "check example.com for joomla vulnerability",
    "check <target> for joomla issues",
    "check <target> for joomla vulnerability",
    "check <target> for joomla vulnerabilities",
    "scan <target> for joomla issues",
    "scan <target> for joomla vulnerability",
    "scan <target> for joomla vulnerabilities",
    "check <target> joomla",
    "scan <target> joomla",
    "check <target> for joomla components",
    "check <target> for joomla with 15 second timeout"
  ],
  "JWT Security Testing (jwt_tool)": [
    "check this jwt <paste-your-jwt>",
    "check this jwt <target>",
    "check jwt <target>",
    "test this jwt <target>",
    "test jwt <target>",
    "check <target> jwt token",
    "test <target> jwt token",
    "audit jwt token <target>"
  ],
  "Live Host Probing (httpx)": [
    "check example.com alive",
    "check <target> alive?",
    "check <target> alive",
    "check <target> up?",
    "check <target> up",
    "check <target> live?",
    "check <target> live",
    "is <target> alive?",
    "is <target> alive",
    "is <target> up?",
    "is <target> up",
    "is <target> live?",
    "is <target> live",
    "check if <target> is alive?",
    "check if <target> is alive",
    "check if <target> is up?",
    "check if <target> is up",
    "check if <target> is live?",
    "check if <target> is live",
    "is <target> is alive?",
    "is <target> is alive",
    "is <target> is up?",
    "is <target> is up",
    "is <target> is live?",
    "is <target> is live",
    "probe <target>",
    "probe <target> and include content length",
    "probe <target> and include content type",
    "probe <target> and include response time",
    "probe <target> and include redirect location"
  ],
  "NoSQL Injection Testing (NoSQLMap)": [
    "check example.com for nosql injection",
    "check <target> for nosql injection",
    "test <target> for nosql injection",
    "inspect <target> for nosql injection",
    "look for nosql injection on <target>",
    "identify nosql injection issues on <target>",
    "run a nosql injection check on <target>",
    "check nosql injection on <target>"
  ],
  "Open Redirect Testing (Oralyzer)": [
    "check example.com for open redirects",
    "check <target> for open redirects",
    "check <target> for open redirect",
    "test <target> for open redirects",
    "test <target> for open redirect",
    "inspect <target> for open redirects",
    "look for open redirect issues on <target>",
    "run an open redirect check on <target>"
  ],
  "Origin IP Discovery (CloudFail)": [
    "find the real ip for example.com",
    "find the real ip for <target>",
    "find the real ip of <target>",
    "find the real ip behind <target>",
    "find the origin ip for <target>",
    "find the origin ip of <target>",
    "find the origin ip behind <target>",
    "find real ip for <target>",
    "find real ip of <target>",
    "find real ip behind <target>",
    "find origin ip for <target>",
    "find origin ip of <target>",
    "find origin ip behind <target>",
    "check the real ip for <target>",
    "check the real ip of <target>",
    "check the real ip behind <target>",
    "check the origin ip for <target>",
    "check the origin ip of <target>",
    "check the origin ip behind <target>",
    "check real ip for <target>",
    "check real ip of <target>",
    "check real ip behind <target>",
    "check origin ip for <target>",
    "check origin ip of <target>",
    "check origin ip behind <target>"
  ],
  "Port & Service Scan (Nmap)": [
    "scan example.com for open ports",
    "scan <target> for open ports",
    "check <target> for open ports",
    "what ports are open on <target>?",
    "what ports are open on <target>",
    "what ports is open on <target>?",
    "what ports is open on <target>",
    "what port are open on <target>?",
    "what port are open on <target>",
    "what port is open on <target>?",
    "what port is open on <target>",
    "which ports are open on <target>?",
    "which ports are open on <target>",
    "which ports is open on <target>?",
    "which ports is open on <target>",
    "which port are open on <target>?",
    "which port are open on <target>",
    "which port is open on <target>?",
    "which port is open on <target>",
    "check <target>'s open ports",
    "check <target>'s ports",
    "check <target> open ports",
    "check <target> ports",
    "scan <target>'s open ports",
    "scan <target>'s ports",
    "scan <target> open ports",
    "scan <target> ports",
    "what's running on <target>?",
    "what's running on <target>",
    "what is running on <target>?",
    "what is running on <target>",
    "scan <target> for all ports",
    "scan <target> for top 100 ports",
    "scan <target> ports 22,80,443",
    "scan <target> for udp ports",
    "scan <target> for open ports and service version detection",
    "scan <target> for open ports and operating system detection",
    "scan <target> for open ports with a slow scan"
  ],
  "Public Info Gathering (theHarvester)": [
    "find emails for example.com",
    "find emails for <target>",
    "find emails on <target>",
    "gather emails for <target>",
    "gather emails on <target>",
    "scan <target> for public information",
    "scan <target> for public info",
    "check <target> for public information",
    "check <target> for public info",
    "find emails for <target> using crtsh only",
    "find emails for <target> using certspotter only",
    "find emails for <target> with a limit of 100 results",
    "find emails for <target> with a limit of 250 results"
  ],
  "Quick TLS Check (sslscan)": [
    "do a quick tls check for example.com",
    "do a quick tls check for <target>",
    "do a quick tls check on <target>",
    "do a quick tls scan for <target>",
    "do a quick tls scan on <target>",
    "do quick tls check for <target>",
    "do quick tls check on <target>",
    "do quick tls scan for <target>",
    "do quick tls scan on <target>",
    "a quick tls check for <target>",
    "a quick tls check on <target>",
    "a quick tls scan for <target>",
    "a quick tls scan on <target>",
    "quick tls check for <target>",
    "quick tls check on <target>",
    "quick tls scan for <target>",
    "quick tls scan on <target>",
    "check <target> and show the full certificate chain",
    "check <target> and include rejected ciphers",
    "check <target> and show iana cipher names",
    "check <target> using ipv6",
    "check <target> and show accepted client certificate authorities",
    "check <target> and show key exchange details",
    "check <target> as an rdp service"
  ],
  "robots.txt Analysis (Parsero)": [
    "check robots.txt for example.com",
    "check robots.txt for <target>",
    "check robots.txt on <target>",
    "check robots. txt for <target>",
    "check robots. txt on <target>",
    "check robotstxt for <target>",
    "check robotstxt on <target>",
    "check robots txt for <target>",
    "check robots txt on <target>",
    "read robots.txt for <target>",
    "read robots.txt on <target>",
    "read robots. txt for <target>",
    "read robots. txt on <target>",
    "read robotstxt for <target>",
    "read robotstxt on <target>",
    "read robots txt for <target>",
    "read robots txt on <target>"
  ],
  "Secret & Credential Scanning (gitleaks)": [
    "scan ./repo for exposed secrets",
    "scan <target> for exposed secrets",
    "check <target> for exposed secrets",
    "scan <target> for leaked secrets",
    "scan <target> for leaked credentials",
    "scan <target> for leaked keys",
    "check <target> for leaked secrets",
    "check <target> for leaked credentials",
    "check <target> for leaked keys"
  ],
  "Security Headers Check (shcheck)": [
    "check example.com for security headers",
    "check <target> for security headers",
    "check <target> security headers",
    "scan <target> for security headers",
    "scan <target> security headers",
    "inspect <target> security headers",
    "review security headers on <target>",
    "audit http security headers for <target>"
  ],
  "Server-Side Template Injection Testing (tplmap)": [
    "check example.com for ssti",
    "check <target> for ssti",
    "test <target> for ssti",
    "check <target> for template injection",
    "test <target> for template injection",
    "inspect <target> for ssti",
    "look for server-side template injection on <target>",
    "run an ssti check on <target>"
  ],
  "Site Crawling (katana)": [
    "crawl example.com",
    "crawl <target>",
    "map <target>",
    "find all pages on <target>",
    "find all pages for <target>",
    "find all endpoints on <target>",
    "find all endpoints for <target>",
    "find all urls on <target>",
    "find all urls for <target>",
    "find pages on <target>",
    "find pages for <target>",
    "find endpoints on <target>",
    "find endpoints for <target>",
    "find urls on <target>",
    "find urls for <target>",
    "list all pages on <target>",
    "list all pages for <target>",
    "list all endpoints on <target>",
    "list all endpoints for <target>",
    "list all urls on <target>",
    "list all urls for <target>",
    "list pages on <target>",
    "list pages for <target>",
    "list endpoints on <target>",
    "list endpoints for <target>",
    "list urls on <target>",
    "list urls for <target>",
    "show all pages on <target>",
    "show all pages for <target>",
    "show all endpoints on <target>",
    "show all endpoints for <target>",
    "show all urls on <target>",
    "show all urls for <target>",
    "show pages on <target>",
    "show pages for <target>",
    "show endpoints on <target>",
    "show endpoints for <target>",
    "show urls on <target>",
    "show urls for <target>",
    "crawl <target> to depth 4",
    "crawl <target> and include javascript endpoints",
    "crawl <target> and include robots.txt"
  ],
  "SMB Network Enumeration (enum4linux-ng)": [
    "check example.com for smb shares",
    "check <target> for smb information",
    "check <target> for smb info",
    "check <target> for smb shares",
    "check <target> for smb share",
    "scan <target> for smb information",
    "scan <target> for smb info",
    "scan <target> for smb shares",
    "scan <target> for smb share"
  ],
  "SQL Injection Testing (sqlmap)": [
    "check example.com for sql injection",
    "check <target> for sql injection",
    "test <target> for sql injection",
    "investigate <target> for sql injection",
    "can <target> be sql injected?",
    "can <target> be sql injected",
    "is <target> be sql injected?",
    "is <target> be sql injected"
  ],
  "Subdomain Discovery (Amass / subfinder)": [
    "find subdomains for example.com",
    "find subdomains for <target>",
    "find subdomains on <target>",
    "find subdomains of <target>",
    "find subdomain for <target>",
    "find subdomain on <target>",
    "find subdomain of <target>",
    "enumerate subdomains for <target>",
    "enumerate subdomains on <target>",
    "enumerate subdomains of <target>",
    "enumerate subdomain for <target>",
    "enumerate subdomain on <target>",
    "enumerate subdomain of <target>",
    "discover subdomains for <target>",
    "discover subdomains on <target>",
    "discover subdomains of <target>",
    "discover subdomain for <target>",
    "discover subdomain on <target>",
    "discover subdomain of <target>",
    "list subdomains for <target>",
    "list subdomains on <target>",
    "list subdomains of <target>",
    "list subdomain for <target>",
    "list subdomain on <target>",
    "list subdomain of <target>",
    "what subdomains does <target> have?",
    "what subdomains does <target> have",
    "what subdomain does <target> have?",
    "what subdomain does <target> have",
    "show me <target>'s subdomains",
    "show me <target>'s subdomain",
    "show me <target> subdomains",
    "show me <target> subdomain",
    "show <target>'s subdomains",
    "show <target>'s subdomain",
    "show <target> subdomains",
    "show <target> subdomain",
    "get me <target>'s subdomains",
    "get me <target>'s subdomain",
    "get me <target> subdomains",
    "get me <target> subdomain",
    "get <target>'s subdomains",
    "get <target>'s subdomain",
    "get <target> subdomains",
    "get <target> subdomain",
    "check <target> for subdomains",
    "check <target> for subdomain",
    "scan <target> for subdomains",
    "scan <target> for subdomain",
    "find subdomains for <target> recursively",
    "find subdomains for <target> using all passive sources"
  ],
  "Subdomain Takeover Check (subzy)": [
    "check example.com for subdomain takeover",
    "check <target> for subdomain takeover",
    "test <target> for subdomain takeover",
    "inspect <target> for subdomain takeover",
    "look for subdomain takeover on <target>",
    "identify takeover risk on <target>",
    "check takeover risk for <target>",
    "run a subdomain takeover check on <target>"
  ],
  "Technology Fingerprinting (whatweb)": [
    "find the technology on example.com",
    "find the technology on <target>",
    "find the technology for <target>",
    "find the technology behind <target>",
    "find technology on <target>",
    "find technology for <target>",
    "find technology behind <target>",
    "check the technology on <target>",
    "check the technology for <target>",
    "check the technology behind <target>",
    "check technology on <target>",
    "check technology for <target>",
    "check technology behind <target>",
    "show the technology on <target>",
    "show the technology for <target>",
    "show the technology behind <target>",
    "show technology on <target>",
    "show technology for <target>",
    "show technology behind <target>",
    "what is <target> built with?",
    "what is <target> built with",
    "scan <target> for technology",
    "check <target> for technology",
    "identify technology on <target> using a low-impact request"
  ],
  "Templated Vulnerability Scan (Nuclei)": [
    "check example.com for common web vulnerability",
    "check <target> for common web vulnerability",
    "check <target> for common web vulnerabilities",
    "check <target> for common vulnerability",
    "check <target> for common vulnerabilities",
    "check <target> for web vulnerability",
    "check <target> for web vulnerabilities",
    "check <target> for vulnerability",
    "check <target> for vulnerabilities",
    "scan <target> for common web vulnerability",
    "scan <target> for common web vulnerabilities",
    "scan <target> for common vulnerability",
    "scan <target> for common vulnerabilities",
    "scan <target> for web vulnerability",
    "scan <target> for web vulnerabilities",
    "scan <target> for vulnerability",
    "scan <target> for vulnerabilities",
    "test <target> for common web vulnerability",
    "test <target> for common web vulnerabilities",
    "test <target> for common vulnerability",
    "test <target> for common vulnerabilities",
    "test <target> for web vulnerability",
    "test <target> for web vulnerabilities",
    "test <target> for vulnerability",
    "test <target> for vulnerabilities",
    "is <target> vulnerable?",
    "is <target> vulnerable",
    "run a vulnerability scan on <target>",
    "run a vulnerability scan against <target>",
    "run a vulnerability check on <target>",
    "run a vulnerability check against <target>",
    "do a vulnerability scan on <target>",
    "do a vulnerability scan against <target>",
    "do a vulnerability check on <target>",
    "do a vulnerability check against <target>",
    "check <target> for high severity vulnerabilities",
    "check <target> for critical severity vulnerabilities",
    "check <target> for cve vulnerabilities",
    "check <target> for misconfiguration templates",
    "check <target> for exposure templates"
  ],
  "TLS/SSL Configuration Check (testssl.sh)": [
    "check tls for example.com",
    "check tls for <target>",
    "check tls on <target>",
    "test tls for <target>",
    "test tls on <target>",
    "scan tls for <target>",
    "scan tls on <target>",
    "check ssl for <target>",
    "check ssl on <target>",
    "test ssl for <target>",
    "test ssl on <target>",
    "scan ssl for <target>",
    "scan ssl on <target>",
    "check <target> for tls issues",
    "scan <target> for tls issues",
    "check <target>'s tls config",
    "check <target>'s tls configuration",
    "check <target>'s tls security",
    "check <target> tls config",
    "check <target> tls configuration",
    "check <target> tls security",
    "test <target>'s tls config",
    "test <target>'s tls configuration",
    "test <target>'s tls security",
    "test <target> tls config",
    "test <target> tls configuration",
    "test <target> tls security",
    "check <target>'s ssl",
    "check <target> ssl",
    "test <target>'s ssl",
    "test <target> ssl",
    "how secure is <target>'s https?",
    "how secure is <target>'s https",
    "how secure is <target> https?",
    "how secure is <target> https",
    "check tls for <target> and protocols",
    "check tls for <target> and cipher suites",
    "check tls for <target> and forward secrecy",
    "check tls for <target> and server preference",
    "check tls for <target> and server defaults",
    "check tls for <target> and security headers"
  ],
  "Typosquatting Domain Detection (dnstwist)": [
    "find lookalike domains for example.com",
    "find for lookalike domains for <target>",
    "find for lookalike domains of <target>",
    "find for typosquatting domains for <target>",
    "find for typosquatting domains of <target>",
    "find for typosquat domains for <target>",
    "find for typosquat domains of <target>",
    "find lookalike domains for <target>",
    "find lookalike domains of <target>",
    "find typosquatting domains for <target>",
    "find typosquatting domains of <target>",
    "find typosquat domains for <target>",
    "find typosquat domains of <target>",
    "check for lookalike domains for <target>",
    "check for lookalike domains of <target>",
    "check for typosquatting domains for <target>",
    "check for typosquatting domains of <target>",
    "check for typosquat domains for <target>",
    "check for typosquat domains of <target>",
    "check lookalike domains for <target>",
    "check lookalike domains of <target>",
    "check typosquatting domains for <target>",
    "check typosquatting domains of <target>",
    "check typosquat domains for <target>",
    "check typosquat domains of <target>",
    "find lookalike domains for <target> with whois details"
  ],
  "Verified Secret Scanning (TruffleHog)": [
    "deep scan https://github.com/owner/repo for secrets",
    "deep scan <target> for secrets",
    "verify scan <target> for secrets",
    "inspect repository <target> for secrets",
    "find verified secrets in <target>",
    "check <target> repository for exposed credentials",
    "run verified secret scanning on <target>",
    "look for leaked secrets in repository <target>"
  ],
  "Virtual Host Discovery (gobuster)": [
    "find virtual hosts on example.com",
    "find virtual hosts on <target>",
    "find virtual hosts for <target>",
    "find vhosts on <target>",
    "find vhosts for <target>",
    "check virtual hosts on <target>",
    "check virtual hosts for <target>",
    "check vhosts on <target>",
    "check vhosts for <target>"
  ],
  "Vulnerable JS Library Detection (retire.js)": [
    "check example.com for vulnerable js library",
    "check <target> for vulnerable js library",
    "check <target> for vulnerable js libraries",
    "check <target> for vulnerable javascript library",
    "check <target> for vulnerable javascript libraries",
    "scan <target> for vulnerable js library",
    "scan <target> for vulnerable js libraries",
    "scan <target> for vulnerable javascript library",
    "scan <target> for vulnerable javascript libraries",
    "check <target> for vulnerable JavaScript libraries",
    "check <target> for vulnerable JavaScript libraries and generate an SBOM"
  ],
  "WAF Detection (wafw00f)": [
    "check example.com behind a waf",
    "check <target> behind a waf?",
    "check <target> behind a waf",
    "check <target> for a waf?",
    "check <target> for a waf",
    "is <target> behind a waf?",
    "is <target> behind a waf",
    "is <target> for a waf?",
    "is <target> for a waf",
    "check if <target> is behind a waf?",
    "check if <target> is behind a waf",
    "check if <target> behind a waf?",
    "check if <target> behind a waf",
    "is <target> is behind a waf?",
    "is <target> is behind a waf",
    "detect waf for <target>",
    "detect waf on <target>",
    "find waf for <target>",
    "find waf on <target>",
    "detect all WAFs for <target>"
  ],
  "Web Server Vulnerability Scan (nikto)": [
    "run a full web scan on example.com",
    "run a full web scan on <target>",
    "run a full web scan against <target>",
    "do a full web scan on <target>",
    "do a full web scan against <target>",
    "check <target> web server",
    "scan <target> web server",
    "run a nikto scan on <target> using safe baseline checks",
    "check <target> for nikto misconfiguration only",
    "check <target> for nikto interesting files only",
    "check <target> for nikto information disclosure only",
    "check <target> for nikto software identification only"
  ],
  "Website Screenshotting (gowitness)": [
    "take a screenshot of example.com",
    "take a screenshot of <target>",
    "take a screenshot <target>",
    "screenshot of <target>",
    "screenshot <target>",
    "take a full-page screenshot of <target>",
    "take a PNG screenshot of <target>"
  ],
  "WordPress Security Scan (wpscan)": [
    "check example.com for wordpress vulnerability",
    "check <target> for wordpress issues",
    "check <target> for wordpress vulnerability",
    "check <target> for wordpress vulnerabilities",
    "scan <target> for wordpress issues",
    "scan <target> for wordpress vulnerability",
    "scan <target> for wordpress vulnerabilities",
    "check <target> wordpress",
    "scan <target> wordpress",
    "check <target> for vulnerable wordpress plugins",
    "check <target> for all wordpress plugins using passive detection",
    "check <target> for all wordpress plugins using mixed detection",
    "check <target> for vulnerable wordpress themes",
    "check <target> for all wordpress themes",
    "find <target> for wordpress config backups",
    "find <target> for wordpress database exports",
    "find <target> for wordpress backup folders"
  ],
  "XXE Testing (XXExploiter)": [
    "check example.com for xxe",
    "check <target> for xxe",
    "test <target> for xxe",
    "inspect <target> for xxe",
    "look for xml external entity issues on <target>",
    "identify xxe issues on <target>",
    "run an xxe check on <target>",
    "check xml external entity issues on <target>"
  ],
  "ZAP Baseline Scan (OWASP ZAP)": [
    "run a zap baseline scan on example.com",
    "run a zap baseline scan on <target>",
    "run a zap baseline scan against <target>",
    "run a zap scan on <target>",
    "run a zap scan against <target>",
    "do a zap baseline scan on <target>",
    "do a zap baseline scan against <target>",
    "do a zap scan on <target>",
    "do a zap scan against <target>"
  ],
  "API Schema Fuzz Testing (Schemathesis)": [
    "fuzz the api schema at https://example.com/openapi.json",
    "fuzz the api schema at <target>",
    "fuzz the api schema for <target>",
    "fuzz api schema at <target>",
    "fuzz api schema for <target>",
    "test the api schema at <target>",
    "test the api schema for <target>",
    "test api schema at <target>",
    "test api schema for <target>"
  ],
  "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)": [
    "check aws iam risk",
    "check my aws iam risk",
    "audit my aws iam risk",
    "audit aws iam risk",
    "review aws iam risk",
    "assess aws iam permissions",
    "find aws iam privilege escalation risks",
    "audit aws iam for privilege escalation"
  ],
  "Certificate Transparency Lookup (crt.sh)": [
    "check certificate transparency for example.com",
    "check certificate transparency for <target>",
    "check certificate history for <target>",
    "find certificate transparency for <target>",
    "find certificate history for <target>",
    "look up certificate transparency entries for <target>",
    "search certificate logs for <target>",
    "find certificates issued for <target>"
  ],
  "Cloud Security Audit (Prowler)": [
    "audit my aws account",
    "audit my aws setup",
    "audit my cloud account",
    "audit my cloud setup",
    "audit aws account",
    "audit aws setup",
    "audit cloud account",
    "audit cloud setup",
    "check my aws account",
    "check my aws setup",
    "check my cloud account",
    "check my cloud setup",
    "check aws account",
    "check aws setup",
    "check cloud account",
    "check cloud setup"
  ],
  "Container Image Scanning (Trivy)": [
    "scan the container image nginx:latest",
    "check <target> image for vulnerabilities (container)",
    "check <target> for vulnerabilities (container)",
    "scan <target> image for vulnerabilities (container)",
    "scan <target> for vulnerabilities (container)",
    "scan the container image <target>",
    "scan container image <target>",
    "scan the container image <target> for misconfigurations",
    "scan the container image <target> for secrets",
    "scan the container image <target> for licenses",
    "scan the container image <target> for misconfigurations and secrets"
  ],
  "Credential Audit (Impacket secretsdump)": [
    "dump the secrets on auditor:<password>@192.0.2.10",
    "dump the saved secrets on <target>",
    "dump the saved secrets at <target>",
    "dump the secrets on <target>",
    "dump the secrets at <target>",
    "dump saved secrets on <target>",
    "dump saved secrets at <target>",
    "dump secrets on <target>",
    "dump secrets at <target>",
    "check the saved secrets on <target>",
    "check the saved secrets at <target>",
    "check the secrets on <target>",
    "check the secrets at <target>",
    "check saved secrets on <target>",
    "check saved secrets at <target>",
    "check secrets on <target>",
    "check secrets at <target>"
  ],
  "Dependency Vulnerability Scan (OSV-Scanner)": [
    "check my dependencies in ./project",
    "check my dependencies at <target>",
    "check my dependencies in <target>",
    "check dependencies at <target>",
    "check dependencies in <target>",
    "scan my dependencies at <target>",
    "scan my dependencies in <target>",
    "scan dependencies at <target>",
    "scan dependencies in <target>",
    "scan dependencies using lockfile at <target>"
  ],
  "DNSSEC Check (dig)": [
    "check dnssec for example.com",
    "check dnssec for <target>",
    "verify dnssec for <target>",
    "verify dnssec records for <target>",
    "inspect dnssec configuration for <target>",
    "check dns security extensions on <target>",
    "audit dnssec for <target>",
    "look up dnssec status for <target>"
  ],
  "Docker Host Compliance Check (Docker Bench)": [
    "check my docker host",
    "check my docker daemon",
    "check docker host",
    "check docker daemon",
    "audit my docker host",
    "audit my docker daemon",
    "audit docker host",
    "audit docker daemon"
  ],
  "Full Active Web App Scan (OWASP ZAP)": [
    "run a full active web app scan on example.com",
    "do a dom aware scan on <target>",
    "do a dom-aware scan on <target>",
    "do a javascript aware scan on <target>",
    "do a javascript-aware scan on <target>",
    "do a full active web app scan on <target>",
    "run a dom aware scan on <target>",
    "run a dom-aware scan on <target>",
    "run a javascript aware scan on <target>",
    "run a javascript-aware scan on <target>",
    "run a full active web app scan on <target>"
  ],
  "Domain Registration Lookup (whois)": [
    "check whois for example.com",
    "check whois for <target>",
    "check whois on <target>",
    "look up whois for <target>",
    "look up whois on <target>",
    "look up registration information for <target>",
    "find domain owner details for <target>",
    "retrieve whois registration data for <target>"
  ],
  "Domain Relationship Mapping (BloodHound collector)": [
    "map the active directory for auditor:<password>@corp.example.com",
    "map the domain for <target>",
    "map the domain at <target>",
    "map the ad for <target>",
    "map the ad at <target>",
    "map the active directory for <target>",
    "map the active directory at <target>",
    "map domain for <target>",
    "map domain at <target>",
    "map ad for <target>",
    "map ad at <target>",
    "map active directory for <target>",
    "map active directory at <target>"
  ],
  "Exposed Sensitive File Check (Snallygaster)": [
    "check exposed files on example.com",
    "check exposed files on <target>",
    "check exposed files at <target>",
    "check exposed files for <target>",
    "find exposed files on <target>",
    "find exposed files at <target>",
    "find exposed files for <target>",
    "inspect <target> for exposed sensitive files"
  ],
  "Firebase Database Exposure Check (Firebase Scanner)": [
    "check example.com's firebase",
    "check <target>'s firebase",
    "check <target> firebase",
    "find <target>'s firebase",
    "find <target> firebase",
    "inspect firebase exposure for <target>",
    "check <target> for exposed firebase data",
    "look for public firebase databases for <target>"
  ],
  "Full Active Web App Scan (Wapiti)": [
    "run a full web app scan on example.com",
    "do a full webapp scan on <target>",
    "do a full web app scan on <target>",
    "do a deep webapp scan on <target>",
    "do a deep web app scan on <target>",
    "run a full webapp scan on <target>",
    "run a full web app scan on <target>",
    "run a deep webapp scan on <target>",
    "run a deep web app scan on <target>"
  ],
  "GitHub Leak Search (GitGraber)": [
    "check github for example.com",
    "check github for <target>",
    "search github for <target>",
    "look for <target> on github for exposed secrets",
    "search public github for leaks related to <target>",
    "find public github secrets for <target>",
    "check github repositories for <target> leaks",
    "search github code for exposed data about <target>"
  ],
  "Go Code Security Scan (gosec)": [
    "check my go code at ./project",
    "check my go code at <target>",
    "check my go code in <target>",
    "check go code at <target>",
    "check go code in <target>",
    "scan my go code at <target>",
    "scan my go code in <target>",
    "scan go code at <target>",
    "scan go code in <target>",
    "check my go code at <target> and show high severity findings",
    "check my go code at <target> and show high confidence findings",
    "check my go code at <target> and include tests",
    "check my go code at <target> and exclude generated code"
  ],
  "GraphQL Security Check (graphql-cop)": [
    "check example.com graphql",
    "check <target> graphql",
    "test <target> graphql",
    "check <target> for graphql issues",
    "test <target> for graphql issues",
    "inspect <target> graphql",
    "review graphql security on <target>",
    "run a graphql security check on <target>"
  ],
  "Infrastructure-as-Code Scan (Checkov)": [
    "check my infrastructure code at ./infra",
    "check my infrastructure code at <target>",
    "check my infrastructure code in <target>",
    "check my iac at <target>",
    "check my iac in <target>",
    "check my terraform at <target>",
    "check my terraform in <target>",
    "check infrastructure code at <target>",
    "check infrastructure code in <target>",
    "check iac at <target>",
    "check iac in <target>",
    "check terraform at <target>",
    "check terraform in <target>",
    "scan my infrastructure code at <target>",
    "scan my infrastructure code in <target>",
    "scan my iac at <target>",
    "scan my iac in <target>",
    "scan my terraform at <target>",
    "scan my terraform in <target>",
    "scan infrastructure code at <target>",
    "scan infrastructure code in <target>",
    "scan iac at <target>",
    "scan iac in <target>",
    "scan terraform at <target>",
    "scan terraform in <target>",
    "check my kubernetes at <target>",
    "check my dockerfile at <target>",
    "check my cloudformation at <target>",
    "check my helm at <target>",
    "check my serverless at <target>",
    "check my openapi at <target>"
  ],
  "JavaScript Endpoint Discovery (LinkFinder)": [
    "find hidden endpoints in example.com's javascript",
    "find hidden endpoints in <target>'s javascript",
    "find hidden endpoints in <target> javascript",
    "find hidden endpoint in <target>'s javascript",
    "find hidden endpoint in <target> javascript",
    "find endpoints in <target>'s javascript",
    "find endpoints in <target> javascript",
    "find endpoint in <target>'s javascript",
    "find endpoint in <target> javascript",
    "check hidden endpoints in <target>'s javascript",
    "check hidden endpoints in <target> javascript",
    "check hidden endpoint in <target>'s javascript",
    "check hidden endpoint in <target> javascript",
    "check endpoints in <target>'s javascript",
    "check endpoints in <target> javascript",
    "check endpoint in <target>'s javascript",
    "check endpoint in <target> javascript"
  ],
  "Kubernetes CIS Compliance Check (kube-bench)": [
    "check kubernetes compliance for current-context",
    "check my kubernetes compliance for <target>",
    "check kubernetes compliance for <target>",
    "audit my kubernetes compliance for <target>",
    "audit kubernetes compliance for <target>",
    "review kubernetes cis compliance for <target>",
    "assess cis benchmark compliance for kubernetes <target>",
    "run a kubernetes compliance audit for <target>"
  ],
  "Kubernetes Security Scan (kube-hunter)": [
    "check example.com for kubernetes issues",
    "check <target> for kubernetes issues",
    "scan <target> for kubernetes issues",
    "inspect <target> for kubernetes issues",
    "check kubernetes exposure on <target>",
    "look for exposed kubernetes services on <target>",
    "run a kubernetes security check on <target>",
    "identify kubernetes security issues on <target>"
  ],
  "LDAP Directory Dump (ldapdomaindump)": [
    "dump the ldap for auditor:<password>@dc.example.com",
    "dump the ldap for <target>",
    "dump the ldap at <target>",
    "dump the directory for <target>",
    "dump the directory at <target>",
    "dump ldap for <target>",
    "dump ldap at <target>",
    "dump directory for <target>",
    "dump directory at <target>"
  ],
  "Live JavaScript Secret Scan (SecretFinder)": [
    "check example.com's javascript for secrets",
    "find <target>'s javascript for secrets",
    "find <target> javascript for secrets",
    "check <target>'s javascript for secrets",
    "check <target> javascript for secrets",
    "inspect javascript on <target> for secrets",
    "look for exposed secrets in <target> javascript",
    "scan javascript files on <target> for secrets"
  ],
  "Login Brute-Forcing (Hydra)": [
    "test example.com for weak login",
    "check <target> for weak login",
    "check <target> for weak passwords",
    "check <target> for weak password",
    "test <target> for weak login",
    "test <target> for weak passwords",
    "test <target> for weak password",
    "audit login strength on <target>"
  ],
  "Mail Server User Enumeration (smtp-user-enum)": [
    "check mail server users on example.com",
    "check mail server users on <target>",
    "check mail server users at <target>",
    "check mail server users for <target>",
    "check mail server user on <target>",
    "check mail server user at <target>",
    "check mail server user for <target>",
    "check users on <target>",
    "check users at <target>",
    "check users for <target>",
    "check user on <target>",
    "check user at <target>",
    "check user for <target>",
    "enumerate mail server users on <target>",
    "enumerate mail server users at <target>",
    "enumerate mail server users for <target>",
    "enumerate mail server user on <target>",
    "enumerate mail server user at <target>",
    "enumerate mail server user for <target>",
    "enumerate users on <target>",
    "enumerate users at <target>",
    "enumerate users for <target>",
    "enumerate user on <target>",
    "enumerate user at <target>",
    "enumerate user for <target>"
  ],
  "Mobile App Static Scan (mobsfscan)": [
    "check the mobile app at ./app.apk",
    "check the mobile app at <target>",
    "check the mobile app in <target>",
    "check the app at <target>",
    "check the app in <target>",
    "check mobile app at <target>",
    "check mobile app in <target>",
    "check app at <target>",
    "check app in <target>",
    "scan the mobile app at <target>",
    "scan the mobile app in <target>",
    "scan the app at <target>",
    "scan the app in <target>",
    "scan mobile app at <target>",
    "scan mobile app in <target>",
    "scan app at <target>",
    "scan app in <target>"
  ],
  "Multi-Cloud Config Audit (ScoutSuite)": [
    "audit my aws config",
    "audit my aws configuration",
    "audit my azure config",
    "audit my azure configuration",
    "audit my gcp config",
    "audit my gcp configuration",
    "audit aws config",
    "audit aws configuration",
    "audit azure config",
    "audit azure configuration",
    "audit gcp config",
    "audit gcp configuration",
    "check my aws config",
    "check my aws configuration",
    "check my azure config",
    "check my azure configuration",
    "check my gcp config",
    "check my gcp configuration",
    "check aws config",
    "check aws configuration",
    "check azure config",
    "check azure configuration",
    "check gcp config",
    "check gcp configuration"
  ],
  "Multi-Cloud Storage Discovery (CloudBrute)": [
    "check example.com's cloud storage",
    "find <target>'s cloud storage",
    "find <target> cloud storage",
    "check <target>'s cloud storage",
    "check <target> cloud storage",
    "find cloud storage for <target>",
    "find cloud apps for <target>",
    "find AWS cloud storage for <target>",
    "find GCP cloud storage for <target>",
    "find Azure cloud storage for <target>",
    "find DigitalOcean cloud storage for <target>"
  ],
  "Network Share Enumeration (CrackMapExec)": [
    "check example.com for shared network shares",
    "check <target> for shared network shares",
    "check <target> for network shares",
    "scan <target> for shared network shares",
    "scan <target> for network shares",
    "check <target> for ad issues",
    "scan <target> for ad issues",
    "inspect <target> for network shares"
  ],
  "Node.js Code Security Scan (njsscan)": [
    "check node.js code at ./project",
    "check my node.js code at <target>",
    "check my node.js code in <target>",
    "check my nodejs code at <target>",
    "check my nodejs code in <target>",
    "check my node code at <target>",
    "check my node code in <target>",
    "check node.js code at <target>",
    "check node.js code in <target>",
    "check nodejs code at <target>",
    "check nodejs code in <target>",
    "check node code at <target>",
    "check node code in <target>",
    "scan my node.js code at <target>",
    "scan my node.js code in <target>",
    "scan my nodejs code at <target>",
    "scan my nodejs code in <target>",
    "scan my node code at <target>",
    "scan my node code in <target>",
    "scan node.js code at <target>",
    "scan node.js code in <target>",
    "scan nodejs code at <target>",
    "scan nodejs code in <target>",
    "scan node code at <target>",
    "scan node code in <target>"
  ],
  "Out-of-Band Interaction Testing (interactsh)": [
    "listen for a callback",
    "get an oob url",
    "get an callback url",
    "get a oob url",
    "get a callback url",
    "get oob url",
    "get callback url",
    "generate an oob url",
    "generate an callback url",
    "generate a oob url",
    "generate a callback url",
    "generate oob url",
    "generate callback url",
    "listen for callback"
  ],
  "Passive Parameter Discovery (ParamSpider)": [
    "find archived parameters for example.com",
    "find archived parameters for <target>",
    "find archived parameter for <target>",
    "check archived parameters for <target>",
    "check archived parameter for <target>",
    "discover archived url parameters for <target>",
    "find historical parameters for <target>",
    "search archived urls for parameters on <target>"
  ],
  "Password Hash Strength Check (hashcat)": [
    "check the hashes in ./hashes.txt",
    "check the passwords in <target>",
    "check the passwords at <target>",
    "check the password in <target>",
    "check the password at <target>",
    "check the hashes in <target>",
    "check the hashes at <target>",
    "check the hashs in <target>",
    "check the hashs at <target>",
    "check passwords in <target>",
    "check passwords at <target>",
    "check password in <target>",
    "check password at <target>",
    "check hashes in <target>",
    "check hashes at <target>",
    "check hashs in <target>",
    "check hashs at <target>",
    "crack the passwords in <target>",
    "crack the passwords at <target>",
    "crack the password in <target>",
    "crack the password at <target>",
    "crack the hashes in <target>",
    "crack the hashes at <target>",
    "crack the hashs in <target>",
    "crack the hashs at <target>",
    "crack passwords in <target>",
    "crack passwords at <target>",
    "crack password in <target>",
    "crack password at <target>",
    "crack hashes in <target>",
    "crack hashes at <target>",
    "crack hashs in <target>",
    "crack hashs at <target>"
  ],
  "Phone Number OSINT (PhoneInfoga)": [
    "look up phone number +1-202-555-0100",
    "check the phone number <target>",
    "check phone number <target>",
    "look up the phone number <target>",
    "look up phone number <target>",
    "look up public information for phone number <target>",
    "search public sources for phone number <target>",
    "check phone number details for <target>"
  ],
  "Public Exposure Lookup (Shodan InternetDB)": [
    "check example.com's exposure",
    "check <target>'s internet exposure",
    "check <target>'s exposure",
    "check <target> internet exposure",
    "check <target> exposure",
    "look up <target>'s internet exposure",
    "look up <target>'s exposure",
    "look up <target> internet exposure",
    "look up <target> exposure"
  ],
  "Python Code Security Scan (Bandit)": [
    "check my python code at ./project",
    "check my python code at <target>",
    "check my python code in <target>",
    "check python code at <target>",
    "check python code in <target>",
    "scan my python code at <target>",
    "scan my python code in <target>",
    "scan python code at <target>",
    "scan python code in <target>",
    "scan python code at <target> and show high severity findings",
    "scan python code at <target> and show high confidence findings"
  ],
  "Rails Code Security Scan (Brakeman)": [
    "check my ruby code at ./project",
    "check my ruby code at <target>",
    "check my ruby code in <target>",
    "check my rails code at <target>",
    "check my rails code in <target>",
    "check ruby code at <target>",
    "check ruby code in <target>",
    "check rails code at <target>",
    "check rails code in <target>",
    "scan my ruby code at <target>",
    "scan my ruby code in <target>",
    "scan my rails code at <target>",
    "scan my rails code in <target>",
    "scan ruby code at <target>",
    "scan ruby code in <target>",
    "scan rails code at <target>",
    "scan rails code in <target>",
    "check my ruby code at <target> and show high confidence findings",
    "check my ruby code at <target> and show medium confidence findings"
  ],
  "RDP Configuration Check (rdp-sec-check)": [
    "check rdp on example.com",
    "check rdp on <target>",
    "check rdp for <target>",
    "audit rdp on <target>",
    "audit rdp for <target>",
    "inspect rdp security on <target>",
    "review remote desktop configuration for <target>",
    "check remote desktop security on <target>"
  ],
  "Reflected Parameter Discovery (kxss)": [
    "find reflected params on example.com",
    "find reflected params on <target>",
    "find reflected params at <target>",
    "find reflected params for <target>",
    "find reflected param on <target>",
    "find reflected param at <target>",
    "find reflected param for <target>",
    "check reflected params on <target>",
    "check reflected params at <target>",
    "check reflected params for <target>",
    "check reflected param on <target>",
    "check reflected param at <target>",
    "check reflected param for <target>"
  ],
  "Smart Directory Discovery (Dirhunt)": [
    "do a smart directory scan on example.com",
    "do a smart directory scan on <target>",
    "do a smart directory search on <target>",
    "run a smart directory scan on <target>",
    "run a smart directory search on <target>",
    "do a smart directory search on <target> to depth 4",
    "do a smart directory search on <target> with page limit 100",
    "do a smart directory search on <target> with 2 second delay",
    "do a smart directory search on <target> without following subdomains"
  ],
  "SSH Configuration Check (ssh-audit)": [
    "check ssh on example.com",
    "check ssh on <target>",
    "check ssh for <target>",
    "audit ssh on <target>",
    "audit ssh for <target>",
    "audit ssh on <target> with warnings only",
    "audit ssh on <target> with failures only",
    "audit ssh on port 2222 for <target>"
  ],
  "SSL Labs Grade (ssllabs-scan)": [
    "get the ssl grade for example.com",
    "get the ssl grade for <target>",
    "get ssl grade for <target>",
    "check the ssl grade for <target>",
    "check ssl grade for <target>",
    "look up ssl labs rating for <target>",
    "retrieve the ssl labs grade for <target>",
    "check tls grade for <target>"
  ],
  "SSRF Testing (SSRFmap)": [
    "check example.com for ssrf",
    "check <target> for ssrf",
    "test <target> for ssrf",
    "inspect <target> for ssrf",
    "look for server-side request forgery on <target>",
    "identify ssrf issues on <target>",
    "run an ssrf check on <target>",
    "check server-side request forgery on <target>"
  ],
  "Static Code Security Scan (Semgrep)": [
    "check ./project for code issues",
    "check <target> for code issues",
    "scan <target> for code issues",
    "scan my code at <target>",
    "scan my code in <target>",
    "scan code at <target>",
    "scan code in <target>",
    "scan my code at <target> with security audit rules",
    "scan my code at <target> with owasp top ten rules",
    "scan my code at <target> with secrets rules",
    "scan my code at <target> with default rules"
  ],
  "Subdomain Permutation Discovery (altdns)": [
    "find subdomain permutations for example.com",
    "find subdomain permutations for <target>",
    "find subdomain permutation for <target>",
    "check subdomain permutations for <target>",
    "check subdomain permutation for <target>",
    "generate subdomain permutations for <target> without resolving them"
  ],
  "Ultra-Fast Port Scan (RustScan)": [
    "run an ultra-fast port scan on example.com",
    "do an ultra-fast port scan on <target>",
    "run an ultra-fast port scan on <target>",
    "do an ultra fast port scan on <target>",
    "run an ultra fast port scan on <target>",
    "run an ultra-fast port scan on <target> for ports 22,80,443",
    "run an ultra-fast port scan on <target> for port range 8000-9000",
    "run an ultra-fast port scan on <target> using 250 port batches",
    "run an ultra-fast port scan on <target> and only list open ports"
  ],
  "Username OSINT (Sherlock)": [
    "check the username sampleuser",
    "check the username <target>",
    "check username <target>",
    "find the username <target>",
    "find username <target>",
    "look up accounts for username <target>",
    "search public sites for username <target>",
    "find public profiles for username <target>"
  ],
  "VPN/IPSec Endpoint Check (ike-scan)": [
    "check example.com for a vpn",
    "check <target> for a vpn",
    "check <target> for vpn",
    "scan <target> for a vpn",
    "scan <target> for vpn",
    "inspect <target> for vpn endpoints",
    "check ipsec availability on <target>",
    "identify vpn services on <target>"
  ],
  "Web Security Grade (Mozilla Observatory)": [
    "get the security grade for example.com",
    "get the security grade for <target>",
    "get the observatory grade for <target>",
    "get security grade for <target>",
    "get observatory grade for <target>",
    "check the security grade for <target>",
    "check the observatory grade for <target>",
    "check security grade for <target>",
    "check observatory grade for <target>"
  ],
  "Archived URL Collection (gau)": [
    "collect archived urls for example.com from multiple sources",
    "find archived urls for <target> from all sources",
    "find archived urls for <target> from multiple sources",
    "find archived urls for <target> across all sources",
    "find archived urls for <target> across multiple sources",
    "find archived urls on <target> from all sources",
    "find archived urls on <target> from multiple sources",
    "find archived urls on <target> across all sources",
    "find archived urls on <target> across multiple sources",
    "find archive urls for <target> from all sources",
    "find archive urls for <target> from multiple sources",
    "find archive urls for <target> across all sources",
    "find archive urls for <target> across multiple sources",
    "find archive urls on <target> from all sources",
    "find archive urls on <target> from multiple sources",
    "find archive urls on <target> across all sources",
    "find archive urls on <target> across multiple sources",
    "collect archived urls for <target> from all sources",
    "collect archived urls for <target> from multiple sources",
    "collect archived urls for <target> across all sources",
    "collect archived urls for <target> across multiple sources",
    "collect archived urls on <target> from all sources",
    "collect archived urls on <target> from multiple sources",
    "collect archived urls on <target> across all sources",
    "collect archived urls on <target> across multiple sources",
    "collect archive urls for <target> from all sources",
    "collect archive urls for <target> from multiple sources",
    "collect archive urls for <target> across all sources",
    "collect archive urls for <target> across multiple sources",
    "collect archive urls on <target> from all sources",
    "collect archive urls on <target> from multiple sources",
    "collect archive urls on <target> across all sources",
    "collect archive urls on <target> across multiple sources",
    "collect archived urls for <target> from wayback only",
    "collect archived urls for <target> from commoncrawl only",
    "collect archived urls for <target> from wayback and commoncrawl",
    "collect archived urls for <target> and collapse query parameters",
    "collect archived urls for <target> without subdomains",
    "collect archived urls for <target> and skip static files",
    "collect archived urls for <target> using 3 workers"
  ],
  "Independent Spider Crawl (GoSpider)": [
    "run a spider on example.com",
    "run a second spider on <target>",
    "run a second spider against <target>",
    "run a spider on <target>",
    "run a spider against <target>",
    "run second spider on <target>",
    "run second spider against <target>",
    "run spider on <target>",
    "run spider against <target>",
    "a second spider on <target>",
    "a second spider against <target>",
    "a spider on <target>",
    "a spider against <target>",
    "second spider on <target>",
    "second spider against <target>",
    "spider on <target>",
    "spider against <target>",
    "run a spider on <target> to depth 4",
    "run a spider on <target> and include sitemap",
    "run a spider on <target> with mobile user agent"
  ],
  "DNS Toolkit Lookup (dnsx)": [
    "look up all dns records for example.com",
    "look up all dns records for <target>",
    "look up all dns records on <target>",
    "look up dns records for <target>",
    "look up dns records on <target>",
    "check all dns records for <target>",
    "check all dns records on <target>",
    "look up A and MX DNS records for <target>",
    "look up SRV and SOA records for <target>",
    "look up all dns records for <target> at 25 queries per second"
  ],
  "WAF Bypass Assessment (WhatWaf)": [
    "test example.com for waf bypass",
    "check if <target> for a waf bypass",
    "check if <target> for waf bypass",
    "check if <target> a waf bypass",
    "check if <target> waf bypass",
    "check <target> for a waf bypass",
    "check <target> for waf bypass",
    "check <target> a waf bypass",
    "check <target> waf bypass",
    "test if <target> for a waf bypass",
    "test if <target> for waf bypass",
    "test if <target> a waf bypass",
    "test if <target> waf bypass",
    "test <target> for a waf bypass",
    "test <target> for waf bypass",
    "test <target> a waf bypass",
    "test <target> waf bypass"
  ],
  "Prototype Pollution Check (PPMap)": [
    "check example.com for prototype pollution",
    "check <target> for prototype pollution",
    "scan <target> for prototype pollution",
    "inspect <target> for prototype pollution",
    "look for prototype pollution issues on <target>",
    "identify prototype pollution on <target>",
    "run a prototype pollution check on <target>",
    "check for javascript prototype pollution on <target>"
  ],
  "Kerberoasting Audit (GetUserSPNs.py)": [
    "run a kerberoasting check against auditor:<password>@corp.example.com",
    "run a kerberoasting check on <target>",
    "run a kerberoasting check for <target>",
    "run a kerberoasting check against <target>",
    "run a kerberoasting on <target>",
    "run a kerberoasting for <target>",
    "run a kerberoasting against <target>",
    "run a kerberoast check on <target>",
    "run a kerberoast check for <target>",
    "run a kerberoast check against <target>",
    "run a kerberoast on <target>",
    "run a kerberoast for <target>",
    "run a kerberoast against <target>",
    "run kerberoasting check on <target>",
    "run kerberoasting check for <target>",
    "run kerberoasting check against <target>",
    "run kerberoasting on <target>",
    "run kerberoasting for <target>",
    "run kerberoasting against <target>",
    "run kerberoast check on <target>",
    "run kerberoast check for <target>",
    "run kerberoast check against <target>",
    "run kerberoast on <target>",
    "run kerberoast for <target>",
    "run kerberoast against <target>",
    "a kerberoasting check on <target>",
    "a kerberoasting check for <target>",
    "a kerberoasting check against <target>",
    "a kerberoasting on <target>",
    "a kerberoasting for <target>",
    "a kerberoasting against <target>",
    "a kerberoast check on <target>",
    "a kerberoast check for <target>",
    "a kerberoast check against <target>",
    "a kerberoast on <target>",
    "a kerberoast for <target>",
    "a kerberoast against <target>",
    "kerberoasting check on <target>",
    "kerberoasting check for <target>",
    "kerberoasting check against <target>",
    "kerberoasting on <target>",
    "kerberoasting for <target>",
    "kerberoasting against <target>",
    "kerberoast check on <target>",
    "kerberoast check for <target>",
    "kerberoast check against <target>",
    "kerberoast on <target>",
    "kerberoast for <target>",
    "kerberoast against <target>"
  ]
};


function buildNmapOperationExamples() {
  const portProfiles = [
    { label: "Top 20 ports", phrase: "for top 20 ports", detail: "Checks the 20 most common ports." },
    { label: "Top 100 ports", phrase: "for top 100 ports", detail: "Checks the 100 most common ports." },
    { label: "Top 1,000 ports", phrase: "for top 1000 ports", detail: "Checks the 1,000 most common ports." },
    { label: "All ports", phrase: "for all ports", detail: "Checks the full TCP or UDP port range and can take longer." },
    { label: "Selected ports", phrase: "ports 22,80,443", detail: "Checks only ports 22, 80, and 443." },
  ];
  const modes = [
    { label: "TCP default", suffix: "using TCP scan", detail: "Uses TCP with the default timing and detection settings." },
    { label: "UDP", suffix: "using UDP", detail: "Uses UDP transport." },
    { label: "Service versions", suffix: "and service version detection", detail: "Attempts to identify service names and versions." },
    { label: "Operating system", suffix: "and operating system detection", detail: "Attempts operating-system fingerprinting." },
    { label: "Service and operating system", suffix: "with service version detection and operating system detection", detail: "Combines service-version and operating-system detection." },
    { label: "Slow timing", suffix: "with a slow scan", detail: "Uses the slower T2 timing profile." },
    { label: "Normal timing", suffix: "with normal timing", detail: "Uses the normal T3 timing profile." },
    { label: "Fast timing", suffix: "with a fast scan", detail: "Uses the faster T4 timing profile." },
    { label: "UDP service versions", suffix: "using UDP with service version detection", detail: "Uses UDP and attempts service-version detection." },
    { label: "UDP slow timing", suffix: "using UDP with a slow scan", detail: "Uses UDP with the slower T2 timing profile." },
  ];
  return portProfiles.flatMap((profile) => modes.map((mode) => ({
    label: profile.label + " · " + mode.label,
    explanation: profile.detail + " " + mode.detail,
    command: ("scan example.com " + profile.phrase + " " + mode.suffix).trim(),
  })));
}

function buildNucleiOperationExamples() {
  const severities = ["info", "low", "medium", "high", "critical"];
  const tags = [
    { label: "CVE", phrase: "cve", value: "cve" },
    { label: "Misconfiguration", phrase: "misconfiguration", value: "misconfig" },
    { label: "Exposure", phrase: "exposure", value: "exposure" },
    { label: "Technology", phrase: "technology templates", value: "tech" },
    { label: "SSL/TLS", phrase: "ssl templates", value: "ssl" },
    { label: "DNS", phrase: "dns templates", value: "dns" },
  ];
  const examples = severities.map((severity) => ({
    label: severity.toUpperCase() + " severity",
    explanation: "Runs Nuclei templates filtered to " + severity + " severity.",
    command: "check example.com for " + severity + " severity vulnerabilities",
  }));
  for (const tag of tags) {
    examples.push({
      label: tag.label + " templates",
      explanation: "Runs Nuclei templates tagged for " + tag.label.toLowerCase() + ".",
      command: "check example.com for " + tag.phrase + " vulnerabilities",
    });
    for (const severity of severities) {
      examples.push({
        label: tag.label + " · " + severity.toUpperCase(),
        explanation: "Runs " + tag.label.toLowerCase() + " templates filtered to " + severity + " severity.",
        command: "check example.com for " + tag.phrase + " vulnerabilities at " + severity + " severity",
      });
    }
  }
  const pairs = [
    [0, 1], [0, 2], [0, 3], [0, 4], [0, 5], [1, 2], [1, 3], [1, 4], [2, 3],
  ];
  for (const [left, right] of pairs) {
    const a = tags[left];
    const b = tags[right];
    examples.push({
      label: a.label + " + " + b.label + " · CRITICAL",
      explanation: "Combines " + a.label.toLowerCase() + " and " + b.label.toLowerCase() + " templates, filtered to critical severity.",
      command: "check example.com for " + a.phrase + " and " + b.phrase + " vulnerabilities at critical severity",
    });
  }
  return examples;
}

function buildHttpxOperationExamples() {
  const probes = [
    ["content length", "Content length"],
    ["content type", "Content type"],
    ["response time", "Response time"],
    ["redirect location", "Redirect location"],
  ];
  const examples = [{
    label: "Default live-host details",
    explanation: "Reports status code, page title, and detected technology.",
    command: "check example.com alive",
  }];
  for (let mask = 1; mask < 16; mask += 1) {
    const selected = probes.filter((_, index) => mask & (1 << index));
    const names = selected.map(([phrase]) => phrase);
    examples.push({
      label: "Include " + selected.map(([, label]) => label).join(" + "),
      explanation: "Adds " + names.join(", ") + " to the standard live-host probe.",
      command: "probe example.com and include " + names.join(" and "),
    });
  }
  return examples;
}

function buildKatanaOperationExamples() {
  const examples = [];
  for (let depth = 1; depth <= 4; depth += 1) {
    for (const javascript of [false, true]) {
      for (const knownFiles of [false, true]) {
        const extras = [
          javascript ? "and include javascript endpoints" : "",
          knownFiles ? "and include robots.txt and sitemap.xml" : "",
        ].filter(Boolean);
        examples.push({
          label: "Depth " + depth + (javascript ? " · JavaScript" : "") + (knownFiles ? " · Discovery files" : ""),
          explanation: "Crawls up to " + depth + " level(s)" +
            (javascript ? ", including JavaScript endpoint parsing" : "") +
            (knownFiles ? ", and checks robots.txt and sitemap.xml" : "") + ".",
          command: ("crawl example.com to depth " + depth + " " + extras.join(" ")).trim(),
        });
      }
    }
  }
  return examples;
}

function buildNaabuOperationExamples() {
  const profiles = [
    { label: "Top 100", phrase: "for top 100 ports", detail: "Scans the top 100 TCP ports." },
    { label: "Top 1,000", phrase: "for top 1000 ports", detail: "Scans the top 1,000 TCP ports." },
    { label: "All ports", phrase: "for all ports", detail: "Scans the full TCP port range and can take longer." },
    { label: "Selected common ports", phrase: "ports 22,80,443", detail: "Scans ports 22, 80, and 443." },
    { label: "Selected application ports", phrase: "ports 3000,5000,8000,8080,8443", detail: "Scans common application and alternate web ports." },
  ];
  const rates = [25, 100, 250, 500, 1000];
  const examples = [];
  for (const profile of profiles) {
    for (const rate of rates) {
      for (const serviceDiscovery of [false, true]) {
        examples.push({
          label: profile.label + " · " + rate + "/s" + (serviceDiscovery ? " · Service labels" : ""),
          explanation: profile.detail + " Limits the probe rate to " + rate + " per second." +
            (serviceDiscovery ? " Adds service-name labels based on discovered ports." : ""),
          command: "do a fast port scan on example.com " + profile.phrase +
            " at " + rate + " probes per second" +
            (serviceDiscovery ? " with service discovery" : ""),
        });
      }
    }
  }
  return examples;
}

function buildFfufOperationExamples() {
  const wordlists = [
    { label: "Common paths", phrase: "", detail: "Uses the small bundled common-path list." },
    { label: "API paths", phrase: "using the api wordlist", detail: "Uses the focused API route wordlist." },
    { label: "Admin paths", phrase: "using the admin wordlist", detail: "Uses the focused administrative-path wordlist." },
    { label: "Backup paths", phrase: "using the backup wordlist", detail: "Uses the focused backup and archive wordlist." },
  ];
  const extensions = [
    { label: "No extension filter", phrase: "", detail: "" },
    { label: "Web extensions", phrase: "with the web extension profile", detail: "Adds common web-page extensions." },
    { label: "Script extensions", phrase: "with the scripts extension profile", detail: "Adds JavaScript, JSON, and XML extensions." },
    { label: "Backup extensions", phrase: "with the backup extension profile", detail: "Adds common backup and archive extensions." },
  ];
  const examples = [];
  for (const wordlist of wordlists) {
    for (const extension of extensions) {
      for (const rate of [null, 5, 20]) {
        const details = [wordlist.detail, extension.detail];
        if (rate !== null) details.push("Caps requests at " + rate + " per second.");
        examples.push({
          label: wordlist.label + " · " + extension.label + (rate === null ? "" : " · " + rate + "/s"),
          explanation: details.filter(Boolean).join(" ") || "Uses the default bounded directory-discovery profile.",
          command: [
            "scan example.com for hidden files",
            wordlist.phrase,
            extension.phrase,
            rate === null ? "" : "at " + rate + " requests per second",
          ].filter(Boolean).join(" "),
        });
      }
    }
  }
  for (const rate of [1, 10]) {
    examples.push({
      label: "Common paths · " + rate + "/s",
      explanation: "Uses the common-path list and caps requests at " + rate + " per second.",
      command: "scan example.com for hidden files at " + rate + " requests per second",
    });
  }
  return examples;
}

function buildPhotonOperationExamples() {
  const examples = [];
  for (let depth = 1; depth <= 4; depth += 1) {
    for (let threads = 1; threads <= 4; threads += 1) {
      for (const wayback of [false, true]) {
        for (const onlyUrls of [false, true]) {
          const extras = [
            wayback ? "using archived urls" : "",
            onlyUrls ? "and only extract urls" : "",
          ].filter(Boolean);
          examples.push({
            label: "Depth " + depth + " · " + threads + (threads === 1 ? " thread" : " threads") +
              (wayback ? " · Archive seeds" : "") + (onlyUrls ? " · URLs only" : ""),
            explanation: "Crawls to depth " + depth + " using " + threads + " thread(s)" +
              (wayback ? ", adding archived URLs as seeds" : "") +
              (onlyUrls ? ", collecting URLs without the extra content-intelligence extraction" : "") + ".",
            command: ("do a deep crawl of example.com to depth " + depth +
              " with " + threads + (threads === 1 ? " thread " : " threads ") + extras.join(" ")).trim(),
          });
        }
      }
    }
  }
  return examples;
}

function buildDirhuntOperationExamples() {
  const examples = [];
  for (const depth of [1, 2, 3, 4]) {
    for (const pageLimit of [50, 100, 250, 500]) {
      for (const delay of [1, 2, 3]) {
        examples.push({
          label: "Depth " + depth + " · " + pageLimit + " pages · " + delay + "s delay",
          explanation: "Follows links up to depth " + depth + ", stops after " + pageLimit +
            " pages, and waits " + delay + " second(s) between requests.",
          command: "do a smart directory search on example.com to depth " + depth +
            " with page limit " + pageLimit + " and " + delay + " second delay",
        });
      }
    }
  }
  for (const delay of [1, 2]) {
    examples.push({
      label: "Same-site only · Depth 2 · 100 pages · " + delay + "s delay",
      explanation: "Keeps discovery on the same site, follows links to depth 2, stops after 100 pages, and waits " + delay + " second(s) between requests.",
      command: "do a smart directory search on example.com to depth 2 with page limit 100 and " + delay + " second delay without following subdomains",
    });
  }
  return examples;
}

function buildTlsOperationExamples() {
  const checks = [
    ["protocols", "Protocol support"],
    ["cipher suites", "Cipher suites"],
    ["forward secrecy", "Forward secrecy"],
    ["server preference", "Server cipher preference"],
    ["server defaults", "Server defaults and certificate details"],
    ["security headers", "HTTP security headers"],
  ];
  const examples = [];
  for (let mask = 1; mask <= 50; mask += 1) {
    const selected = checks.filter((_, index) => mask & (1 << index));
    examples.push({
      label: selected.map(([, label]) => label).join(" + "),
      explanation: "Runs testssl.sh checks for " + selected.map(([phrase]) => phrase).join(", ") + ". Cipher-suite checks can take longer.",
      command: "check tls for example.com and " + selected.map(([phrase]) => phrase).join(" and "),
    });
  }
  for (const method of ["get", "post"]) {
    examples.push({
      label: method.toUpperCase() + " · Stable request mode",
      explanation: "Uses Arjun's stable, serialized request mode with a randomized pause.",
      command: "find hidden parameters on https://example.com/api using " + method + " with a stable request mode",
    });
  }
  return examples;
}

function buildDnsxOperationExamples() {
  const records = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "PTR", "SOA", "CAA"];
  const rates = [5, 10, 25, 50, 100];
  return records.flatMap((record) => rates.map((rate) => ({
    label: record + " record · " + rate + " queries/s",
    explanation: "Queries only " + record + " records and caps DNS requests at " + rate + " per second.",
    command: "look up " + record + " DNS records for example.com at " + rate + " queries per second",
  })));
}

function buildArjunOperationExamples() {
  const methods = ["get", "post", "json", "xml"];
  const chunks = [25, 50, 100, 250, 500];
  const rates = [1, 2, 3, 4, 5];
  const examples = [];
  for (const method of methods) {
    for (const chunk of chunks) {
      examples.push({
        label: method.toUpperCase() + " · Chunk " + chunk,
        explanation: "Discovers parameters using " + method.toUpperCase() + " requests and " + chunk + " parameter names per request chunk.",
        command: "find hidden parameters on https://example.com/api using " + method + " with a chunk size " + chunk,
      });
    }
  }
  for (const method of methods) {
    for (const rate of rates) {
      examples.push({
        label: method.toUpperCase() + " · " + rate + " requests/s",
        explanation: "Discovers parameters using " + method.toUpperCase() + " requests, capped at " + rate + " request(s) per second.",
        command: "find hidden parameters on https://example.com/api using " + method + " at " + rate + " requests per second",
      });
    }
  }
  for (const method of methods) {
    for (const delay of [1, 2]) {
      examples.push({
        label: method.toUpperCase() + " · " + delay + "s delay",
        explanation: "Discovers parameters using " + method.toUpperCase() + " requests with a " + delay + " second delay.",
        command: "find hidden parameters on https://example.com/api using " + method + " with " + delay + " second delay",
      });
    }
  }
  return examples;
}

function buildCheckovOperationExamples() {
  const frameworks = [
    ["Terraform", "terraform"],
    ["Terraform plan", "terraform plan"],
    ["CloudFormation", "cloudformation"],
    ["Kubernetes", "kubernetes"],
    ["Dockerfile", "dockerfile"],
    ["Helm", "helm"],
    ["Serverless", "serverless"],
    ["OpenAPI", "openapi"],
    ["Secrets", "secrets"],
    ["ARM", "arm"],
    ["Bicep", "bicep"],
    ["Argo Workflows", "argo workflows"],
    ["GitHub Actions", "github actions"],
    ["GitLab CI", "gitlab ci"],
  ];
  const examples = frameworks.map(([label, phrase]) => ({
    label: label + " configuration",
    explanation: "Runs Checkov only against the " + label + " framework in the local infrastructure project.",
    command: "check my infrastructure code at ./infra for " + phrase,
  }));
  let pairCount = 0;
  for (let left = 0; left < frameworks.length && pairCount < 36; left += 1) {
    for (let right = left + 1; right < frameworks.length && pairCount < 36; right += 1) {
      const a = frameworks[left];
      const b = frameworks[right];
      examples.push({
        label: a[0] + " + " + b[0],
        explanation: "Runs Checkov against both " + a[0] + " and " + b[0] + " configuration files in the local project.",
        command: "check my infrastructure code at ./infra for " + a[1] + " and " + b[1],
      });
      pairCount += 1;
    }
  }
  return examples;
}

const TOOL_OPERATIONS = {
  "Port & Service Scan (Nmap)": buildNmapOperationExamples(),

  "Templated Vulnerability Scan (Nuclei)": buildNucleiOperationExamples(),
  "Live Host Probing (httpx)": buildHttpxOperationExamples(),

  "Site Crawling (katana)": buildKatanaOperationExamples(),

  "Technology Fingerprinting (whatweb)": [
    { label: "Standard fingerprint", explanation: "Uses OPOSITE's current standard WhatWeb profile.", command: "find the technology on example.com" },
    { label: "Low-impact fingerprint", explanation: "Uses WhatWeb's one-request aggression level to reduce additional requests.", command: "identify technology on example.com using a low-impact request" },
  ],
  "Python Code Security Scan (Bandit)": [
    { label: "All findings", explanation: "Runs Bandit across the project and reports findings at all severity and confidence levels.", command: "check my python code at ./project" },
    { label: "High severity only", explanation: "Filters the report to high-severity findings.", command: "scan python code at ./project and show high severity findings" },
    { label: "High confidence only", explanation: "Filters the report to high-confidence findings.", command: "scan python code at ./project and show high confidence findings" },
  ],
  "Container Image Scanning (Trivy)": [
    { label: "Default image scan", explanation: "Runs Trivy's default image scanners for vulnerability and secret findings.", command: "scan the container image nginx:latest" },
    { label: "Misconfiguration scan", explanation: "Adds image misconfiguration checks.", command: "scan the container image nginx:latest for misconfigurations" },
    { label: "Secret scan", explanation: "Scans the image for embedded secrets. OPOSITE shows rule summaries, not secret values.", command: "scan the container image nginx:latest for secrets" },
    { label: "License scan", explanation: "Scans detected packages for license information.", command: "scan the container image nginx:latest for licenses" },
    { label: "Combined scan", explanation: "Runs misconfiguration and secret scanners together.", command: "scan the container image nginx:latest for misconfigurations and secrets" },
  ],


  "Subdomain Discovery (Amass / subfinder)": [
    { label: "Standard passive enumeration", explanation: "Finds subdomains using the currently configured passive sources.", command: "find subdomains for example.com" },
    { label: "Recursive passive enumeration", explanation: "Uses only passive sources that support recursive subdomain discovery.", command: "find subdomains for example.com recursively" },
    { label: "All configured passive sources", explanation: "Uses all configured passive sources. It may take longer and depends on source availability and any configured API keys.", command: "find subdomains for example.com using all passive sources" },
  ],
  "Fast Port Scan (naabu)": buildNaabuOperationExamples(),
  "Infrastructure-as-Code Scan (Checkov)": buildCheckovOperationExamples(),

  "Independent Spider Crawl (GoSpider)": [
    { label: "Default crawl", explanation: "Runs the current two-level GoSpider crawl.", command: "run a spider on example.com" },
    { label: "Depth four", explanation: "Allows the crawl to follow links up to four levels deep.", command: "run a spider on example.com to depth 4" },
    { label: "Sitemap discovery", explanation: "Adds GoSpider's sitemap.xml discovery option.", command: "run a spider on example.com and include sitemap" },
    { label: "Mobile user agent", explanation: "Uses GoSpider's built-in mobile user-agent profile.", command: "run a spider on example.com with mobile user agent" },
  ],


  "DNS Toolkit Lookup (dnsx)": buildDnsxOperationExamples(),

  "Static Code Security Scan (Semgrep)": [
    { label: "Auto rules", explanation: "Uses Semgrep's auto configuration to select an appropriate default ruleset.", command: "scan my code at ./project" },
    { label: "Security audit rules", explanation: "Runs Semgrep's security-audit ruleset against the local code folder.", command: "scan my code at ./project with security audit rules" },
    { label: "OWASP Top 10 rules", explanation: "Runs the Semgrep OWASP Top 10 ruleset.", command: "scan my code at ./project with owasp top ten rules" },
    { label: "Secrets rules", explanation: "Runs Semgrep's secrets ruleset against the local code folder.", command: "scan my code at ./project with secrets rules" },
    { label: "Default ruleset", explanation: "Runs Semgrep's default ruleset explicitly.", command: "scan my code at ./project with default rules" },
  ],


  "TLS/SSL Configuration Check (testssl.sh)": buildTlsOperationExamples(),

  "Go Code Security Scan (gosec)": [
    { label: "Full Go security scan", explanation: "Runs gosec against the local Go module with the default full rule set.", command: "check my go code at ./project" },
    { label: "High-severity findings", explanation: "Filters the report to high-severity findings.", command: "check my go code at ./project and show high severity findings" },
    { label: "High-confidence findings", explanation: "Filters the report to high-confidence findings.", command: "check my go code at ./project and show high confidence findings" },
    { label: "Include test files", explanation: "Includes Go test files in the analysis.", command: "check my go code at ./project and include tests" },
    { label: "Exclude generated files", explanation: "Skips generated Go source files from the analysis.", command: "check my go code at ./project and exclude generated code" },
  ],


  "Directory & File Discovery (ffuf)": buildFfufOperationExamples(),

  "Deep Subdomain Discovery (amass)": [
    { label: "Passive subdomain enumeration", explanation: "Runs Amass in passive mode using its configured data sources. It does not switch to active DNS brute force or validation.", command: "do a deep subdomain scan for example.com" },
    { label: "Show data-source attribution", explanation: "Includes the source names associated with discovered subdomains, where Amass provides them.", command: "do a deep subdomain scan for example.com and include data sources" },
    { label: "Five-minute passive window", explanation: "Allows passive enumeration to run for up to five minutes. The worker still enforces its hard execution timeout.", command: "do a deep subdomain scan for example.com for 5 minutes" },
  ],


  "Deep OSINT Crawl (Photon)": buildPhotonOperationExamples(),

  "Smart Directory Discovery (Dirhunt)": buildDirhuntOperationExamples(),

  "Hidden Parameter Discovery (arjun)": buildArjunOperationExamples(),

  "Archived URL Collection (gau)": [
    { label: "All archive sources", explanation: "Collects known URLs from Wayback, Common Crawl, OTX and URLScan, including subdomains by default.", command: "collect archived urls for example.com from multiple sources" },
    { label: "Wayback only", explanation: "Queries only the Wayback Machine provider.", command: "collect archived urls for example.com from wayback only" },
    { label: "Common Crawl only", explanation: "Queries only the Common Crawl provider.", command: "collect archived urls for example.com from commoncrawl only" },
    { label: "Wayback and Common Crawl", explanation: "Uses only the two selected archive providers.", command: "collect archived urls for example.com from wayback and commoncrawl" },
    { label: "Collapse query variants", explanation: "Uses gau's parameter-filtering option to remove duplicate endpoints that differ only by query parameters.", command: "collect archived urls for example.com and collapse query parameters" },
    { label: "Exclude subdomains", explanation: "Limits collection to the supplied domain rather than including its subdomains.", command: "collect archived urls for example.com without subdomains" },
    { label: "Skip static files", explanation: "Filters common image, stylesheet, font, and SVG extensions from the URL list.", command: "collect archived urls for example.com and skip static files" },
    { label: "Three workers", explanation: "Uses a bounded maximum of three gau workers. The default is left unchanged when no concurrency is requested.", command: "collect archived urls for example.com using 3 workers" },
  ],


  "Ultra-Fast Port Scan (RustScan)": [
    { label: "Default full-range scan", explanation: "Scans the default full TCP port range in batches of 500, then asks Nmap to identify services and versions.", command: "run an ultra-fast port scan on example.com" },
    { label: "Selected ports", explanation: "Checks only the comma-separated ports you name, instead of the full port range.", command: "run an ultra-fast port scan on example.com for ports 22,80,443" },
    { label: "Selected port range", explanation: "Checks an ascending range no wider than 5,000 ports. This helps avoid a full-range scan when you know where to look.", command: "run an ultra-fast port scan on example.com for port range 8000-9000" },
    { label: "Smaller batches", explanation: "Uses a smaller RustScan batch size of 250 to reduce simultaneous connection pressure. Supported sizes are 100, 250 and 500.", command: "run an ultra-fast port scan on example.com using 250 port batches" },
    { label: "Ports only", explanation: "Lists discovered open ports without launching the secondary Nmap service/version scan.", command: "run an ultra-fast port scan on example.com and only list open ports" },
  ],


  "DNS Reconnaissance (dnsrecon)": [
    { label: "Standard DNS records", explanation: "Queries the standard SOA, NS, A, AAAA, MX and SRV records.", command: "check dns records for example.com" },
    { label: "SRV service records", explanation: "Focuses on service records commonly used to locate network services such as mail, directory and VoIP endpoints.", command: "check srv records for example.com" },
    { label: "Certificate-transparency subdomains", explanation: "Uses DNSRecon's crt.sh search mode to discover publicly logged certificate names.", command: "find subdomains for example.com using certificate transparency" },
    { label: "Custom DNS resolver", explanation: "Sends queries through the DNS server you specify. Enter only an IPv4 address for this option.", command: "check dns records for example.com using dns server 8.8.8.8" },
    { label: "DNS over TCP", explanation: "Uses TCP for DNS queries rather than the default transport.", command: "check dns records for example.com over tcp" },
    { label: "Two worker threads", explanation: "Sets the DNSRecon worker count to two. OPOSITE limits this profile to one through three threads.", command: "check dns records for example.com with 2 threads" },
    { label: "Three-second query timeout", explanation: "Sets the DNS query lifetime to three seconds. Supported values are one through five seconds.", command: "check dns records for example.com with 3 second timeout" },
  ],


  "WordPress Security Scan (wpscan)": [
    { label: "Default WordPress scan", explanation: "Checks WordPress core, theme and common exposed findings using WPScan's default profile.", command: "check example.com for wordpress issues" },
    { label: "Vulnerable plugins", explanation: "Enumerates plugins and checks the discovered plugins against WPScan's vulnerability data.", command: "check example.com for vulnerable wordpress plugins" },
    { label: "All plugins, passive detection", explanation: "Enumerates all plugins using passive detection to reduce additional requests.", command: "check example.com for all wordpress plugins using passive detection" },
    { label: "All plugins, mixed detection", explanation: "Uses WPScan's mixed plugin detection mode for broader discovery. This can make more requests than passive detection.", command: "check example.com for all wordpress plugins using mixed detection" },
    { label: "Vulnerable themes", explanation: "Enumerates themes and checks them against known vulnerability data.", command: "check example.com for vulnerable wordpress themes" },
    { label: "All themes", explanation: "Enumerates themes visible through the configured WPScan detection methods.", command: "check example.com for all wordpress themes" },
    { label: "Configuration backups", explanation: "Looks for exposed WordPress configuration backup files. Do not access or copy any discovered secrets.", command: "find example.com for wordpress config backups" },
    { label: "Database exports", explanation: "Checks for publicly exposed WordPress database exports. The tool reports findings without downloading the database.", command: "find example.com for wordpress database exports" },
    { label: "Backup folders", explanation: "Checks for exposed WordPress backup directories.", command: "find example.com for wordpress backup folders" },
  ],


  "Web Server Vulnerability Scan (nikto)": [
    { label: "Full Nikto scan", explanation: "Runs the existing full Nikto test profile. It includes a broader set of test categories and should be used only on explicitly authorized targets.", command: "run a full web scan on example.com" },
    { label: "Restricted safe baseline", explanation: "Limits Nikto to interesting files, common misconfigurations, information disclosure and software identification. It excludes upload, DoS, command-execution, authentication-bypass and remote-file-retrieval tests.", command: "run a nikto scan on example.com using safe baseline checks" },
    { label: "Misconfiguration only", explanation: "Runs Nikto's misconfiguration/default-file test category.", command: "check example.com for nikto misconfiguration only" },
    { label: "Interesting files only", explanation: "Checks for interesting files and items that may appear in logs.", command: "check example.com for nikto interesting files only" },
    { label: "Information disclosure only", explanation: "Restricts checks to information-disclosure tests.", command: "check example.com for nikto information disclosure only" },
    { label: "Software identification only", explanation: "Restricts checks to software and version identification tests.", command: "check example.com for nikto software identification only" },
  ],


  "Drupal Security Scan (droopescan)": [
    { label: "Full Drupal scan", explanation: "Runs Droopescan's default Drupal checks for plugins, themes, version fingerprints and interesting URLs.", command: "check example.com drupal" },
    { label: "Plugins only", explanation: "Runs the plugin checks. This can generate many requests, so use it only on an authorized Drupal site.", command: "check example.com for drupal plugins only" },
    { label: "Themes only", explanation: "Runs the theme enumeration checks without plugin enumeration.", command: "check example.com for drupal themes only" },
    { label: "Version only", explanation: "Uses checksum comparisons to identify possible Drupal versions.", command: "check example.com for drupal versions only" },
    { label: "Interesting URLs only", explanation: "Checks known interesting Drupal paths such as changelog and administrative URLs.", command: "check example.com for interesting drupal urls only" },
    { label: "Plugin scan with two threads", explanation: "Runs plugin enumeration using two concurrent workers. The supported range is one to four threads.", command: "check example.com for drupal plugins with 2 threads" },
  ],


  "Joomla Security Scan (JoomScan)": [
    { label: "Default Joomla scan", explanation: "Runs JoomScan's standard Joomla checks for version information and known security issues.", command: "check example.com for joomla" },
    { label: "Component enumeration", explanation: "Attempts to identify installed Joomla components. This makes additional requests to the target.", command: "check example.com for joomla components" },
    { label: "Fifteen-second request timeout", explanation: "Sets the timeout per request to fifteen seconds. Supported values are 5, 10, 15, 20 and 30 seconds.", command: "check example.com for joomla with 15 second timeout" },
  ],


  "Quick TLS Check (sslscan)": [
    { label: "Quick TLS scan", explanation: "Checks supported SSL/TLS protocols, cipher suites, certificates and common weaknesses. This remains the default profile.", command: "do a quick tls check on example.com" },
    { label: "Full certificate chain", explanation: "Displays the complete certificate chain instead of only abbreviated certificate details.", command: "check example.com and show the full certificate chain" },
    { label: "Include rejected ciphers", explanation: "Also displays cipher suites the server rejected, which can help compare protocol and cipher behavior.", command: "check example.com and include rejected ciphers" },
    { label: "IANA cipher names", explanation: "Displays cipher names using IANA/RFC naming rather than OpenSSL naming.", command: "check example.com and show iana cipher names" },
    { label: "Force IPv6", explanation: "Connects using IPv6. The target must resolve to a reachable IPv6 address.", command: "check example.com using ipv6" },
    { label: "Accepted client certificate authorities", explanation: "Requests the list of certificate authorities accepted for client certificates, where the service exposes it.", command: "check example.com and show accepted client certificate authorities" },
    { label: "Key exchange details", explanation: "Includes additional cipher key-exchange and key-strength details.", command: "check example.com and show key exchange details" },
    { label: "RDP TLS mode", explanation: "Checks the TLS layer of a Remote Desktop service. Use a target with the correct RDP service endpoint.", command: "check example.com:3389 as an rdp service" },
  ],


  "SSH Configuration Check (ssh-audit)": [
    { label: "Full SSH configuration audit", explanation: "Checks the SSH service configuration using the default ssh-audit profile.", command: "audit ssh on example.com" },
    { label: "Warnings only", explanation: "Reports SSH configuration warnings only.", command: "audit ssh on example.com with warnings only" },
    { label: "Failures only", explanation: "Reports SSH configuration failures only.", command: "audit ssh on example.com with failures only" },
    { label: "Custom port 2222", explanation: "Checks the SSH service on port 2222.", command: "audit ssh on port 2222 for example.com" },
  ],
  "Subdomain Permutation Discovery (altdns)": [
    { label: "Generate and resolve permutations", explanation: "Generates candidate subdomains and checks which ones resolve.", command: "find subdomain permutations for example.com" },
    { label: "Generate candidates without DNS lookups", explanation: "Generates candidate names without making DNS queries.", command: "generate subdomain permutations for example.com without resolving them" },
  ],
  "Website Screenshotting (gowitness)": [
    { label: "Viewport screenshot", explanation: "Captures the default browser viewport.", command: "take a screenshot of example.com" },
    { label: "Full-page screenshot", explanation: "Captures the full scrollable page.", command: "take a full-page screenshot of example.com" },
    { label: "PNG screenshot", explanation: "Saves the screenshot in PNG format.", command: "take a PNG screenshot of example.com" },
  ],
  "Multi-Cloud Storage Discovery (CloudBrute)": [
    { label: "Storage discovery across configured providers", explanation: "Checks the configured providers for storage resources.", command: "find cloud storage for example.com" },
    { label: "Application resource discovery", explanation: "Checks for cloud application resources.", command: "find cloud apps for example.com" },
    { label: "Amazon only", explanation: "Limits discovery to AWS resources.", command: "find AWS cloud storage for example.com" },
    { label: "Google only", explanation: "Limits discovery to GCP resources.", command: "find GCP cloud storage for example.com" },
    { label: "Microsoft only", explanation: "Limits discovery to Azure resources.", command: "find Azure cloud storage for example.com" },
    { label: "DigitalOcean only", explanation: "Limits discovery to DigitalOcean resources.", command: "find DigitalOcean cloud storage for example.com" },
  ],
  "WAF Detection (wafw00f)": [
    { label: "Detect a WAF", explanation: "Identifies the WAF protecting the target, when detectable.", command: "check if example.com is behind a WAF" },
    { label: "Find all matching WAFs", explanation: "Reports all matching WAF signatures instead of stopping at the first match.", command: "detect all WAFs for example.com" },
  ],
  "Typosquatting Domain Detection (dnstwist)": [
    { label: "Registered lookalike domains", explanation: "Finds registered lookalike domains.", command: "find lookalike domains for example.com" },
    { label: "Add WHOIS details", explanation: "Adds WHOIS enrichment to lookalike-domain results.", command: "find lookalike domains for example.com with whois details" },
  ],
  "Vulnerable JS Library Detection (retire.js)": [
    { label: "Vulnerable JavaScript library scan", explanation: "Checks detected static JavaScript libraries for known vulnerabilities.", command: "check example.com for vulnerable JavaScript libraries" },
    { label: "Generate CycloneDX SBOM", explanation: "Generates a CycloneDX software bill of materials alongside the library check.", command: "check example.com for vulnerable JavaScript libraries and generate an SBOM" },
  ],
  "Public Info Gathering (theHarvester)": [
    { label: "Default passive sources", explanation: "Uses the configured passive sources.", command: "find emails for example.com" },
    { label: "crt.sh only", explanation: "Uses certificate-transparency results from crt.sh only.", command: "find emails for example.com using crtsh only" },
    { label: "Cert Spotter only", explanation: "Uses Cert Spotter only.", command: "find emails for example.com using certspotter only" },
    { label: "Limit to 100 results", explanation: "Caps the requested result count at 100.", command: "find emails for example.com with a limit of 100 results" },
    { label: "Limit to 250 results", explanation: "Caps the requested result count at 250.", command: "find emails for example.com with a limit of 250 results" },
  ],
  "Dependency Vulnerability Scan (OSV-Scanner)": [
    { label: "Recursive project scan", explanation: "Scans supported dependency manifests recursively in the project folder.", command: "check dependencies at ./project" },
    { label: "Single lockfile scan", explanation: "Scans one specified lockfile instead of searching the whole project.", command: "scan dependencies using lockfile at ./project" },
  ],
  "Document Metadata Harvesting (metagoofil)": [
    { label: "All supported document types", explanation: "Searches all supported public document types.", command: "find document metadata for example.com" },
    { label: "PDF files only", explanation: "Limits the search to PDF documents.", command: "find document metadata for example.com using pdf files" },
    { label: "Word files only", explanation: "Limits the search to Word documents.", command: "find document metadata for example.com using word files" },
    { label: "Spreadsheets only", explanation: "Limits the search to spreadsheets.", command: "find document metadata for example.com using spreadsheet files" },
    { label: "Presentations only", explanation: "Limits the search to presentation documents.", command: "find document metadata for example.com using presentation files" },
    { label: "Limit to 10 documents", explanation: "Limits the document search to 10 results.", command: "find document metadata for example.com with a limit of 10 documents" },
    { label: "Limit to 50 documents", explanation: "Limits the document search to 50 results.", command: "find document metadata for example.com with a limit of 50 documents" },
  ],
  "Rails Code Security Scan (Brakeman)": [
    { label: "All Brakeman findings", explanation: "Runs the default Brakeman scan across the local Rails project.", command: "check my ruby code at ./project" },
    { label: "High confidence findings", explanation: "Filters the report to high-confidence findings.", command: "check my ruby code at ./project and show high confidence findings" },
    { label: "Medium confidence findings", explanation: "Filters the report to medium-confidence findings.", command: "check my ruby code at ./project and show medium confidence findings" },
  ],
};



function normalizeHelpPhrase(value) {
  return String(value || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function getToolTargetExamples(toolName) {
  const name = toolName.toLowerCase();
  if (/email account discovery/.test(name)) {
    return [
      { label: "Check one email address", target: "someone@example.com", explanation: "Use this to see which supported services may be linked to that email address." },
      { label: "Check a second address", target: "analyst@example.org", explanation: "Run the same lookup for another email address you are allowed to investigate." },
      { label: "Check a work-style address", target: "contact@example.net", explanation: "Repeat the same check for a different address. The tool does not search for a different kind of account." },
    ];
  }
  if (/username osint/.test(name)) {
    return [
      { label: "Look up one username", target: "example_user", explanation: "Search for public profiles that use this username." },
      { label: "Check another username", target: "alex_dev", explanation: "Run the same public-profile lookup for a second username." },
      { label: "Check a project username", target: "oposite_test", explanation: "Use the same lookup for a username connected to a project or test account." },
    ];
  }
  if (/password hash/.test(name)) {
    return [
      { label: "Audit a hash file", target: "hashes.txt", explanation: "Use a file containing password hashes you own or are explicitly allowed to audit." },
      { label: "Audit a sample file", target: "sample-hashes.txt", explanation: "Run the same hash audit against a separate test file." },
      { label: "Audit another approved file", target: "audit-hashes.txt", explanation: "Repeat the check on another approved hash file." },
    ];
  }
  if (/container image/.test(name)) {
    return [
      { label: "Scan an Nginx image", target: "nginx:latest", explanation: "Check this container image for known vulnerabilities and configuration risks." },
      { label: "Scan an Alpine image", target: "alpine:latest", explanation: "Run the same image check against a different container image." },
      { label: "Scan a Node.js image", target: "node:20", explanation: "Use the same check to review another image before deployment." },
    ];
  }
  if (/mobile app/.test(name)) {
    return [
      { label: "Check an Android app", target: "app.apk", explanation: "Analyze an APK file that you provide." },
      { label: "Check a debug build", target: "debug-build.apk", explanation: "Run the same static code check against a debug build." },
      { label: "Check a release build", target: "release-build.apk", explanation: "Repeat the check against the release APK before publishing." },
    ];
  }
  if (/code security|infrastructure-as-code|dependency vulnerability/.test(name)) {
    return [
      { label: "Check a whole project", target: "./project", explanation: "Use this when you want to review the project as a whole." },
      { label: "Check the frontend", target: "./frontend", explanation: "Run the same analysis against the frontend folder." },
      { label: "Check the backend", target: "./backend", explanation: "Run the same analysis against the backend folder." },
    ];
  }
  if (/jwt security/.test(name)) {
    return [
      { label: "Check a test JWT", target: "YOUR_TEST_JWT", explanation: "Replace this sample with a JWT from an account or test environment you are authorized to assess." },
    ];
  }
  return [
    { label: "Check the main domain", target: "example.com", explanation: "Run the tool's check against the main domain." },
    { label: "Check a subdomain", target: "api.example.com", explanation: "Run the same check against a specific subdomain, such as an API or app host." },
    { label: "Check a staging host", target: "staging.example.com", explanation: "Use the same check on a staging environment before release." },
  ];
}

function buildToolHelpExamples(toolName, info, commands) {
  const sourceCommands = Array.isArray(commands) ? commands : [];
  const template = sourceCommands.find((command) => command.includes("<target>"))
    || sourceCommands.find((command) => /example\.com/i.test(command))
    || info.example;
  if (!template) return [];

  const hasTarget = /<target>|example\.com/i.test(template);
  if (!hasTarget) {
    return [{
      label: "Run the supported check",
      explanation: "This request starts the one operation currently connected to this tool. It does not need a target in the command.",
      command: template,
    }];
  }

  return getToolTargetExamples(toolName).map((example) => ({
    label: example.label,
    explanation: example.explanation,
    command: template.includes("<target>")
      ? template.replace(/<target>/g, example.target)
      : template.replace(/example\.com/gi, example.target),
  }));
}

function getToolHelpDescription(toolName, info) {
  if (toolName === "Port & Service Scan (Nmap)") {
    return "Nmap supports a quick top-20 TCP scan, full TCP port scans, selected port lists and ranges, top-port counts, UDP scans, service/version detection, operating-system detection, and slower timing. The quick scan remains the default when no mode is specified.";
  }
  return info.description;
}

const CATEGORY_RULES = [
  { name: "Discovery & recon", keywords: ["Discovery", "Recon", "Enumeration", "Crawl", "OSINT", "Harvesting", "Probing", "Lookup", "Mapping", "Dump", "Gathering", "Search", "Leak"] },
  { name: "Scanning & testing", keywords: ["Scan", "Testing", "Test", "Fuzz", "Brute-Forcing"] },
  { name: "Checks & audits", keywords: ["Check", "Audit", "Analysis", "Grade", "Compliance"] },
  { name: "Detection & fingerprinting", keywords: ["Detection", "Fingerprinting", "Screenshotting"] },
];
const CATEGORY_ORDER = ["Discovery & recon", "Scanning & testing", "Checks & audits", "Detection & fingerprinting", "Other"];

function categorize(name) {
  for (const rule of CATEGORY_RULES) {
    if (rule.keywords.some((k) => name.includes(k))) return rule.name;
  }
  return "Other";
}

function groupByCategory(list) {
  const groups = {};
  for (const name of list) {
    const cat = categorize(name);
    (groups[cat] = groups[cat] || []).push(name);
  }
  return CATEGORY_ORDER.filter((cat) => groups[cat]).map((cat) => [cat, groups[cat].slice().sort((a, b) => a.localeCompare(b))]);
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "";
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

async function fileToBase64(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}

function useSession() {
  const [sessionId, setSessionId] = useState(null);
  const [retryCount, setRetryCount] = useState(0);

  useEffect(() => {
    let cancelled = false;
    let retryTimer;
    let existing = null;
    try {
      existing = typeof window !== "undefined" ? localStorage.getItem("oposite_session") : null;
    } catch {
      // Storage can be blocked; a session can still be used for this visit.
    }
    if (existing) {
      setSessionId(existing);
      return () => {
        cancelled = true;
      };
    }

    fetch(`${API_BASE}/api/session`, { method: "POST" })
      .then(async (response) => {
        const data = await response.json().catch(() => ({}));
        if (!response.ok || !data.ok || !data.session_id) {
          throw new Error(data.message || ("Session request failed (HTTP " + response.status + ")."));
        }
        if (cancelled) return;
        try {
          localStorage.setItem("oposite_session", data.session_id);
        } catch {
          // Keep the in-memory session even when browser storage is unavailable.
        }
        setSessionId(data.session_id);
      })
      .catch(() => {
        if (!cancelled) {
          retryTimer = setTimeout(() => setRetryCount((count) => count + 1), 10000);
        }
      });

    return () => {
      cancelled = true;
      clearTimeout(retryTimer);
    };
  }, [retryCount]);

  return sessionId;
}

export default function AppPage() {
  const [tab, setTab] = useState("standard");
  const sessionId = useSession();
  const [explorerOpen, setExplorerOpen] = useState(false);
  const [toolQuery, setToolQuery] = useState("");
  const [toolHelp, setToolHelp] = useState(null);
  const [toolCommandQuery, setToolCommandQuery] = useState("");
  const historyRef = useRef(null);

  useEffect(() => {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
  }, []);

  const [lines, setLines] = useState([
    { kind: "hint", text: "// Type what you want checked, in plain English — for example:" },
    { kind: "hint", text: "// " + EXAMPLES[0] },
  ]);
  const [input, setInput] = useState("");
  const [uploadedFiles, setUploadedFiles] = useState([]);
  const filePickerRef = useRef(null);
  const folderPickerRef = useRef(null);
  const [busy, setBusy] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState(null); // { text, target }

  const [authorizationForm, setAuthorizationForm] = useState(null);
  const [authorizationType, setAuthorizationType] = useState("bug_bounty");
  const [authorizationReference, setAuthorizationReference] = useState("");
  const [activeRun, setActiveRun] = useState(null);
  const [workspaceRestored, setWorkspaceRestored] = useState(false);
  const [preview, setPreview] = useState(null); // { description, risk } while typing
  const [helpOpen, setHelpOpen] = useState(false);
  const [helpQuery, setHelpQuery] = useState("");

  // Keep terminal history and pending confirmations across reloads. Active
  // requests are not replayed automatically because that could run a scan twice.
  useEffect(() => {
    try {
      const saved = JSON.parse(localStorage.getItem("oposite_workspace_v1") || "null");
      if (saved && saved.version === 1 && Date.now() - Number(saved.updatedAt || 0) < 7 * 24 * 60 * 60 * 1000) {
        if (Array.isArray(saved.lines)) {
          const restoredLines = buildPersistedLines(saved.lines);
          if (restoredLines.length) setLines(restoredLines);
        }
        if (typeof saved.input === "string") setInput(redactWorkspaceText(saved.input));
        if (saved.pendingConfirm && typeof saved.pendingConfirm.text === "string") {
          setPendingConfirm({ ...saved.pendingConfirm, text: redactWorkspaceText(saved.pendingConfirm.text), target: redactWorkspaceText(saved.pendingConfirm.target || "") });
        }
        if (saved.authorizationForm && typeof saved.authorizationForm.text === "string") {
          setAuthorizationForm({ ...saved.authorizationForm, text: redactWorkspaceText(saved.authorizationForm.text), target: redactWorkspaceText(saved.authorizationForm.target || "") });
        }
        if (["asset", "bug_bounty", "client", "lab"].includes(saved.authorizationType)) {
          setAuthorizationType(saved.authorizationType);
        }
        if (typeof saved.authorizationReference === "string") {
          setAuthorizationReference(redactWorkspaceText(saved.authorizationReference));
        }
        if (saved.activeRun && typeof saved.activeRun.text === "string") {
          setActiveRun({ ...saved.activeRun, text: redactWorkspaceText(saved.activeRun.text), status: "interrupted" });
          if (saved.activeRun.status !== "interrupted") {
            setLines((current) => [
              ...current,
              {
                kind: "system",
                text: "A previous task was active when this page was reopened. The server may have finished it, but this browser cannot reconnect to its result yet. Check the run log before starting it again.",
              },
            ]);
          }
        }
      }
    } catch {
      // Ignore a damaged local snapshot; the app can still start with a clean terminal.
    }
    setWorkspaceRestored(true);
  }, []);

  useEffect(() => {
    if (!workspaceRestored) return;
    try {
      localStorage.setItem("oposite_workspace_v1", JSON.stringify({
        version: 1,
        updatedAt: Date.now(),
        lines: buildPersistedLines(lines),
        input: redactWorkspaceText(input),
        pendingConfirm: pendingConfirm ? { ...pendingConfirm, text: redactWorkspaceText(pendingConfirm.text), target: redactWorkspaceText(pendingConfirm.target || "") } : null,
        authorizationForm: authorizationForm ? { ...authorizationForm, text: redactWorkspaceText(authorizationForm.text), target: redactWorkspaceText(authorizationForm.target || "") } : null,
        authorizationType,
        authorizationReference: redactWorkspaceText(authorizationReference),
        activeRun: activeRun ? { ...activeRun, text: redactWorkspaceText(activeRun.text) } : null,
      }));
    } catch {
      // Storage can be full or unavailable; never block a scan because of it.
    }
  }, [workspaceRestored, lines, input, pendingConfirm, authorizationForm, authorizationType, authorizationReference, activeRun]);

  useEffect(() => {
    if (!activeRun || activeRun.status === "interrupted") return;
    const warnBeforeLeaving = (event) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", warnBeforeLeaving);
    return () => window.removeEventListener("beforeunload", warnBeforeLeaving);
  }, [activeRun]);

  function pushLine(kind, text) {
    setLines((prev) => [...prev, { kind, text }]);
  }

  function handleAttachmentChange(event) {
    const selected = Array.from(event.target.files || []);
    event.target.value = "";
    if (!selected.length) return;

    const nextByPath = new Map(uploadedFiles.map((item) => [item.path, item]));
    for (const file of selected) {
      const path = file.webkitRelativePath || file.name;
      nextByPath.set(path, { path, file });
    }

    const next = Array.from(nextByPath.values());
    const totalBytes = next.reduce((sum, item) => sum + item.file.size, 0);
    if (next.length > 500) {
      pushLine("error", "A workspace can contain at most 500 files.");
      return;
    }
    if (totalBytes > MAX_UPLOAD_BYTES) {
      pushLine("error", "Attachments exceed the 20 MB workspace limit. Remove some files and try again.");
      return;
    }

    setUploadedFiles(next);
    pushLine("system", "Attached " + selected.length + " file(s) (" + formatBytes(totalBytes) + " total).");
  }

  function removeAttachment(path) {
    setUploadedFiles((current) => current.filter((item) => item.path !== path));
  }

  useEffect(() => {
    if (historyRef.current) {
      historyRef.current.scrollTop = historyRef.current.scrollHeight;
    }
  }, [lines]);

  // Inline hint while typing: show what OPOSITE understands before Enter.
  useEffect(() => {
    if (pendingConfirm || busy || input.trim().length < 6) {
      setPreview(null);
      return;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => {
      fetch(`${API_BASE}/api/parse`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: input.trim() }),
        signal: controller.signal,
      })
        .then((response) => {
          if (!response.ok) throw new Error("Parse request failed");
          return response.json();
        })
        .then((data) => {
          if (data.ok && data.recognized) {
            setPreview({ tool: data.tool, description: data.description, risk: data.risk });
          } else {
            setPreview(null);
          }
        })
        .catch((error) => {
          if (error.name !== "AbortError") setPreview(null);
        });
    }, 450);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [input, pendingConfirm, busy]);

  async function runIntent(text, includeAttachments = false, permissionConfirmed = false) {
    setBusy(true);
    setActiveRun({ text, startedAt: Date.now(), status: "running" });
    pushLine("system", "Running — some checks can take a while. OPOSITE will report the result here.");
    // Safety net: some tools can legitimately take a while, but nothing
    // should ever hang forever with no feedback. Give up well after the
    // backend's own longest tool timeout (150s) and say so plainly.
    const controller = new AbortController();
    const giveUp = setTimeout(() => controller.abort(), 240000);
    try {
      const requestBody = { text, session_id: sessionId || "", permission_confirmed: Boolean(permissionConfirmed) };
      if (includeAttachments && uploadedFiles.length) {
        requestBody.files = await Promise.all(
          uploadedFiles.map(async (item) => ({
            path: item.path,
            content_base64: await fileToBase64(item.file),
          }))
        );
      }
      const resp = await fetch(`${API_BASE}/api/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
        signal: controller.signal,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        pushLine("error", data.message || ("The server returned HTTP " + resp.status + " while running that command."));
      } else if (!data.ok && data.needs_authorization) {
        pushLine("error", data.message);
      } else if (!data.ok) {
        pushLine("error", data.message || "Something went wrong running that.");
      } else {
        pushLine("result", data.formatted || "Done, but there was nothing to report back.");
        if (includeAttachments) setUploadedFiles([]);
      }
    } catch (e) {
      if (e.name === "AbortError") {
        pushLine("error", "That took too long and OPOSITE gave up waiting. Try again — it may just need a second attempt.");
      } else {
        pushLine("error", "Couldn't reach the server — it may be waking up. Try again in a moment.");
      }
    } finally {
      clearTimeout(giveUp);
    }

    setBusy(false);
    setActiveRun(null);
  }

  async function submitAuthorization(e) {
    e.preventDefault();
    if (!authorizationForm || busy) return;
    const selectedType = String(authorizationType || "").trim().toLowerCase();
    const reference = String(authorizationReference || "").trim();
    if (!["asset", "bug_bounty", "client", "lab"].includes(selectedType)) {
      pushLine("error", "Choose asset, bug_bounty, client, or lab. No scan was run.");
      return;
    }
    if (selectedType === "bug_bounty" && !reference) {
      pushLine("error", "A bug-bounty programme URL or scope reference is required.");
      return;
    }

    const request = authorizationForm;
    setBusy(true);
    try {
      const authResponse = await fetch(API_BASE + "/api/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session_id: sessionId || "",
          target: request.target,
          authorization_type: selectedType,
          authorization_reference: reference || null,
        }),
      });
      const authData = await authResponse.json();
      if (!authResponse.ok || !authData.ok) {
        pushLine("error", authData.message || "Unable to record authorization. Try again.");
        setBusy(false);
        return;
      }
      pushLine("system", "Authorization basis recorded for " + request.target + ". OPOSITE has not independently verified the programme scope. Check the programme rules and target scope before proceeding.");
      setAuthorizationForm(null);
      setBusy(false);
      await runIntent(request.text, Boolean(request.requiresUpload), true);
    } catch {
      pushLine("error", "Unable to record that authorization. Try again.");
      setBusy(false);
    }
  }

  async function handleSubmit(e, overrideText) {

    e.preventDefault();
    const text = (overrideText === undefined ? input : overrideText).trim();
    if (!text || busy) return;

    if (pendingConfirm) {
      setInput("");
      const confirmed = /^y(es)?$/i.test(text);
      const target = pendingConfirm.target;
      const originalText = pendingConfirm.text;
      const requiresUpload = Boolean(pendingConfirm.requiresUpload);
      setPendingConfirm(null);
      if (overrideText === undefined) {
        pushLine("user", text);
      } else if (confirmed) {
        pushLine("system", "Permission confirmed.");
      }
      if (!confirmed) {
        pushLine("system", "Okay, not running that.");
        return;
      }
      setAuthorizationForm({ text: originalText, target, requiresUpload });
      setAuthorizationType("bug_bounty");
      setAuthorizationReference("");
      return;
    }

    pushLine("user", text);

    if (!sessionId) {
      pushLine("error", "Still setting up your session — your command is still in the editor. Try again in a second.");
      return;
    }

    setInput("");
    setBusy(true);
    try {
      const resp = await fetch(`${API_BASE}/api/parse`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      const data = await resp.json().catch(() => ({}));
      setBusy(false);

      if (!resp.ok || !data.ok) {
        pushLine("error", data.message || ("The server could not understand that command (HTTP " + resp.status + ")."));
        return;
      }

      if (data.local_only) {
        pushLine(
          "error",
          "This tool requires local credentials or machine resources and cannot run on OPOSITE hosted workers. Run it from a local OPOSITE installation."
        );
        return;
      }

      if (data.requires_upload && uploadedFiles.length === 0) {
        pushLine(
          "error",
          "This tool analyses local files. Attach the project files or select a folder, then run the command again."
        );
        return;
      }

      if (uploadedFiles.length > 0 && !data.requires_upload) {
        pushLine("system", "The selected attachments are not needed for this command and will not be uploaded.");
      }

      if (data.needs_authorization) {
        pushLine(
          "system",
          `"${data.description}" — this actively checks ${data.target}. Before continuing, confirm that this exact target is authorized. You can use your own asset, a bug-bounty programme, an authorized client, or a local lab.`
        );
        setPendingConfirm({ text, target: data.target, requiresUpload: data.requires_upload });
        return;
      }

      await runIntent(text, Boolean(data.requires_upload));
    } catch (e) {
      setBusy(false);
      pushLine("error", "Couldn't reach the server — it may be waking up. Try again in a moment.");
    }
  }

  return (
    <div className="ide">
      <Head>
        <title>OPOSITE — dashboard</title>
        <link rel="manifest" href="/manifest.json" />
        <link rel="icon" type="image/png" href="/favicon.png" />
        <link rel="apple-touch-icon" href="/apple-touch-icon.png" />
        <meta name="theme-color" content="#1e1e1e" />
        <meta name="apple-mobile-web-app-capable" content="yes" />
        <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
        <meta name="apple-mobile-web-app-title" content="OPOSITE" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="true" />
        <link
          href="https://fonts.googleapis.com/css2?family=Work+Sans:wght@400;500;600&display=swap"
          rel="stylesheet"
        />
      </Head>

      {/* Title bar, like an editor window */}
      <div className="titlebar">
        <button
          type="button"
          className="explorer-toggle"
          onClick={() => setExplorerOpen((v) => !v)}
          aria-label="Toggle tool explorer"
          aria-expanded={explorerOpen}
        >
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path d="M1 3h14M1 8h14M1 13h14" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
        </button>
        <div className="dots" aria-hidden="true">
          <span className="dot dot-red" />
          <span className="dot dot-amber" />
          <span className="dot dot-green" />
        </div>
        <span className="titlebar-name">OPOSITE — terminal.ops</span>
        <Link href="/" className="titlebar-exit">
          ← Back
        </Link>
      </div>

      <div className="ide-body">
        {/* Activity bar (left rail) */}
        <div className="activity-bar">
          <button
            type="button"
            className={"activity-icon" + (explorerOpen ? " active" : "")}
            onClick={() => setExplorerOpen((v) => !v)}
            aria-label="Tools explorer"
            title="Tools"
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M4 4h7l2 2h7v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1Z"
                stroke="currentColor"
                strokeWidth="1.5"
              />
            </svg>
            <span>Tools</span>
          </button>
          <button
            type="button"
            className={"activity-icon" + (helpOpen ? " active" : "")}
            onClick={() => setHelpOpen((v) => !v)}
            aria-label="Help"
            title="Help"
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.5" />
              <path
                d="M9.6 9.3c.3-1 1.1-1.8 2.4-1.8 1.4 0 2.4.9 2.4 2 0 1.6-2.2 1.6-2.4 3.2M12 17v.1"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="round"
              />
            </svg>
            <span>Commands</span>
          </button>
        </div>

        {/* Explorer side panel — the tool catalog, VS Code file-tree style */}
        <aside className={"explorer" + (explorerOpen ? " open" : "")}>
          <div className="explorer-head">
            <span>TOOLS</span>
            <button type="button" className="explorer-close" onClick={() => setExplorerOpen(false)} aria-label="Close">
              ×
            </button>
          </div>
          <div className="explorer-tabs">
            <button className={"etab" + (tab === "standard" ? " active" : "")} onClick={() => setTab("standard")}>
              standard/ <span>{CATALOG.standard.length}</span>
            </button>
            <button className={"etab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
              pro/ <span>{CATALOG.pro.length}</span>
            </button>
            <button className={"etab" + (tab === "pro_max" ? " active" : "")} onClick={() => setTab("pro_max")}>
              pro-max/ <span>{CATALOG.pro_max.length}</span>
            </button>
          </div>
          <div className="explorer-search">
            <input
              type="text"
              value={toolQuery}
              onChange={(e) => setToolQuery(e.target.value)}
              placeholder="search a tool, e.g. nmap"
              aria-label="Search tools"
            />
          </div>
          <div className="explorer-tree">
            {groupByCategory(
              CATALOG[tab].filter((name) => name.toLowerCase().includes(toolQuery.trim().toLowerCase()))
            ).map(([cat, names]) => (
              <details key={cat} open>
                <summary>{cat}</summary>
                <ul>
                  {names.map((name) => (
                    <li key={name}>
                      <div className="tool-entry">
                        <button type="button" className="tool-row" title={"Use " + name} onClick={() => setInput(TOOL_HELP[name]?.example || name)}>
                          {name}
                        </button>
                        <button type="button" className="tool-help-trigger" title={"Help for " + name} aria-label={"Help for " + name} onClick={() => { setToolCommandQuery(""); setToolHelp(name); }}>Help</button>
                      </div>
                    </li>
                  ))}
                </ul>
              </details>
            ))}
            {toolQuery.trim() && CATALOG[tab].filter((name) => name.toLowerCase().includes(toolQuery.trim().toLowerCase())).length === 0 ? (
              <p className="explorer-empty">No tool matches &ldquo;{toolQuery}&rdquo; in {tab}.</p>
            ) : null}
          </div>
        </aside>
        {explorerOpen ? <div className="scrim" onClick={() => setExplorerOpen(false)} aria-hidden="true" /> : null}

        {authorizationForm ? (
          <div className="tool-help-backdrop" onClick={() => {
            if (busy) return;
            setAuthorizationForm(null);
            setAuthorizationReference("");
            pushLine("system", "Authorization cancelled. No scan was run.");
          }}>
            <section
              className="tool-help-card authorization-modal"
              role="dialog"
              aria-modal="true"
              aria-label="Confirm target authorization"
              onClick={(event) => event.stopPropagation()}
            >
              <div className="tool-help-head">
                <span className="tool-help-count">AUTHORIZATION REQUIRED</span>
                <button
                  type="button"
                  className="help-close"
                  disabled={busy}
                  onClick={() => {
                    setAuthorizationForm(null);
                    setAuthorizationReference("");
                    pushLine("system", "Authorization cancelled. No scan was run.");
                  }}
                  aria-label="Close"
                >×</button>
              </div>
              <h3>Confirm permission to test {authorizationForm.target}</h3>
              <p className="tool-help-desc">
                Choose the basis that gives you permission to assess this exact target. OPOSITE records your statement; it does not independently verify programme scope.
              </p>
              <form onSubmit={submitAuthorization}>
                <label className="tool-help-label" htmlFor="authorization-type">Authorization basis</label>
                <select
                  id="authorization-type"
                  className="tool-help-command-search"
                  value={authorizationType}
                  onChange={(event) => setAuthorizationType(event.target.value)}
                  disabled={busy}
                >
                  <option value="asset">My own asset</option>
                  <option value="bug_bounty">Bug-bounty programme</option>
                  <option value="client">Authorized client</option>
                  <option value="lab">Local lab</option>
                </select>
                <label className="tool-help-label" htmlFor="authorization-reference">
                  {authorizationType === "bug_bounty" ? "Programme URL or scope reference" : "Reference (optional)"}
                </label>
                <input
                  id="authorization-reference"
                  className="tool-help-command-search"
                  type="text"
                  value={authorizationReference}
                  onChange={(event) => setAuthorizationReference(event.target.value)}
                  placeholder={authorizationType === "bug_bounty" ? "https://program.example/scope" : "Contract, ticket, or lab reference"}
                  required={authorizationType === "bug_bounty"}
                  disabled={busy}
                />
                <div className="authorization-actions">
                  <button type="submit" className="send-btn" disabled={busy}>
                    {busy ? "Saving…" : "Record permission · Continue"}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost"
                    disabled={busy}
                    onClick={() => {
                      setAuthorizationForm(null);
                      setAuthorizationReference("");
                      pushLine("system", "Authorization cancelled. No scan was run.");
                    }}
                  >Cancel</button>
                </div>
              </form>
            </section>
          </div>
        ) : null}

        {activeRun ? (
          <div className="authorization-card active-run-card" role="status" aria-live="polite">
            <div>
              <strong>{activeRun.status === "interrupted" ? "Previous task status unknown" : "Task running"}</strong>
              <span>{activeRun.text}</span>
              <span>{activeRun.status === "interrupted"
                ? "The browser cannot reconnect to this run yet. Check its server log before retrying."
                : "Keep this page open. OPOSITE will preserve this terminal while the request runs."}</span>
            </div>
            {activeRun.status === "interrupted" ? (
              <button type="button" className="btn-ghost" onClick={() => setActiveRun(null)}>Dismiss</button>
            ) : null}
          </div>
        ) : null}

        {toolHelp ? (
          <div className="tool-help-backdrop" onClick={() => setToolHelp(null)} aria-hidden="true" />
        ) : null}
        {toolHelp && TOOL_HELP[toolHelp] ? (() => {
          const info = TOOL_HELP[toolHelp];
          const paused = PAUSED_TOOL_NAMES.has(toolHelp);
          const localOnly = LOCAL_ONLY_TOOL_NAMES.has(toolHelp);
          const unavailable = paused || localOnly;
          const operations = TOOL_OPERATIONS[toolHelp] || null;
          const commands = unavailable ? [] : (TOOL_COMMANDS[toolHelp] || [info.example]);
          const examples = unavailable ? [] : (operations || buildToolHelpExamples(toolHelp, info, commands));
          const visibleExamples = examples.filter((example) =>
            (example.label + " " + example.explanation + " " + example.command)
              .toLowerCase().includes(toolCommandQuery.trim().toLowerCase())
          );
          const helpDescription = localOnly ? "This tool needs local machine credentials, a local cluster context, or a local daemon. It is not executable from the hosted OPOSITE website." : getToolHelpDescription(toolHelp, info);
          return (
            <div className="tool-help-backdrop" onClick={() => { setToolHelp(null); setToolCommandQuery(""); }}>
              <section className="tool-help-card" role="dialog" aria-modal="true" aria-label={"Commands for " + toolHelp} onClick={(event) => event.stopPropagation()}>
                <div className="tool-help-head">
                  <div className="tool-help-status">
                    <span className={"risk-pill " + (unavailable ? "" : "risk-" + info.risk)}>{paused ? "PAUSED" : localOnly ? "LOCAL ONLY" : info.risk}</span>
                    <span className="tool-help-count">{paused ? "Not executable" : localOnly ? "Requires local execution" : operations ? `${operations.length} supported operations` : "One supported check"}</span>
                  </div>
                  <button type="button" className="help-close" onClick={() => { setToolHelp(null); setToolCommandQuery(""); }} aria-label="Close">×</button>
                </div>
                <h3>{toolHelp}</h3>
                <div className="tool-help-overview">
                  <p className="tool-help-label">What this tool does</p>
                  <p className="tool-help-desc">{helpDescription}</p>
                  <p className="tool-help-scope">
                    The examples below are operations currently connected through OPOSITE. Different wording may map to the same operation; unsupported modes are not silently applied.
                  </p>
                </div>
                {paused ? (
                  <p className="tool-help-paused">This tool is paused and cannot currently be run. No executable examples are offered.</p>
                ) : localOnly ? (
                  <p className="tool-help-paused">This tool is local-only and is disabled on the hosted website. It needs credentials, a local cluster context, or a local daemon that must not be shared with OPOSITE cloud workers.</p>
                ) : (
                  <>
                    {UPLOAD_REQUIRED_TOOL_NAMES.has(toolHelp) ? (
                      <p className="tool-help-note">Attach the matching project folder or file before running this command. The target path must match a path inside the uploaded workspace.</p>
                    ) : null}
                    <p className="tool-help-label">{operations ? "Supported operations" : "Examples of when to use it"}</p>
                    <input
                      className="tool-help-command-search"
                      type="search"
                      value={toolCommandQuery}
                      onChange={(event) => setToolCommandQuery(event.target.value)}
                      placeholder="Search examples or use cases…"
                      aria-label={"Search examples for " + toolHelp}
                    />
                    <div className="tool-help-command-list">
                      {visibleExamples.length ? visibleExamples.map((example, index) => (
                        <div className="tool-help-command-item tool-help-use-case" key={toolHelp + "-example-" + index}>
                          <div className="tool-help-example-copy">
                            <strong>{example.label}</strong>
                            <p>{example.explanation}</p>
                            <code>{example.command}</code>
                          </div>
                          <div className="tool-help-command-actions">
                            <button type="button" className="send-btn" onClick={() => {
                              setInput(example.command);
                              setToolHelp(null);
                              setToolCommandQuery("");
                              setExplorerOpen(false);
                            }}>Use</button>
                            <button type="button" className="btn-ghost" onClick={() => {
                              if (navigator.clipboard?.writeText) navigator.clipboard.writeText(example.command).catch(() => {});
                            }}>Copy</button>
                          </div>
                        </div>
                      )) : <p className="tool-help-empty">No examples match “{toolCommandQuery}”.</p>}
                    </div>
                    <p className="tool-help-note">These examples all run the same supported check. Replace sample targets or files with ones you are authorized to assess. Choosing Use only fills the terminal; nothing runs until you press Run.</p>
                  </>
                )}
              </section>
            </div>
          );
        })() : null}

        {/* Main editor pane */}
        <main className="editor-pane">
          <div className="tab-bar">
            <div className="file-tab active">
              <span className="file-dot" />
              terminal.ops
            </div>
            <button
              type="button"
              className="refresh-btn"
              onClick={() => window.location.reload()}
              title="Refresh OPOSITE to load the latest update"
              aria-label="Refresh OPOSITE to load the latest update"
            >
              <span aria-hidden="true">↻</span>
              Refresh
            </button>
          </div>

          <div className="editor-surface">
            <input
              ref={filePickerRef}
              type="file"
              multiple
              hidden
              onChange={handleAttachmentChange}
              aria-label="Choose project files"
            />
            <input
              ref={folderPickerRef}
              type="file"
              multiple
              webkitdirectory=""
              hidden
              onChange={handleAttachmentChange}
              aria-label="Choose a project folder"
            />

            <form onSubmit={handleSubmit} className="input-row" aria-label="Command editor">
              <span className="gutter" aria-hidden="true">&gt;</span>
              <textarea
                className="terminal-input command-editor"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
                    event.preventDefault();
                    handleSubmit(event);
                  }
                }}
                rows={2}
                placeholder={pendingConfirm ? "Use the authorization buttons below" : "Write or edit a command in plain English…"}
                disabled={busy}
                autoComplete="off"
                spellCheck="false"
                autoFocus
                aria-label="Command editor. Press Enter to run, or Shift plus Enter for a new line."
              />
              <button type="submit" className="send-btn" disabled={busy || !input.trim()} aria-label="Run command">
                {busy ? "Running…" : "Run"}
              </button>
            </form>
            <p className="editor-hint">Edit the command before running · Enter to run · Shift + Enter for a new line</p>

            {pendingConfirm ? (
              <div className="authorization-card" role="group" aria-label="Target authorization">
                <div><strong>Permission required</strong><span>Confirm that {pendingConfirm.target} is explicitly in your authorized scope. DNS ownership is not required.</span></div>
                <div className="authorization-actions">
                  <button type="button" className="send-btn" disabled={busy} onClick={(e) => handleSubmit(e, "yes")}>I have permission · Continue</button>
                  <button type="button" className="btn-ghost" disabled={busy} onClick={(e) => handleSubmit(e, "no")}>Cancel</button>
                </div>
              </div>
            ) : null}
            <div className="attachment-bar">
              <button
                type="button"
                className="attach-btn"
                onClick={() => filePickerRef.current && filePickerRef.current.click()}
                disabled={busy}
              >
                + Files
              </button>
              <button
                type="button"
                className="attach-btn"
                onClick={() => folderPickerRef.current && folderPickerRef.current.click()}
                disabled={busy}
              >
                + Folder
              </button>
              <span className="attachment-hint">For code, dependency, mobile-app and hash-file checks · 20 MB max</span>
              {uploadedFiles.length > 0 ? (
                <button type="button" className="clear-attachments" onClick={() => setUploadedFiles([])} disabled={busy}>
                  Clear
                </button>
              ) : null}
            </div>
            {uploadedFiles.length > 0 ? (
              <div className="attachment-list" aria-label="Attached files">
                <div className="attachment-summary">
                  {uploadedFiles.length} file(s) · {formatBytes(uploadedFiles.reduce((sum, item) => sum + item.file.size, 0))}
                </div>
                {uploadedFiles.map((item) => (
                  <div className="attachment-item" key={item.path}>
                    <span className="attachment-name" title={item.path}>{item.path}</span>
                    <button
                      type="button"
                      className="remove-attachment"
                      onClick={() => removeAttachment(item.path)}
                      disabled={busy}
                      aria-label={"Remove " + item.path}
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
            ) : null}

            {preview ? (
              <div className="preview-line">
                Looks like: <strong>{preview.tool}</strong> · {preview.description} ({preview.risk})
              </div>
            ) : null}

            <div className="example-chips">
              {EXAMPLES.map((ex) => (
                <button key={ex} type="button" className="chip" onClick={() => setInput(ex)} disabled={busy}>
                  {ex}
                </button>
              ))}
            </div>

            <div className="history" ref={historyRef}>
              {lines.map((line, i) => (
                <div key={i} className={"line line-" + line.kind}>
                  {line.kind === "user" ? <span className="gutter">&gt; </span> : null}
                  {line.text}
                </div>
              ))}
            </div>
          </div>

          {helpOpen ? (
            <div className="help-panel help-command-library" role="dialog" aria-label="OPOSITE command library">
              <div className="help-panel-head">
                <div>
                  <h3>Command library</h3>
                  <p className="help-library-subtitle">Browse commands for all 106 registered tools. Choose one to load it into the terminal, then edit it before running.</p>
                </div>
                <button type="button" className="help-close" onClick={() => setHelpOpen(false)} aria-label="Close">×</button>
              </div>
              <input
                className="help-library-search"
                value={helpQuery}
                onChange={(e) => setHelpQuery(e.target.value)}
                placeholder="Search tools or commands…"
                aria-label="Search command library"
              />
              <div className="help-library-list">
                {["standard", "pro", "pro_max"].map((tier) => {
                  const tierNames = CATALOG[tier].filter((name) => {
                    const info = TOOL_HELP[name];
                    const haystack = name + " " + (info?.description || "") + " " + (info?.example || "");
                    return haystack.toLowerCase().includes(helpQuery.trim().toLowerCase());
                  });
                  return (
                    <section className="help-tier" key={tier}>
                      <h4>{tier === "pro_max" ? "PRO MAX" : tier.toUpperCase()} <span>{tierNames.length} tools</span></h4>
                      {tierNames.map((name) => {
                        const info = TOOL_HELP[name];
                        if (!info) return null;
                        const paused = PAUSED_TOOL_NAMES.has(name);
                        const localOnly = LOCAL_ONLY_TOOL_NAMES.has(name);
                        const unavailable = paused || localOnly;
                        const commands = unavailable ? [] : [info.example];
                        return (
                          <details className="help-tool" key={name}>
                            <summary><strong>{name}</strong><span className={"risk-pill " + (unavailable ? "" : "risk-" + info.risk)}>{paused ? "paused" : localOnly ? "local only" : info.risk}</span></summary>
                            <p>{paused ? "Not currently executable. A required safety or maintenance gate has not been completed." : localOnly ? "Not executable on the hosted website. Requires a local machine, local credentials, or a local daemon/cluster context." : info.description}</p>
                            <div className="help-command-list">
                              {commands.map((command, index) => (
                                <div className="help-command" key={command}>
                                  <code>{command}</code>
                                  <div>
                                    <button type="button" disabled={unavailable} onClick={() => { setInput(command); setHelpOpen(false); }}>Use</button>
                                    <button type="button" onClick={() => { if (navigator.clipboard?.writeText) navigator.clipboard.writeText(command).catch(() => {}); }}>Copy</button>
                                  </div>
                                </div>
                              ))}
                            </div>
                            <p className="help-edit-hint">After choosing a command, change the target or wording in the terminal. Nothing runs until you press Run.</p>
                          </details>
                        );
                      })}
                    </section>
                  );
                })}
              </div>
              <p className="help-policy-note">Only test systems you own or are explicitly authorized to assess. <Link href="/legal" className="inline-link">Read the policy</Link>.</p>
            </div>
          ) : null}
        </main>
      </div>

      {/* Status bar, like VS Code's bottom bar */}
      <div className="statusbar">
        <span className="status-item">
          <span className={"status-dot" + (sessionId ? " on" : "")} />
          {sessionId ? "session ready" : API_BASE ? "connecting…" : "offline"}
        </span>
        <span className="status-item status-right">OPOSITE · plain-English security testing</span>
      </div>

      <style jsx global>{`
        :root {
          --ide-bg: #1e1e1e;
          --ide-panel: #181818;
          --ide-sidebar: #181818;
          --ide-border: #2d2d2d;
          --ide-text: #d4d4d4;
          --ide-muted: #8a8a8a;
          --gold: #c7a033;
          --gold-bright: #e9c96c;
        }
        * {
          box-sizing: border-box;
        }
        html,
        body {
          margin: 0;
          background: var(--ide-bg);
          color: var(--ide-text);
          height: 100%;
        }
        body {
          font-family: "Work Sans", -apple-system, BlinkMacSystemFont, sans-serif;
          -webkit-font-smoothing: antialiased;
          overflow: hidden;
        }
        #__next {
          height: 100%;
        }

        .ide {
          height: 100vh;
          height: 100dvh;
          display: flex;
          flex-direction: column;
          background: var(--ide-bg);
        }

        .titlebar {
          display: flex;
          align-items: center;
          gap: 10px;
          padding: 0 10px;
          height: 38px;
          flex-shrink: 0;
          background: #2d2d2d;
          border-bottom: 1px solid var(--ide-border);
          font-size: 0.82rem;
          color: var(--ide-muted);
        }
        .explorer-toggle {
          background: transparent;
          border: none;
          color: var(--ide-muted);
          cursor: pointer;
          padding: 4px;
          display: flex;
        }
        .dots {
          display: none;
          gap: 7px;
        }
        @media (min-width: 640px) {
          .dots {
            display: flex;
          }
        }
        .dot {
          width: 10px;
          height: 10px;
          border-radius: 50%;
          display: inline-block;
        }
        .dot-red {
          background: #e25950;
        }
        .dot-amber {
          background: #e2b350;
        }
        .dot-green {
          background: #6aa860;
        }
        .titlebar-name {
          flex: 1;
          text-align: center;
          color: var(--ide-muted);
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }
        .titlebar-exit {
          color: var(--ide-muted);
          text-decoration: none;
          font-size: 0.8rem;
          padding: 4px 8px;
          border-radius: 5px;
          flex-shrink: 0;
        }
        .titlebar-exit:hover {
          color: var(--gold-bright);
          background: rgba(255, 255, 255, 0.05);
        }

        .ide-body {
          flex: 1;
          min-height: 0;
          display: flex;
          position: relative;
        }

        .activity-bar {
          width: 78px;
          flex-shrink: 0;
          background: #202020;
          border-right: 1px solid var(--ide-border);
          display: flex;
          flex-direction: column;
          align-items: center;
          gap: 6px;
          padding: 10px 4px 0;
        }
        @media (max-width: 640px) {
          .activity-bar {
            width: 52px;
            padding-left: 3px;
            padding-right: 3px;
          }
          .activity-icon {
            width: 44px;
            min-height: 48px;
          }
          .explorer {
            left: 52px;
          }
          .input-row {
            gap: 7px;
            padding: 8px;
          }
          .input-row .send-btn {
            padding-left: 10px;
            padding-right: 10px;
          }
          .command-editor {
            min-height: 3.2em;
          }
        }
        .activity-icon {
          width: 68px;
          min-height: 54px;
          padding: 7px 2px 5px;
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          gap: 4px;
          background: transparent;
          border: none;
          color: var(--ide-muted);
          cursor: pointer;
          border-left: 2px solid transparent;
          border-radius: 6px;
          font: inherit;
        }
        .activity-icon span {
          display: block;
          font-size: 9px;
          line-height: 1.1;
          letter-spacing: .02em;
          white-space: nowrap;
        }
        .activity-icon.active {
          color: var(--gold-bright);
          border-left-color: var(--gold);
        }
        .activity-icon:hover {
          color: var(--ide-text);
        }

        .explorer {
          width: 0;
          overflow: hidden;
          background: var(--ide-sidebar);
          border-right: 1px solid var(--ide-border);
          flex-shrink: 0;
          display: flex;
          flex-direction: column;
          transition: width 0.15s ease;
        }
        .explorer.open {
          width: min(280px, 78vw);
        }
        @media (min-width: 980px) {
          .explorer {
            width: 0;
            position: static;
          }
          .scrim {
            display: none;
          }
        }
        @media (max-width: 979px) {
          .explorer {
            position: fixed;
            top: 38px;
            bottom: 22px;
            left: 78px;
            z-index: 30;
            box-shadow: 20px 0 40px rgba(0, 0, 0, 0.4);
          }
        }
        .scrim {
          position: fixed;
          inset: 38px 0 22px 0;
          background: rgba(0, 0, 0, 0.35);
          z-index: 25;
        }
        .explorer-head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 10px 14px;
          font-size: 0.72rem;
          letter-spacing: 0.06em;
          color: var(--ide-muted);
          flex-shrink: 0;
        }
        .explorer-close {
          background: transparent;
          border: none;
          color: var(--ide-muted);
          font-size: 1rem;
          cursor: pointer;
          display: none;
        }
        @media (max-width: 979px) {
          .explorer-close {
            display: block;
          }
        }
        .explorer-tabs {
          display: flex;
          gap: 2px;
          padding: 0 8px 8px;
          flex-shrink: 0;
        }
        .etab {
          flex: 1;
          background: transparent;
          border: 1px solid var(--ide-border);
          color: var(--ide-muted);
          font: inherit;
          font-size: 0.78rem;
          padding: 6px 8px;
          cursor: pointer;
          border-radius: 4px;
          font-family: Consolas, "SF Mono", Menlo, monospace;
        }
        .etab.active {
          color: var(--gold-bright);
          border-color: var(--gold);
          background: rgba(199, 160, 51, 0.08);
        }
        .explorer-search {
          padding: 0 8px 8px;
          flex-shrink: 0;
        }
        .explorer-search input {
          width: 100%;
          background: #141414;
          border: 1px solid var(--ide-border);
          color: var(--ide-text);
          font: inherit;
          font-size: 0.78rem;
          padding: 7px 10px;
          border-radius: 5px;
          outline: none;
        }
        .explorer-search input:focus {
          border-color: var(--gold);
        }
        .explorer-search input::placeholder {
          color: var(--ide-muted);
        }
        .explorer-empty {
          color: var(--ide-muted);
          font-size: 0.78rem;
          padding: 10px 8px;
        }
        .explorer-tree {
          flex: 1;
          overflow-y: auto;
          padding: 4px 6px 16px;
          font-size: 0.8rem;
        }
        .explorer-tree details {
          margin-bottom: 2px;
        }
        .explorer-tree summary {
          cursor: pointer;
          padding: 6px 8px;
          color: var(--gold-bright);
          font-size: 0.72rem;
          letter-spacing: 0.03em;
          list-style: none;
          user-select: none;
        }
        .explorer-tree summary::-webkit-details-marker {
          display: none;
        }
        .explorer-tree summary::before {
          content: "▸ ";
          display: inline-block;
          width: 12px;
        }
        .explorer-tree details[open] > summary::before {
          content: "▾ ";
        }
        .explorer-tree ul {
          list-style: none;
          margin: 0;
          padding: 0 0 4px 22px;
        }
        .explorer-tree li {
          padding: 0;
          border-radius: 4px;
        }
        .tool-entry {
          display: flex;
          align-items: center;
          gap: 3px;
          min-width: 0;
        }
        .tool-row {
          display: block;
          width: 100%;
          text-align: left;
          background: transparent;
          border: none;
          font: inherit;
          padding: 5px 6px;
          color: var(--ide-text);
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
          border-radius: 4px;
          cursor: pointer;
        }
        .tool-row:hover {
          background: rgba(255, 255, 255, 0.05);
          color: var(--gold-bright);
        }
        .tool-help-trigger {
          width: 22px;
          height: 22px;
          flex: 0 0 22px;
          border: 1px solid var(--ide-border);
          border-radius: 50%;
          background: transparent;
          color: var(--ide-muted);
          font: inherit;
          font-size: 0.72rem;
          font-weight: 600;
          cursor: pointer;
          line-height: 1;
        }
        .tool-help-trigger:hover {
          border-color: var(--gold);
          color: var(--gold-bright);
        }
        .authorization-card {
          display: flex;
          flex-wrap: wrap;
          align-items: center;
          justify-content: space-between;
          gap: 10px;
          margin-top: 10px;
          padding: 12px;
          border: 1px solid rgba(199, 160, 51, 0.35);
          border-radius: 8px;
          background: rgba(199, 160, 51, 0.06);
          font-family: "Work Sans", sans-serif;
          flex-shrink: 0;
        }
        .authorization-card strong,
        .authorization-card span {
          display: block;
        }
        .authorization-card strong {
          margin-bottom: 3px;
          color: var(--gold-bright);
          font-size: 0.8rem;
        }
        .authorization-card span {
          color: var(--ide-muted);
          font-size: 0.75rem;
          line-height: 1.4;
        }
        .authorization-actions {
          display: flex;
          flex-wrap: wrap;
          gap: 7px;
        }

        .tool-help-backdrop {
          position: fixed;
          inset: 0;
          background: rgba(0, 0, 0, 0.45);
          z-index: 39;
        }
        .authorization-modal { max-height: 88dvh; overflow-y: auto; }
        .authorization-modal form { display: grid; gap: 6px; margin-top: 12px; }
        .authorization-modal .authorization-actions { margin-top: 8px; }
        .active-run-card { align-items: flex-start; }
        .active-run-card > div { min-width: 0; flex: 1; }
        .active-run-card span { overflow-wrap: anywhere; }
        .tool-help-card {
          position: fixed;
          left: 50%;
          top: 50%;
          transform: translate(-50%, -50%);
          z-index: 40;
          width: min(420px, calc(100vw - 32px));
          background: #242424;
          border: 1px solid var(--ide-border);
          border-radius: 10px;
          padding: 18px 20px;
          box-shadow: 0 30px 70px -20px rgba(0, 0, 0, 0.8);
        }
        .tool-help-head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          margin-bottom: 8px;
        }
        .tool-help-card h3 {
          margin: 0 0 8px;
          font-size: 1rem;
          color: var(--ide-text);
        }
        .tool-help-desc {
          margin: 0 0 14px;
          color: var(--ide-muted);
          font-size: 0.85rem;
          line-height: 1.5;
        }
        .tool-help-label {
          margin: 0 0 6px;
          color: var(--ide-muted);
          font-size: 0.72rem;
          letter-spacing: 0.03em;
        }
        .tool-help-overview {
          flex-shrink: 0;
          margin-bottom: 12px;
          padding: 10px 11px;
          border: 1px solid var(--ide-border);
          border-radius: 7px;
          background: #1b1b1b;
        }
        .tool-help-overview .tool-help-label { color: var(--gold-bright); }
        .tool-help-overview .tool-help-desc { margin-bottom: 7px; }
        .tool-help-scope, .tool-help-example-copy p {
          margin: 0;
          color: var(--ide-muted);
          font-size: 0.75rem;
          line-height: 1.45;
        }
        .tool-help-example-copy { min-width: 0; flex: 1; display: grid; gap: 5px; }
        .tool-help-example-copy strong { color: var(--ide-text); font-size: 0.78rem; }
        .tool-help-example-copy code { display: block; margin-top: 2px; }
        .tool-help-example {
          font-family: Consolas, "SF Mono", Menlo, monospace;
          font-size: 0.86rem;
          color: var(--gold-bright);
          background: #1a1a1a;
          border: 1px solid var(--ide-border);
          border-radius: 6px;
          padding: 10px 12px;
          margin-bottom: 14px;
          word-break: break-word;
        }
        .tool-help-actions {
          display: flex;
          gap: 8px;
        }
        .btn-ghost {
          background: transparent;
          border: 1px solid var(--ide-border);
          color: var(--ide-text);
          font: inherit;
          font-size: 0.78rem;
          padding: 7px 14px;
          border-radius: 6px;
          cursor: pointer;
        }
        .btn-ghost:hover {
          border-color: var(--gold);
          color: var(--gold-bright);
        }
        .risk-pill {
          font-size: 0.68rem;
          font-weight: 600;
          letter-spacing: 0.03em;
          text-transform: uppercase;
          padding: 3px 9px;
          border-radius: 999px;
        }
        .risk-passive {
          background: rgba(106, 168, 96, 0.18);
          color: #8fc77f;
        }
        .risk-active {
          background: rgba(199, 160, 51, 0.18);
          color: var(--gold-bright);
        }
        .risk-intrusive {
          background: rgba(208, 138, 122, 0.18);
          color: #e3a594;
        }

        .editor-pane {
          flex: 1;
          min-width: 0;
          display: flex;
          flex-direction: column;
          background: var(--ide-panel);
          position: relative;
        }
        .tab-bar {
          display: flex;
          height: 34px;
          flex-shrink: 0;
          background: #202020;
          border-bottom: 1px solid var(--ide-border);
        }
        .file-tab {
          display: flex;
          align-items: center;
          gap: 8px;
          padding: 0 16px;
          font-size: 0.8rem;
          color: var(--ide-text);
          background: var(--ide-panel);
          border-right: 1px solid var(--ide-border);
          font-family: Consolas, "SF Mono", Menlo, monospace;
        }
        .refresh-btn {
          display: flex;
          align-items: center;
          gap: 6px;
          margin-left: auto;
          padding: 0 12px;
          border: 0;
          border-left: 1px solid var(--ide-border);
          background: transparent;
          color: var(--ide-muted);
          font: inherit;
          font-size: 0.75rem;
          cursor: pointer;
        }
        .refresh-btn:hover {
          color: var(--gold-bright);
          background: #292929;
        }
        .refresh-btn:focus-visible {
          outline: 1px solid var(--gold);
          outline-offset: -2px;
        }
        .file-dot {
          width: 7px;
          height: 7px;
          border-radius: 50%;
          background: var(--gold);
          flex-shrink: 0;
        }

        .editor-surface {
          flex: 1;
          min-height: 0;
          display: flex;
          flex-direction: column;
          padding: 14px clamp(12px, 3vw, 24px) 10px;
          font-family: Consolas, "SF Mono", Menlo, monospace;
          font-size: clamp(0.84rem, 2.6vw, 0.95rem);
        }

        /* The input sits right at the top, immediately visible — nothing pushes it down. */
        .input-row {
          display: flex;
          align-items: center;
          gap: 10px;
          background: #262626;
          border: 1px solid var(--ide-border);
          border-radius: 8px;
          padding: 10px 14px;
          flex-shrink: 0;
        }
        .editor-hint {
          margin: 5px 2px 0;
          color: var(--ide-muted);
          font-size: 0.68rem;
          line-height: 1.35;
          flex-shrink: 0;
        }
        .input-row:focus-within {
          border-color: var(--gold);
        }
        .gutter {
          color: var(--gold-bright);
          flex-shrink: 0;
        }
        .terminal-input {
          flex: 1;
          background: transparent;
          border: none;
          outline: none;
          color: var(--ide-text);
          font: inherit;
          caret-color: var(--gold);
          min-width: 0;
        }
        .command-editor {
          display: block;
          min-height: 2.8em;
          max-height: 10em;
          padding: 2px 0;
          line-height: 1.5;
          resize: vertical;
          overflow-y: auto;
          white-space: pre-wrap;
          overflow-wrap: anywhere;
        }
        .command-editor:focus-visible {
          outline: none;
        }
        .terminal-input::placeholder {
          color: var(--ide-muted);
          opacity: 0.7;
        }
        .terminal-input:disabled {
          opacity: 0.5;
        }
        .send-btn {
          background: var(--gold);
          color: #1a1304;
          border: none;
          font: inherit;
          font-weight: 600;
          font-size: 0.78rem;
          padding: 7px 14px;
          border-radius: 6px;
          cursor: pointer;
          flex-shrink: 0;
        }
        .send-btn:disabled {
          opacity: 0.4;
          cursor: default;
        }

        .attachment-bar {
          display: flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 8px;
          margin-top: 10px;
          flex-shrink: 0;
        }
        .attach-btn,
        .clear-attachments {
          background: transparent;
          border: 1px solid var(--ide-border);
          color: var(--ide-muted);
          border-radius: 6px;
          padding: 6px 10px;
          font: inherit;
          font-size: 0.74rem;
          cursor: pointer;
        }
        .attach-btn:hover:not(:disabled),
        .clear-attachments:hover:not(:disabled) {
          border-color: var(--gold);
          color: var(--gold-bright);
        }
        .attach-btn:disabled,
        .clear-attachments:disabled,
        .remove-attachment:disabled {
          opacity: 0.45;
          cursor: default;
        }
        .attachment-hint {
          color: var(--ide-muted);
          font-size: 0.7rem;
          line-height: 1.4;
          flex: 1 1 220px;
        }
        .attachment-list {
          display: flex;
          flex-direction: column;
          gap: 4px;
          margin-top: 8px;
          padding: 8px 10px;
          border: 1px solid var(--ide-border);
          border-radius: 7px;
          background: rgba(0, 0, 0, 0.12);
          flex-shrink: 0;
        }
        .attachment-summary {
          color: var(--gold-bright);
          font-size: 0.7rem;
          margin-bottom: 2px;
        }
        .attachment-item {
          display: flex;
          align-items: center;
          gap: 8px;
          min-width: 0;
          color: var(--ide-muted);
          font-size: 0.72rem;
        }
        .attachment-name {
          flex: 1;
          min-width: 0;
          overflow-wrap: anywhere;
        }
        .remove-attachment {
          border: 0;
          background: transparent;
          color: var(--ide-muted);
          font-size: 1rem;
          cursor: pointer;
          padding: 0 4px;
        }
        .remove-attachment:hover {
          color: var(--gold-bright);
        }

        .preview-line {
          margin-top: 8px;
          color: var(--ide-muted);
          font-size: 0.78rem;
          flex-shrink: 0;
        }
        .preview-line strong {
          color: var(--gold-bright);
          font-weight: 500;
        }

        .example-chips {
          display: flex;
          flex-wrap: wrap;
          gap: 8px;
          margin: 10px 0 12px;
          flex-shrink: 0;
        }
        .chip {
          background: transparent;
          border: 1px solid var(--ide-border);
          color: var(--ide-muted);
          font-family: inherit;
          font-size: 0.74rem;
          padding: 5px 10px;
          border-radius: 999px;
          cursor: pointer;
        }
        .chip:hover:not(:disabled) {
          border-color: var(--gold);
          color: var(--gold-bright);
        }
        .chip:disabled {
          opacity: 0.5;
          cursor: default;
        }

        /* History grows downward below the input, in its own scrolling region. */
        .history {
          flex: 1;
          min-height: 0;
          overflow-y: auto;
          border-top: 1px solid var(--ide-border);
          padding-top: 12px;
          line-height: 1.75;
        }
        .line {
          white-space: pre-wrap;
          word-break: break-word;
        }
        .line-hint {
          color: var(--ide-muted);
        }
        .line-user {
          color: var(--ide-text);
        }
        .line-system {
          color: var(--gold-bright);
        }
        .line-error {
          color: #d08a7a;
        }
        .line-result {
          color: var(--ide-text);
        }

        .help-panel {
          position: absolute;
          right: 16px;
          bottom: 16px;
          z-index: 20;
          width: min(320px, calc(100vw - 32px));
          background: #242424;
          border: 1px solid var(--ide-border);
          border-radius: 8px;
          padding: 16px 18px;
          box-shadow: 0 20px 50px -20px rgba(0, 0, 0, 0.7);
        }
        .help-panel-head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          margin-bottom: 8px;
        }
        .help-panel-head h3 {
          margin: 0;
          font-size: 0.95rem;
          font-family: inherit;
        }
        .help-close {
          background: transparent;
          border: none;
          color: var(--ide-muted);
          font-size: 1.1rem;
          cursor: pointer;
          line-height: 1;
        }
        .help-panel ol {
          margin: 0 0 10px;
          padding-left: 18px;
          color: var(--ide-text);
          font-size: 0.82rem;
          line-height: 1.6;
        }
        .help-panel p {
          margin: 0;
          color: var(--ide-muted);
          font-size: 0.78rem;
          line-height: 1.5;
        }
        .inline-link {
          color: var(--gold-bright);
        }

        .statusbar {
          flex-shrink: 0;
          height: 22px;
          background: var(--gold);
          color: #1a1304;
          display: flex;
          align-items: center;
          gap: 16px;
          padding: 0 12px;
          font-size: 0.72rem;
          font-weight: 500;
        }
        .status-item {
          display: flex;
          align-items: center;
          gap: 6px;
          white-space: nowrap;
        }
        .status-right {
          margin-left: auto;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .status-dot {
          width: 6px;
          height: 6px;
          border-radius: 50%;
          background: #8a6a10;
        }
        .status-dot.on {
          background: #1a1304;
        }

        @media (max-width: 480px) {
          .status-right {
            display: none;
          }
        }
        .help-command-library {
          display: flex;
          flex-direction: column;
          max-height: min(82vh, 760px);
          overflow: hidden;
        }
        .help-command-library .help-panel-head { flex-shrink: 0; align-items: flex-start; }
        .help-library-subtitle { margin: 5px 0 0; color: var(--ide-muted); font-size: 0.76rem; line-height: 1.45; }
        .help-library-search { width: 100%; flex-shrink: 0; margin: 10px 0; padding: 10px 12px; color: var(--ide-text); background: #111; border: 1px solid var(--ide-border); border-radius: 6px; font: inherit; }
        .help-library-search:focus { outline: 1px solid var(--gold); border-color: var(--gold); }
        .help-library-list { min-height: 0; overflow-y: auto; padding-right: 3px; }
        .help-tier { margin: 8px 0 16px; }
        .help-tier h4 { display: flex; justify-content: space-between; margin: 8px 0; color: var(--gold-bright); font-size: .72rem; letter-spacing: .08em; }
        .help-tier h4 span { color: var(--ide-muted); font-weight: 400; letter-spacing: 0; }
        .help-tool { border-top: 1px solid var(--ide-border); padding: 8px 2px; }
        .help-tool summary { display: flex; align-items: center; justify-content: space-between; gap: 8px; cursor: pointer; font-size: .8rem; list-style: none; }
        .help-tool summary::-webkit-details-marker { display: none; }
        .help-tool summary:after { content: '+'; color: var(--gold-bright); margin-left: auto; }
        .help-tool[open] summary:after { content: '−'; }
        .help-tool > p { margin: 7px 0; color: var(--ide-muted); font-size: .75rem; line-height: 1.45; }
        .help-command-list { display: grid; gap: 6px; }
        .help-command { display: flex; align-items: center; gap: 8px; padding: 7px; background: #111; border: 1px solid var(--ide-border); border-radius: 5px; }
        .help-command code { flex: 1; min-width: 0; overflow-wrap: anywhere; color: var(--ide-text); font-size: .72rem; }
        .help-command div { display: flex; gap: 4px; flex-shrink: 0; }
        .help-command button { padding: 5px 8px; color: var(--gold-bright); background: transparent; border: 1px solid var(--ide-border); border-radius: 4px; cursor: pointer; font: inherit; font-size: .7rem; }
        .help-command button:hover { border-color: var(--gold); background: rgba(199,160,51,.08); }
        .help-tool .help-edit-hint { margin: 7px 0 2px; font-size: .68rem; }
        .help-policy-note { flex-shrink: 0; margin: 10px 0 0; padding-top: 9px; border-top: 1px solid var(--ide-border); font-size: .72rem; color: var(--ide-muted); }
        @media (max-width: 640px) { .help-command-library { max-height: 88vh; } .help-command { align-items: flex-start; flex-direction: column; } .help-command div { align-self: flex-end; } }


        .tool-help-card { display:flex; flex-direction:column; width:min(620px,calc(100vw - 24px)); max-height:min(88dvh,780px); overflow:hidden; padding:16px; }
        .tool-help-head { flex-shrink:0; }
        .tool-help-status { display:flex; align-items:center; flex-wrap:wrap; gap:9px; }
        .tool-help-count { color:var(--ide-muted); font-size:.72rem; }
        .tool-help-card h3 { flex-shrink:0; margin-top:8px; }
        .tool-help-desc { flex-shrink:0; }
        .tool-help-label { flex-shrink:0; margin:0 0 7px; color:var(--gold-bright); font-size:.76rem; }
        .tool-help-command-search { flex-shrink:0; width:100%; margin:0 0 8px; padding:9px 10px; color:var(--ide-text); background:#141414; border:1px solid var(--ide-border); border-radius:6px; font:inherit; font-size:.78rem; }
        .tool-help-command-search:focus { outline:1px solid var(--gold); border-color:var(--gold); }
        .tool-help-command-list { min-height:0; flex:1; overflow-y:auto; display:grid; align-content:start; gap:6px; padding:1px 3px 8px 0; }
        .tool-help-command-item { display:flex; align-items:center; gap:8px; padding:8px; background:#171717; border:1px solid var(--ide-border); border-radius:6px; }
        .tool-help-command-item code { min-width:0; flex:1; overflow-wrap:anywhere; color:var(--ide-text); font-family:Consolas, "SF Mono", Menlo, monospace; font-size:.74rem; line-height:1.45; }
        .tool-help-command-actions { display:flex; flex-shrink:0; gap:5px; }
        .tool-help-command-actions button { padding:6px 9px; font-size:.72rem; }
        .tool-help-note, .tool-help-paused, .tool-help-empty { flex-shrink:0; margin:8px 0 0; color:var(--ide-muted); font-size:.72rem; line-height:1.45; }
        .tool-help-paused { padding:10px; border:1px solid var(--ide-border); border-radius:6px; }
        @media (max-width:540px) { .tool-help-card { width:calc(100vw - 20px); max-height:88dvh; padding:14px; } .tool-help-command-item { align-items:flex-start; flex-direction:column; } .tool-help-command-actions { align-self:flex-end; } }
      `}</style>
    </div>
  );
}
