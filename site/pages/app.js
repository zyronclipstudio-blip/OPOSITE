import Head from "next/head";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";

const CATALOG = {
  standard: ["API Endpoint Discovery (kiterunner)", "Certificate Chain Analysis (SSLyze)", "Cloud Storage Bucket Check (S3Scanner)", "CMS Detection (CMSeeK)", "Command Injection Testing (commix)", "CORS Misconfiguration Check (Corsy)", "Cross-Site Scripting Test (dalfox)", "Deep OSINT Crawl (Photon)", "Deep Subdomain Discovery (amass)", "Default Credential Scanning (Changeme)", "Directory & File Discovery (ffuf)", "DNS Reconnaissance (dnsrecon)", "Document Metadata Harvesting (metagoofil)", "Drupal Security Scan (droopescan)", "Email Account Discovery (holehe)", "Exposed .git Folder Check (git-dumper)", "Fast Port Scan (naabu)", "Hidden Parameter Discovery (arjun)", "Historical URL Discovery (waybackurls)", "Joomla Security Scan (JoomScan)", "JWT Security Testing (jwt_tool)", "Live Host Probing (httpx)", "NoSQL Injection Testing (NoSQLMap)", "Open Redirect Testing (Oralyzer)", "Origin IP Discovery (CloudFail)", "Port & Service Scan (Nmap)", "Public Info Gathering (theHarvester)", "Quick TLS Check (sslscan)", "robots.txt Analysis (Parsero)", "Secret & Credential Scanning (gitleaks)", "Security Headers Check (shcheck)", "Server-Side Template Injection Testing (tplmap)", "Site Crawling (katana)", "SMB Network Enumeration (enum4linux-ng)", "SQL Injection Testing (sqlmap)", "Subdomain Discovery (Amass / subfinder)", "Subdomain Takeover Check (subzy)", "Technology Fingerprinting (whatweb)", "Templated Vulnerability Scan (Nuclei)", "TLS/SSL Configuration Check (testssl.sh)", "Typosquatting Domain Detection (dnstwist)", "Verified Secret Scanning (TruffleHog)", "Virtual Host Discovery (gobuster)", "Vulnerable JS Library Detection (retire.js)", "WAF Detection (wafw00f)", "Web Server Vulnerability Scan (nikto)", "Website Screenshotting (gowitness)", "WordPress Security Scan (wpscan)", "XXE Testing (XXExploiter)", "ZAP Baseline Scan (OWASP ZAP)"],
  pro: ["Certificate Transparency Lookup (crt.sh)","Dependency Vulnerability Scan (OSV-Scanner)","DNSSEC Check (dig)","Full Active Web App Scan (OWASP ZAP)","Domain Registration Lookup (whois)","Exposed Sensitive File Check (Snallygaster)","Firebase Database Exposure Check (Firebase Scanner)","Full Active Web App Scan (Wapiti)","GitHub Leak Search (GitGraber)","Go Code Security Scan (gosec)","JavaScript Endpoint Discovery (LinkFinder)","Live JavaScript Secret Scan (SecretFinder)","Mail Server User Enumeration (smtp-user-enum)","Node.js Code Security Scan (njsscan)","Passive Parameter Discovery (ParamSpider)","Phone Number OSINT (PhoneInfoga)","Public Exposure Lookup (Shodan InternetDB)","Python Code Security Scan (Bandit)","Rails Code Security Scan (Brakeman)","RDP Configuration Check (rdp-sec-check)","Reflected Parameter Discovery (kxss)","Smart Directory Discovery (Dirhunt)","SSH Configuration Check (ssh-audit)","SSL Labs Grade (ssllabs-scan)","Subdomain Permutation Discovery (altdns)","Ultra-Fast Port Scan (RustScan)","Username OSINT (Sherlock)","VPN/IPSec Endpoint Check (ike-scan)","Web Security Grade (Mozilla Observatory)", "Archived URL Collection (gau)", "Independent Spider Crawl (GoSpider)", "DNS Toolkit Lookup (dnsx)", "WAF Bypass Assessment (WhatWaf)", "Prototype Pollution Check (PPMap)", "Kerberoasting Audit (GetUserSPNs.py)"],
  pro_max: ["API Schema Fuzz Testing (Schemathesis)","AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)","Cloud Security Audit (Prowler)","Container Image Scanning (Trivy)","Credential Audit (Impacket secretsdump)","Docker Host Compliance Check (Docker Bench)","Domain Relationship Mapping (BloodHound collector)","GraphQL Security Check (graphql-cop)","Infrastructure-as-Code Scan (Checkov)","Kubernetes CIS Compliance Check (kube-bench)","Kubernetes Security Scan (kube-hunter)","LDAP Directory Dump (ldapdomaindump)","Login Brute-Forcing (Hydra)","Mobile App Static Scan (mobsfscan)","Multi-Cloud Config Audit (ScoutSuite)","Multi-Cloud Storage Discovery (CloudBrute)","Network Share Enumeration (CrackMapExec)","Out-of-Band Interaction Testing (interactsh)","Password Hash Strength Check (hashcat)","SSRF Testing (SSRFmap)","Static Code Security Scan (Semgrep)"],
};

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
  "Default Credential Scanning (Changeme)": { example: "test example.com for default credentials", description: "Check example.com for default credentials", risk: "active" },
  "Directory & File Discovery (ffuf)": { example: "check example.com for hidden files", description: "Discover exposed directories/files on example.com", risk: "active" },
  "DNS Reconnaissance (dnsrecon)": { example: "check dns records for example.com", description: "Check DNS records for example.com", risk: "passive" },
  "Document Metadata Harvesting (metagoofil)": { example: "find document metadata for example.com", description: "Harvest public document metadata for example.com", risk: "passive" },
  "Drupal Security Scan (droopescan)": { example: "check example.com drupal", description: "Scan example.com for Drupal-specific issues", risk: "active" },
  "Email Account Discovery (holehe)": { example: "check which sites example.com is registered on", description: "Check which services the email example.com is registered on", risk: "passive" },
  "Exposed .git Folder Check (git-dumper)": { example: "check example.com for an exposed git folder", description: "Check example.com for an exposed .git folder", risk: "passive" },
  "Fast Port Scan (naabu)": { example: "do a quick port scan on example.com", description: "Run a quick port scan on example.com", risk: "active" },
  "Hidden Parameter Discovery (arjun)": { example: "find hidden parameters on example.com", description: "Discover hidden parameters on example.com", risk: "active" },
  "Historical URL Discovery (waybackurls)": { example: "find old urls for example.com", description: "Find historical/archived URLs for example.com", risk: "passive" },
  "Joomla Security Scan (JoomScan)": { example: "check example.com for joomla vulnerability", description: "Scan example.com for Joomla-specific issues", risk: "active" },
  "JWT Security Testing (jwt_tool)": { example: "check this jwt example.com", description: "Check JWT token for common weaknesses", risk: "active" },
  "Live Host Probing (httpx)": { example: "check example.com alive", description: "Check if example.com is alive and responding", risk: "passive" },
  "NoSQL Injection Testing (NoSQLMap)": { example: "check example.com for nosql injection", description: "Test example.com for NoSQL injection vulnerabilities", risk: "intrusive" },
  "Open Redirect Testing (Oralyzer)": { example: "check example.com for open redirects", description: "Test example.com for open redirect vulnerabilities", risk: "active" },
  "Origin IP Discovery (CloudFail)": { example: "find the real ip for example.com", description: "Find the origin IP behind example.com", risk: "passive" },
  "Port & Service Scan (Nmap)": { example: "scan example.com for open ports", description: "Scan example.com for open ports and services", risk: "active" },
  "Public Info Gathering (theHarvester)": { example: "find emails for example.com", description: "Gather public emails and hosts for example.com", risk: "passive" },
  "Quick TLS Check (sslscan)": { example: "do a quick tls check for example.com", description: "Run a quick TLS check on example.com", risk: "passive" },
  "robots.txt Analysis (Parsero)": { example: "check robots.txt for example.com", description: "Check robots.txt for example.com", risk: "passive" },
  "Secret & Credential Scanning (gitleaks)": { example: "scan example.com for exposed secrets", description: "Scan example.com repository for leaked secrets/credentials", risk: "passive" },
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
  "Verified Secret Scanning (TruffleHog)": { example: "deep scan example.com for secrets", description: "Deep scan example.com for verified secrets/credentials", risk: "passive" },
  "Virtual Host Discovery (gobuster)": { example: "find virtual hosts on example.com", description: "Discover virtual hosts on example.com", risk: "active" },
  "Vulnerable JS Library Detection (retire.js)": { example: "check example.com for vulnerable js library", description: "Check example.com for vulnerable JavaScript libraries", risk: "passive" },
  "WAF Detection (wafw00f)": { example: "check example.com behind a waf", description: "Check if example.com is behind a WAF", risk: "passive" },
  "Web Server Vulnerability Scan (nikto)": { example: "run a full web scan on example.com", description: "Run a full web server scan against example.com", risk: "active" },
  "Website Screenshotting (gowitness)": { example: "take a screenshot of example.com", description: "Take a screenshot of example.com", risk: "passive" },
  "WordPress Security Scan (wpscan)": { example: "check example.com for wordpress vulnerability", description: "Scan example.com for WordPress-specific issues", risk: "active" },
  "XXE Testing (XXExploiter)": { example: "check example.com for xxe", description: "Test example.com for XXE (XML External Entity) vulnerabilities", risk: "intrusive" },
  "ZAP Baseline Scan (OWASP ZAP)": { example: "run a zap baseline scan on example.com", description: "Run an OWASP ZAP baseline scan against example.com", risk: "active" },
  "API Schema Fuzz Testing (Schemathesis)": { example: "fuzz the api schema at example.com", description: "Generate test cases from the API schema at example.com", risk: "active" },
  "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)": { example: "check aws iam risk", description: "Audit AWS IAM permissions for privilege-escalation risk", risk: "passive" },
  "Certificate Transparency Lookup (crt.sh)": { example: "check certificate transparency for example.com", description: "Look up certificate transparency logs for example.com", risk: "passive" },
  "Cloud Security Audit (Prowler)": { example: "audit my aws account", description: "Audit the connected cloud account for misconfigurations", risk: "passive" },
  "Container Image Scanning (Trivy)": { example: "scan the container image example.com", description: "Scan the container image example.com for vulnerabilities", risk: "passive" },
  "Credential Audit (Impacket secretsdump)": { example: "dump the secrets on example.com", description: "Audit the credentials an account can read on example.com", risk: "active" },
  "Dependency Vulnerability Scan (OSV-Scanner)": { example: "check my dependencies at example.com", description: "Check the dependencies at example.com for known vulnerabilities", risk: "passive" },
  "DNSSEC Check (dig)": { example: "check dnssec for example.com", description: "Check whether DNSSEC is set up for example.com", risk: "passive" },
  "Docker Host Compliance Check (Docker Bench)": { example: "check my docker host", description: "Check the local Docker host's configuration", risk: "passive" },
  "Full Active Web App Scan (OWASP ZAP)": { example: "run a full active web app scan on example.com", description: "Run OWASP ZAP Full Scan against example.com", risk: "intrusive" },
  "Domain Registration Lookup (whois)": { example: "check whois for example.com", description: "Look up registration info for example.com", risk: "passive" },
  "Domain Relationship Mapping (BloodHound collector)": { example: "map the active directory for example.com", description: "Map Active Directory trust relationships for example.com", risk: "active" },
  "Exposed Sensitive File Check (Snallygaster)": { example: "check exposed files on example.com", description: "Check example.com for commonly-exposed sensitive files", risk: "passive" },
  "Firebase Database Exposure Check (Firebase Scanner)": { example: "check example.com's firebase", description: "Check example.com for an exposed Firebase database", risk: "passive" },
  "Full Active Web App Scan (Wapiti)": { example: "run a full web app scan on example.com", description: "Run a full active web app vulnerability scan on example.com", risk: "intrusive" },
  "GitHub Leak Search (GitGraber)": { example: "check github for example.com", description: "Search public GitHub for leaks mentioning example.com", risk: "passive" },
  "Go Code Security Scan (gosec)": { example: "check my go code at example.com", description: "Scan the Go code at example.com for insecure patterns", risk: "passive" },
  "GraphQL Security Check (graphql-cop)": { example: "check example.com graphql", description: "Check example.com's GraphQL endpoint for issues", risk: "passive" },
  "Infrastructure-as-Code Scan (Checkov)": { example: "check my infrastructure code at example.com", description: "Scan the infrastructure config at example.com for security issues", risk: "passive" },
  "JavaScript Endpoint Discovery (LinkFinder)": { example: "find hidden endpoints in example.com's javascript", description: "Find hidden endpoints in example.com's JavaScript", risk: "passive" },
  "Kubernetes CIS Compliance Check (kube-bench)": { example: "check kubernetes compliance for example.com", description: "Check Kubernetes CIS compliance for example.com", risk: "passive" },
  "Kubernetes Security Scan (kube-hunter)": { example: "check example.com for kubernetes issues", description: "Scan a Kubernetes cluster reachable via example.com for security issues", risk: "active" },
  "LDAP Directory Dump (ldapdomaindump)": { example: "dump the ldap for example.com", description: "Dump the readable LDAP directory at example.com", risk: "active" },
  "Live JavaScript Secret Scan (SecretFinder)": { example: "check example.com's javascript for secrets", description: "Check example.com's live JavaScript for leaked secrets", risk: "passive" },
  "Login Brute-Forcing (Hydra)": { example: "test example.com for weak login", description: "Test example.com's login for weak passwords", risk: "intrusive" },
  "Mail Server User Enumeration (smtp-user-enum)": { example: "check mail server users on example.com", description: "Check which usernames the mail server at example.com confirms", risk: "active" },
  "Mobile App Static Scan (mobsfscan)": { example: "check the mobile app at example.com", description: "Scan the mobile app at example.com for insecure code", risk: "passive" },
  "Multi-Cloud Config Audit (ScoutSuite)": { example: "audit my aws config", description: "Audit the connected aws account for misconfigurations", risk: "passive" },
  "Multi-Cloud Storage Discovery (CloudBrute)": { example: "check example.com's cloud storage", description: "Check for exposed cloud storage matching example.com", risk: "passive" },
  "Network Share Enumeration (CrackMapExec)": { example: "check example.com for shared network shares", description: "Enumerate network shares and domain info for example.com", risk: "active" },
  "Node.js Code Security Scan (njsscan)": { example: "check node.js code at example.com", description: "Scan the Node.js code at example.com for insecure patterns", risk: "passive" },
  "Out-of-Band Interaction Testing (interactsh)": { example: "listen for a callback", description: "Generate a one-time callback URL and listen for interactions", risk: "passive" },
  "Passive Parameter Discovery (ParamSpider)": { example: "find archived parameters for example.com", description: "Find archived parameters for example.com", risk: "passive" },
  "Password Hash Strength Check (hashcat)": { example: "check the passwords in example.com", description: "Check how weak the hashes in example.com are", risk: "passive" },
  "Phone Number OSINT (PhoneInfoga)": { example: "look up phone number +1-202-555-0100", description: "Paused until number-specific ownership or consent checks exist. This command is not executable yet.", risk: "passive" },
  "Public Exposure Lookup (Shodan InternetDB)": { example: "check example.com's exposure", description: "Look up example.com's public exposure via Shodan InternetDB", risk: "passive" },
  "Python Code Security Scan (Bandit)": { example: "check my python code at example.com", description: "Scan the Python code at example.com for insecure patterns", risk: "passive" },
  "Rails Code Security Scan (Brakeman)": { example: "check my ruby code at example.com", description: "Scan the Rails code at example.com for insecure patterns", risk: "passive" },
  "RDP Configuration Check (rdp-sec-check)": { example: "check rdp on example.com", description: "Check the RDP configuration on example.com", risk: "passive" },
  "Reflected Parameter Discovery (kxss)": { example: "find reflected params on example.com", description: "Find reflected parameters on example.com", risk: "active" },
  "Smart Directory Discovery (Dirhunt)": { example: "do a smart directory scan on example.com", description: "Run a smart directory search on example.com", risk: "active" },
  "SSH Configuration Check (ssh-audit)": { example: "check ssh on example.com", description: "Check the SSH configuration on example.com", risk: "passive" },
  "SSL Labs Grade (ssllabs-scan)": { example: "get the ssl grade for example.com", description: "Get the SSL Labs grade for example.com", risk: "passive" },
  "SSRF Testing (SSRFmap)": { example: "check example.com for ssrf", description: "Test example.com for server-side request forgery (SSRF)", risk: "intrusive" },
  "Static Code Security Scan (Semgrep)": { example: "check example.com for code issues", description: "Scan the code at example.com for security issues", risk: "passive" },
  "Subdomain Permutation Discovery (altdns)": { example: "find subdomain permutations for example.com", description: "Find subdomain permutations for example.com", risk: "passive" },
  "Ultra-Fast Port Scan (RustScan)": { example: "run an ultra-fast port scan on example.com", description: "Run an ultra-fast port scan on example.com", risk: "active" },
  "Username OSINT (Sherlock)": { example: "check the username example.com", description: "Check where the username example.com has public accounts", risk: "passive" },
  "VPN/IPSec Endpoint Check (ike-scan)": { example: "check example.com for a vpn", description: "Check example.com for an exposed VPN/IPSec service", risk: "passive" },
  "Web Security Grade (Mozilla Observatory)": { example: "get the security grade for example.com", description: "Get the Mozilla Observatory security grade for example.com", risk: "passive" },
  "Archived URL Collection (gau)": { example: "collect archived urls for example.com from multiple sources", description: "Collect archived URLs for example.com from multiple sources", risk: "passive" },
  "Independent Spider Crawl (GoSpider)": { example: "run a spider on example.com", description: "Crawl example.com with an independent crawler", risk: "active" },
  "DNS Toolkit Lookup (dnsx)": { example: "look up all dns records for example.com", description: "Look up DNS records for example.com", risk: "passive" },
  "WAF Bypass Assessment (WhatWaf)": { example: "test example.com for waf bypass", description: "Test whether example.com’s WAF can be bypassed", risk: "active" },
  "Prototype Pollution Check (PPMap)": { example: "check example.com for prototype pollution", description: "Check example.com for prototype pollution", risk: "active" },
  "Kerberoasting Audit (GetUserSPNs.py)": { example: "run a kerberoasting check against example.com", description: "Run a Kerberoasting audit against example.com", risk: "active" },
};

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

  useEffect(() => {
    let cancelled = false;
    const existing = typeof window !== "undefined" ? localStorage.getItem("oposite_session") : null;
    if (existing) {
      setSessionId(existing);
      return;
    }
    if (!API_BASE) return;
    fetch(`${API_BASE}/api/session`, { method: "POST" })
      .then((r) => r.json())
      .then((data) => {
        if (cancelled || !data.ok) return;
        localStorage.setItem("oposite_session", data.session_id);
        setSessionId(data.session_id);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  return sessionId;
}

export default function AppPage() {
  const [tab, setTab] = useState("standard");
  const sessionId = useSession();
  const [explorerOpen, setExplorerOpen] = useState(false);
  const [toolQuery, setToolQuery] = useState("");
  const [toolHelp, setToolHelp] = useState(null);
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
  const [preview, setPreview] = useState(null); // { description, risk } while typing
  const [helpOpen, setHelpOpen] = useState(false);
  const [helpQuery, setHelpQuery] = useState("");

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
    if (pendingConfirm || busy || !API_BASE || input.trim().length < 6) {
      setPreview(null);
      return;
    }
    const timer = setTimeout(() => {
      fetch(`${API_BASE}/api/parse`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: input.trim() }),
      })
        .then((r) => r.json())
        .then((data) => {
          if (data.ok && data.recognized) {
            setPreview({ tool: data.tool, description: data.description, risk: data.risk });
          } else {
            setPreview(null);
          }
        })
        .catch(() => setPreview(null));
    }, 450);
    return () => clearTimeout(timer);
  }, [input, pendingConfirm, busy]);

  async function runIntent(text, includeAttachments = false, permissionConfirmed = false) {
    setBusy(true);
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
      const data = await resp.json();
      if (!data.ok && data.needs_authorization) {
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
  }

  async function handleSubmit(e, overrideText) {
    e.preventDefault();
    const text = (overrideText === undefined ? input : overrideText).trim();
    if (!text || busy) return;
    setInput("");

    if (pendingConfirm) {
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
      const authorizationChoice = window.prompt(
        "Authorization basis: enter asset, bug_bounty, client, or lab.",
        "bug_bounty"
      );
      if (!authorizationChoice) {
        pushLine("system", "Authorization cancelled. No scan was run.");
        return;
      }
      const authorizationType = authorizationChoice.trim().toLowerCase();
      if (!["asset", "bug_bounty", "client", "lab"].includes(authorizationType)) {
        pushLine("error", "Choose asset, bug_bounty, client, or lab. No scan was run.");
        return;
      }
      const authorizationReference = window.prompt(
        authorizationType === "bug_bounty"
          ? "Paste the bug-bounty programme URL. Make sure this exact target is listed in scope."
          : "Optional: add a programme, contract, ticket, or lab reference.",
        ""
      );
      if (authorizationReference === null) {
        pushLine("system", "Authorization cancelled. No scan was run.");
        return;
      }
      setBusy(true);
      try {
        const authResponse = await fetch(`${API_BASE}/api/authorize`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            session_id: sessionId || "",
            target,
            authorization_type: authorizationType,
            authorization_reference: authorizationReference.trim() || null,
          }),
        });
        const authData = await authResponse.json();
        if (!authResponse.ok || !authData.ok) {
          pushLine("error", authData.message || "Couldn't record authorization — try again.");
          setBusy(false);
          return;
        }
        pushLine("system", `Authorization basis recorded for ${target}. OPOSITE has not independently verified the programme scope. Check the programme rules and target scope before proceeding.`);
      } catch (e) {
        pushLine("error", "Couldn't record that authorization — try again.");
        setBusy(false);
        return;
      }
      setBusy(false);
      await runIntent(originalText, requiresUpload, true);
      return;
    }

    pushLine("user", text);

    if (!API_BASE) {
      pushLine("error", "The backend isn't configured on this deployment yet.");
      return;
    }
    if (!sessionId) {
      pushLine("error", "Still setting up your session — try again in a second.");
      return;
    }

    setBusy(true);
    try {
      const resp = await fetch(`${API_BASE}/api/parse`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      const data = await resp.json();
      setBusy(false);

      if (!data.ok) {
        pushLine("error", data.message);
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
                        <button type="button" className="tool-help-trigger" title={"Help for " + name} aria-label={"Help for " + name} onClick={() => setToolHelp(name)}>?</button>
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

        {toolHelp ? (
          <div className="tool-help-backdrop" onClick={() => setToolHelp(null)} aria-hidden="true" />
        ) : null}
        {toolHelp && TOOL_HELP[toolHelp] ? (
          <div className="tool-help-card" role="dialog" aria-label={"Help for " + toolHelp}>
            <div className="tool-help-head">
              <span className={"risk-pill risk-" + TOOL_HELP[toolHelp].risk}>{TOOL_HELP[toolHelp].risk}</span>
              <button type="button" className="help-close" onClick={() => setToolHelp(null)} aria-label="Close">
                ×
              </button>
            </div>
            <h3>{toolHelp}</h3>
            <p className="tool-help-desc">{TOOL_HELP[toolHelp].description}</p>
            <p className="tool-help-label">Type something like:</p>
            <div className="tool-help-example">{TOOL_HELP[toolHelp].example}</div>
            <div className="tool-help-actions">
              <button
                type="button"
                className="send-btn"
                onClick={() => {
                  setInput(TOOL_HELP[toolHelp].example);
                  setToolHelp(null);
                  setExplorerOpen(false);
                }}
              >
                Use this
              </button>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  if (navigator.clipboard) navigator.clipboard.writeText(TOOL_HELP[toolHelp].example).catch(() => {});
                }}
              >
                Copy
              </button>
            </div>
          </div>
        ) : null}

        {/* Main editor pane */}
        <main className="editor-pane">
          <div className="tab-bar">
            <div className="file-tab active">
              <span className="file-dot" />
              terminal.ops
            </div>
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

            <form onSubmit={handleSubmit} className="input-row">
              <span className="gutter">&gt;</span>
              <input
                className="terminal-input"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder={pendingConfirm ? "Use the authorization buttons below" : "e.g. " + EXAMPLES[1]}
                disabled={busy}
                autoComplete="off"
                spellCheck="false"
                autoFocus
                aria-label="Ask OPOSITE to check something"
              />
              <button type="submit" className="send-btn" disabled={busy || !input.trim()} aria-label="Run">
                Run
              </button>
            </form>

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
                        const paused = name.startsWith("Phone Number OSINT");
                        const commands = paused ? [] : [info.example];
                        return (
                          <details className="help-tool" key={name}>
                            <summary><strong>{name}</strong><span className={"risk-pill risk-" + info.risk}>{paused ? "paused" : info.risk}</span></summary>
                            <p>{paused ? "Not currently executable. Number-specific ownership or consent checks are still required." : info.description}</p>
                            <div className="help-command-list">
                              {commands.map((command, index) => (
                                <div className="help-command" key={command}>
                                  <code>{command}</code>
                                  <div>
                                    <button type="button" disabled={paused} onClick={() => { setInput(command); setHelpOpen(false); }}>Use</button>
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
          height: 100dvh;
          height: 100vh;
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
            left: 48px;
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

      `}</style>
    </div>
  );
}
