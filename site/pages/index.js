import Head from "next/head";
import Link from "next/link";
import { useEffect, useState } from "react";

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

function RingMark({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="2" />
      <line x1="6.2" y1="17.8" x2="17.8" y2="6.2" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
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

export default function Home() {
  const [tab, setTab] = useState("standard");

  useEffect(() => {
    const retireLegacyPwa = () => {
      if ("serviceWorker" in navigator) {
        navigator.serviceWorker
          .getRegistrations()
          .then((registrations) =>
            Promise.all(
              registrations
                .filter((registration) =>
                  [registration.active, registration.waiting, registration.installing].some((worker) => {
                    if (!worker) return false;
                    try {
                      return new URL(worker.scriptURL).pathname === "/sw.js";
                    } catch {
                      return false;
                    }
                  })
                )
                .map((registration) => registration.unregister())
            )
          )
          .catch(() => {});
      }

      if ("caches" in window) {
        window.caches
          .keys()
          .then((names) =>
            Promise.all(
              names
                .filter((name) => name.startsWith("oposite-shell-"))
                .map((name) => window.caches.delete(name))
            )
          )
          .catch(() => {});
      }
    };

    retireLegacyPwa();
  }, []);

  const features = [
    "Say what you want to check, in your own words — no commands to memorise",
    "Every scan is shown to you and confirmed before anything runs",
    "Results come back explained in plain language, never raw tool output",
  ];

  return (
    <div>
      <Head>
        <title>OPOSITE — plain-English security testing</title>
        <meta name="description" content="Download OPOSITE for Windows. Run the desktop terminal locally, including offline for local features." />
        <link rel="icon" type="image/png" href="/favicon.png" />
        <meta name="theme-color" content="#0a0906" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="true" />
        <link
          href="https://fonts.googleapis.com/css2?family=Fraunces:ital,wght@0,500;0,600;1,500;1,600&family=JetBrains+Mono:wght@400;500;600&family=Work+Sans:wght@400;500;600&display=swap"
          rel="stylesheet"
        />
      </Head>

      <div className="noise" aria-hidden="true" />
      <div className="gleam" aria-hidden="true" />

      <main>
        <div className="dashboard">
          <div className="main-panel">
            <section className="hero">
              <div className="logo-row">
                <img src="/favicon.png" alt="OPOSITE logo" />
              </div>
              <h1>OPOSITE</h1>
              <p className="tagline">A plain-English interface for security testing and bug bounty work.</p>
              <p className="subtagline">
                Download the Windows desktop app. The terminal runs locally; tools that need the internet will tell you.
              </p>

              <div className="launch-row">
                <Link href="/download" className="btn">
                  Download OPOSITE for Windows
                </Link>
              </div>

              <p className="note hero-note">
                Only point it at systems you own or have permission to test —{" "}
                <Link href="/legal" className="inline-link">
                  read the full policy
                </Link>
                .
              </p>
            </section>

            <section className="workspace-preview" aria-label="OPOSITE Windows desktop workspace preview">
              <div className="workspace-chrome">
                <div className="workspace-brand">
                  <span className="workspace-mark"><RingMark size={14} /></span>
                  <span className="workspace-brand-name">OPOSITE</span>
                  <span className="workspace-brand-caption">SECURITY WORKSPACE</span>
                </div>
                <div className="workspace-file-tabs">
                  <span className="workspace-file-tab active">terminal.ops</span>
                  <span className="workspace-file-tab">tool catalog</span>
                </div>
                <span className="workspace-build-label">WINDOWS DESKTOP</span>
              </div>

              <div className="workspace-frame">
                <aside className="workspace-sidebar" aria-label="Illustrative workspace navigation">
                  <span className="workspace-eyebrow">EXPLORER</span>
                  <div className="workspace-nav-item active">Overview</div>
                  <div className="workspace-nav-item">Authorized targets</div>
                  <div className="workspace-nav-item">Tool catalog</div>
                  <div className="workspace-nav-item">History</div>
                  <div className="workspace-target-card">
                    <span>EXAMPLE SCOPE</span>
                    <strong>example.com</strong>
                    <small>Illustrative target</small>
                  </div>
                </aside>

                <div className="workspace-editor">
                  <div className="workspace-editor-header">
                    <span>terminal.ops</span>
                    <span className="workspace-editor-path">OPOSITE / LOCAL TERMINAL</span>
                  </div>
                  <div className="workspace-terminal">
                    <div className="workspace-line">
                      <span className="workspace-line-number">01</span>
                      <span className="workspace-muted-code">Plain-English security workspace</span>
                    </div>
                    <div className="workspace-line">
                      <span className="workspace-line-number">02</span>
                      <span className="workspace-muted-code">Review the target and the operation before execution.</span>
                    </div>
                    <div className="workspace-line workspace-command-line">
                      <span className="workspace-line-number">03</span>
                      <span className="workspace-prompt">oposite&gt;</span>
                      <span>check example.com for security headers</span>
                    </div>
                    <div className="workspace-output">
                      <div className="workspace-output-title">GUARDIAN REVIEW</div>
                      <p>Target: <strong>example.com</strong></p>
                      <p>Approval: <span>Required before execution</span></p>
                      <p className="workspace-output-note">Illustrative preview. No scan is running.</p>
                    </div>
                  </div>
                  <div className="workspace-statusbar">
                    <span>LOCAL WINDOWS TERMINAL</span>
                    <span>GUARDIAN ENABLED</span>
                    <span>READY</span>
                  </div>
                </div>

                <aside className="workspace-inspector" aria-label="Illustrative tool details">
                  <span className="workspace-eyebrow">TOOL DETAILS</span>
                  <h3>Security Headers</h3>
                  <p>Review response security headers and explain missing protections.</p>
                  <div className="workspace-inspector-divider" />
                  <span className="workspace-eyebrow">EXECUTION</span>
                  <div className="workspace-inspector-state">Awaiting approval</div>
                  <small>Every active operation requires review and confirmation.</small>
                </aside>
              </div>
              <p className="workspace-caption">Illustrative preview of the OPOSITE Windows desktop interface.</p>
            </section>

            <section className="steps" aria-label="How OPOSITE works">
              <div className="step">
                <span className="step-num">01</span>
                <h3>Say what you want, plainly</h3>
                <p>&ldquo;Check example.com for open ports&rdquo; — no syntax, no flags to memorise.</p>
              </div>
              <div className="step-divider" aria-hidden="true" />
              <div className="step">
                <span className="step-num">02</span>
                <h3>Confirm before anything runs</h3>
                <p>You see exactly what it&apos;s about to do and approve it first — every time.</p>
              </div>
              <div className="step-divider" aria-hidden="true" />
              <div className="step">
                <span className="step-num">03</span>
                <h3>Get the answer, explained</h3>
                <p>Results come back in plain language, with jargon defined inline, not a wall of raw output.</p>
              </div>
            </section>

            <section className="card">
              <ul className="feature-list">
                {features.map((f) => (
                  <li key={f}>
                    <RingMark />
                    <span>{f}</span>
                  </li>
                ))}
              </ul>
            </section>
          </div>

          <aside className="sidebar">
            <div className="card sidebar-card">
              <div className="card-head">
                <h2>Every tool it can run</h2>
                <p className="note">
                  Type what you want checked in the terminal — OPOSITE picks the right one from
                  this list.
                </p>
                <p className="note">
                  Standard stays free. Pro and Pro Max are planned paid tiers; checkout is not
                  enabled yet, so nobody is charged at this stage.
                </p>
              </div>
              <div className="tool-tabs">
                <button className={"tool-tab" + (tab === "standard" ? " active" : "")} onClick={() => setTab("standard")}>
                  Standard, free
                </button>
                <button className={"tool-tab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
                  Pro
                </button>
                <button className={"tool-tab" + (tab === "pro_max" ? " active" : "")} onClick={() => setTab("pro_max")}>
                  Pro Max
                </button>
              </div>
              <div className={"tool-pane" + (tab === "standard" ? " active" : "")}>
                {groupByCategory(CATALOG.standard).map(([cat, names]) => (
                  <div key={cat} className="tool-category">
                    <h3>{cat}</h3>
                    <div className="tool-grid">
                      {names.map((name) => (
                        <div key={name}>{name}</div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <div className={"tool-pane" + (tab === "pro" ? " active" : "")}>
                {groupByCategory(CATALOG.pro).map(([cat, names]) => (
                  <div key={cat} className="tool-category">
                    <h3>{cat}</h3>
                    <div className="tool-grid">
                      {names.map((name) => (
                        <div key={name}>{name}</div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <div className={"tool-pane" + (tab === "pro_max" ? " active" : "")}>
                {groupByCategory(CATALOG.pro_max).map(([cat, names]) => (
                  <div key={cat} className="tool-category">
                    <h3>{cat}</h3>
                    <div className="tool-grid">
                      {names.map((name) => (
                        <div key={name}>{name}</div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </aside>
        </div>

        <footer>
          <span>Proudly built by Zyron</span>
          <div className="footer-links">
            <Link href="/legal">Authorized use policy</Link>
            <a href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">
              github.com/zyronclipstudio-blip/OPOSITE
            </a>
          </div>
        </footer>
      </main>

      <style jsx global>{`
        :root {
          --bg: #0a0906;
          --panel: #15120c;
          --panel-border: #2b2419;
          --text: #ece4d3;
          --muted: #948a71;
          --gold: #c7a033;
          --gold-bright: #e9c96c;
        }
        * {
          box-sizing: border-box;
        }
        html,
        body {
          margin: 0;
          background: var(--bg);
          color: var(--text);
        }
        body {
          font-family: "Work Sans", -apple-system, BlinkMacSystemFont, sans-serif;
          -webkit-font-smoothing: antialiased;
        }
        h1,
        h2 {
          font-family: "Fraunces", Georgia, serif;
          font-weight: 600;
          margin: 0;
        }

        .noise {
          position: fixed;
          inset: 0;
          pointer-events: none;
          z-index: 0;
          background:
            radial-gradient(ellipse 900px 500px at 50% -10%, rgba(199, 160, 51, 0.1), transparent 60%),
            repeating-linear-gradient(transparent 0, transparent 27px, rgba(255, 255, 255, 0.014) 28px);
        }

        /* The signature diagonal light-gleam, same cut as the Z mark -
           a single quiet sweep across the hero, not repeated anywhere
           else on the page. */
        .gleam {
          position: fixed;
          top: -20%;
          left: -10%;
          width: 140%;
          height: 60%;
          pointer-events: none;
          z-index: 0;
          background: linear-gradient(
            115deg,
            transparent 42%,
            rgba(233, 201, 108, 0.1) 49%,
            rgba(233, 201, 108, 0.22) 50%,
            rgba(233, 201, 108, 0.1) 51%,
            transparent 58%
          );
        }

        main {
          position: relative;
          z-index: 1;
          max-width: 620px;
          width: 100%;
          margin: 0 auto;
          padding: clamp(48px, 10vh, 96px) 20px 60px;
        }
        @media (min-width: 980px) {
          main {
            max-width: 1180px;
          }
        }

        .dashboard {
          display: block;
        }
        @media (min-width: 980px) {
          .dashboard {
            display: grid;
            grid-template-columns: 1fr 340px;
            gap: 40px;
            align-items: start;
          }
        }
        .main-panel {
          min-width: 0;
        }
        .sidebar {
          min-width: 0;
        }
        @media (min-width: 980px) {
          .sidebar {
            position: sticky;
            top: 40px;
          }
          .sidebar-card {
            margin-bottom: 0;
          }
        }

        .workspace-preview {
          margin: 0 0 44px;
          border: 1px solid #302a1f;
          border-radius: 14px;
          overflow: hidden;
          background: #0e0d0a;
          box-shadow: 0 18px 56px rgba(0, 0, 0, 0.28);
        }
        .workspace-chrome {
          min-height: 48px;
          display: flex;
          align-items: center;
          gap: 18px;
          padding: 0 14px;
          background: #17150f;
          border-bottom: 1px solid #302a1f;
        }
        .workspace-brand {
          display: flex;
          align-items: center;
          gap: 8px;
          flex: 0 0 auto;
        }
        .workspace-mark {
          width: 23px;
          height: 23px;
          display: grid;
          place-items: center;
          border: 1px solid #655126;
          border-radius: 6px;
          color: var(--gold-bright);
        }
        .workspace-brand-name {
          color: var(--text);
          font-size: 0.78rem;
          font-weight: 600;
          letter-spacing: 0.08em;
        }
        .workspace-brand-caption,
        .workspace-build-label,
        .workspace-eyebrow {
          color: #887e68;
          font-family: "JetBrains Mono", monospace;
          font-size: 0.58rem;
          letter-spacing: 0.09em;
        }
        .workspace-file-tabs {
          align-self: stretch;
          display: flex;
          align-items: end;
          gap: 4px;
          flex: 1;
          min-width: 0;
        }
        .workspace-file-tab {
          padding: 9px 12px 8px;
          color: #928a79;
          font-family: "JetBrains Mono", monospace;
          font-size: 0.65rem;
          border-bottom: 2px solid transparent;
        }
        .workspace-file-tab.active {
          color: var(--text);
          background: #0e0d0a;
          border-bottom-color: var(--gold);
        }
        .workspace-build-label {
          white-space: nowrap;
        }
        .workspace-frame {
          display: grid;
          grid-template-columns: 168px minmax(0, 1fr) 205px;
          min-height: 286px;
        }
        .workspace-sidebar,
        .workspace-inspector {
          min-width: 0;
          padding: 17px 13px;
          background: #12110d;
        }
        .workspace-sidebar {
          border-right: 1px solid #29251d;
        }
        .workspace-inspector {
          border-left: 1px solid #29251d;
        }
        .workspace-nav-item {
          color: #b9b09d;
          font-size: 0.72rem;
          padding: 8px 9px;
          margin-top: 3px;
          border-radius: 5px;
        }
        .workspace-nav-item.active {
          color: var(--gold-bright);
          background: rgba(199, 160, 51, 0.09);
        }
        .workspace-target-card {
          margin-top: 26px;
          padding: 11px 10px;
          border: 1px solid #393122;
          border-radius: 7px;
          display: grid;
          gap: 6px;
        }
        .workspace-target-card span,
        .workspace-output-title {
          color: var(--gold-bright);
          font-family: "JetBrains Mono", monospace;
          font-size: 0.58rem;
          letter-spacing: 0.08em;
        }
        .workspace-target-card strong {
          color: var(--text);
          font-family: "JetBrains Mono", monospace;
          font-size: 0.72rem;
          font-weight: 500;
          overflow-wrap: anywhere;
        }
        .workspace-target-card small,
        .workspace-inspector small {
          color: #8c846f;
          font-size: 0.63rem;
          line-height: 1.5;
        }
        .workspace-editor {
          display: flex;
          flex-direction: column;
          min-width: 0;
          background: #0e0d0a;
        }
        .workspace-editor-header {
          min-height: 35px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 12px;
          padding: 0 15px;
          border-bottom: 1px solid #29251d;
          color: #d9d0bd;
          font-family: "JetBrains Mono", monospace;
          font-size: 0.63rem;
        }
        .workspace-editor-path {
          color: #77705f;
          font-size: 0.55rem;
          letter-spacing: 0.06em;
        }
        .workspace-terminal {
          padding: 21px 16px 16px;
          flex: 1;
          color: #ddd5c5;
          font-family: "JetBrains Mono", monospace;
          font-size: 0.65rem;
          line-height: 1.9;
          overflow: hidden;
        }
        .workspace-line {
          display: flex;
          gap: 11px;
          min-width: 0;
        }
        .workspace-line-number {
          flex: 0 0 18px;
          color: #655f52;
          text-align: right;
        }
        .workspace-muted-code {
          color: #9b927f;
          overflow-wrap: anywhere;
        }
        .workspace-command-line {
          margin-top: 10px;
          color: #f1e8d7;
          overflow-wrap: anywhere;
        }
        .workspace-prompt {
          color: var(--gold-bright);
          white-space: nowrap;
        }
        .workspace-output {
          margin: 15px 0 0 29px;
          padding: 11px 13px;
          border: 1px solid #393122;
          border-radius: 7px;
          background: #15130e;
          color: #c7beac;
          font-size: 0.61rem;
          line-height: 1.7;
        }
        .workspace-output p {
          margin: 5px 0 0;
        }
        .workspace-output strong {
          color: var(--text);
          font-weight: 500;
        }
        .workspace-output p span {
          color: var(--gold-bright);
        }
        .workspace-output .workspace-output-note {
          color: #827965;
          font-size: 0.56rem;
          margin-top: 8px;
        }
        .workspace-statusbar {
          min-height: 25px;
          padding: 5px 12px;
          display: flex;
          justify-content: space-between;
          gap: 10px;
          background: #211c10;
          color: #c7ae6a;
          font-family: "JetBrains Mono", monospace;
          font-size: 0.55rem;
          letter-spacing: 0.05em;
        }
        .workspace-inspector h3 {
          margin: 14px 0 6px;
          color: var(--text);
          font-size: 0.82rem;
          font-weight: 600;
        }
        .workspace-inspector p {
          margin: 0;
          color: #a49a85;
          font-size: 0.66rem;
          line-height: 1.55;
        }
        .workspace-inspector-divider {
          height: 1px;
          background: #302a1f;
          margin: 20px 0 14px;
        }
        .workspace-inspector-state {
          margin: 9px 0;
          padding: 7px 8px;
          border: 1px solid #5c4a22;
          border-radius: 5px;
          color: var(--gold-bright);
          background: rgba(199, 160, 51, 0.07);
          font-family: "JetBrains Mono", monospace;
          font-size: 0.62rem;
        }
        .workspace-caption {
          margin: 0;
          padding: 8px 14px;
          border-top: 1px solid #29251d;
          color: #827965;
          font-size: 0.62rem;
          text-align: right;
        }
        @media (max-width: 720px) {
          .workspace-frame {
            grid-template-columns: 1fr;
          }
          .workspace-sidebar,
          .workspace-inspector {
            display: none;
          }
          .workspace-brand-caption,
          .workspace-file-tabs {
            display: none;
          }
          .workspace-build-label {
            margin-left: auto;
          }
          .workspace-terminal {
            min-height: 220px;
          }
        }

        .hero {
          display: flex;
          flex-direction: column;
          align-items: center;
          text-align: center;
          margin-bottom: 44px;
        }
        .logo-row img {
          width: 92px;
          height: 92px;
          border-radius: 20px;
          animation: logoGlow 4.2s ease-in-out infinite;
          margin-bottom: 20px;
        }
        @keyframes logoGlow {
          0%,
          100% {
            box-shadow: 0 0 0 rgba(199, 160, 51, 0);
          }
          50% {
            box-shadow: 0 0 34px 4px rgba(199, 160, 51, 0.45);
          }
        }
        h1 {
          font-size: clamp(2.1rem, 7vw, 2.8rem);
          letter-spacing: 0.2px;
        }
        .tagline {
          color: var(--text);
          font-size: clamp(0.98rem, 3.6vw, 1.08rem);
          max-width: 38ch;
          margin: 14px 0 6px;
          line-height: 1.5;
        }
        .subtagline {
          color: var(--gold-bright);
          font-size: 0.86rem;
          font-weight: 500;
          max-width: 36ch;
          margin: 0 0 28px;
          line-height: 1.5;
        }

        .launch-row {
          margin-top: 6px;
        }

        .cta-row {
          display: flex;
          gap: 12px;
          margin-top: 26px;
          flex-wrap: wrap;
          justify-content: center;
          width: 100%;
        }
        .btn,
        .btn-secondary {
          flex: 1 1 200px;
          text-align: center;
        }
        .btn {
          display: inline-block;
          background: var(--gold);
          color: #1a1304;
          font-weight: 600;
          text-decoration: none;
          padding: 13px 22px;
          border-radius: 8px;
          font-size: 1rem;
        }
        .btn:hover {
          background: var(--gold-bright);
        }
        .btn-secondary {
          display: inline-block;
          background: transparent;
          color: var(--text);
          border: 1px solid var(--panel-border);
          text-decoration: none;
          padding: 12px 20px;
          border-radius: 8px;
          font-size: 0.95rem;
        }
        .btn-secondary:hover {
          border-color: var(--gold);
          color: var(--gold-bright);
        }
        .note {
          color: var(--muted);
          font-size: 0.88rem;
          line-height: 1.55;
          max-width: 46ch;
          margin: 18px auto 0;
        }
        .hero-note {
          margin-top: 26px;
        }

        .steps {
          position: relative;
          z-index: 1;
          display: grid;
          grid-template-columns: 1fr auto 1fr auto 1fr;
          gap: 0 18px;
          margin: 72px 0 56px;
          align-items: start;
        }
        .step {
          display: flex;
          flex-direction: column;
          gap: 6px;
        }
        .step-num {
          font-family: "Fraunces", Georgia, serif;
          color: var(--gold);
          font-size: 0.82rem;
          font-weight: 600;
          letter-spacing: 0.04em;
        }
        .step h3 {
          font-family: "Fraunces", Georgia, serif;
          font-size: 0.98rem;
          font-weight: 600;
          margin: 0;
          color: var(--text);
        }
        .step p {
          color: var(--muted);
          font-size: 0.82rem;
          line-height: 1.5;
          margin: 0;
        }
        .step-divider {
          width: 1px;
          align-self: stretch;
          background: var(--panel-border);
          margin-top: 4px;
        }
        @media (max-width: 640px) {
          .steps {
            grid-template-columns: 1fr;
            gap: 20px;
          }
          .step-divider {
            display: none;
          }
        }

        .card {
          position: relative;
          z-index: 1;
          background: var(--panel);
          border: 1px solid var(--panel-border);
          border-radius: 12px;
          padding: 28px 26px;
          margin-bottom: 18px;
        }
        .card-head h2 {
          font-size: 1.3rem;
          margin-bottom: 8px;
        }
        .card-head .note {
          margin: 0 0 18px;
          max-width: none;
        }

        .feature-list {
          list-style: none;
          margin: 0;
          padding: 0;
          display: flex;
          flex-direction: column;
          gap: 16px;
        }
        .feature-list li {
          display: flex;
          align-items: flex-start;
          gap: 14px;
          color: var(--text);
          font-size: 0.98rem;
          line-height: 1.5;
        }
        .feature-list li > svg {
          color: var(--gold);
          flex-shrink: 0;
          margin-top: 2px;
        }

        .tool-tabs {
          display: flex;
          gap: 8px;
          margin-bottom: 16px;
        }
        .tool-tab {
          background: transparent;
          border: 1px solid var(--panel-border);
          color: var(--muted);
          font: inherit;
          font-size: 0.88rem;
          padding: 8px 15px;
          border-radius: 7px;
          cursor: pointer;
        }
        .tool-tab.active {
          background: var(--gold);
          border-color: var(--gold);
          color: #1a1304;
          font-weight: 600;
        }
        .tool-category {
          margin-bottom: 18px;
        }
        .tool-category h3 {
          font-size: 0.72rem;
          letter-spacing: 0.04em;
          color: var(--gold-bright);
          margin: 0 0 4px;
          font-weight: 500;
        }
        .tool-grid {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 2px 18px;
        }
        @media (max-width: 480px) {
          .tool-grid {
            grid-template-columns: 1fr;
          }
        }
        @media (min-width: 980px) {
          .tool-grid {
            grid-template-columns: 1fr;
          }
          .tool-pane.active {
            max-height: 58vh;
            overflow-y: auto;
            padding-right: 6px;
          }
        }
        .tool-grid div {
          color: var(--text);
          font-size: 0.86rem;
          padding: 7px 0;
          border-bottom: 1px solid var(--panel-border);
        }
        .tool-pane {
          display: none;
        }
        .tool-pane.active {
          display: block;
        }

        footer {
          display: flex;
          justify-content: space-between;
          align-items: center;
          flex-wrap: wrap;
          gap: 8px;
          margin-top: 32px;
          color: var(--muted);
          font-size: 0.82rem;
        }
        footer a {
          color: var(--muted);
        }
        footer a:hover {
          color: var(--gold-bright);
        }
        .footer-links {
          display: flex;
          gap: 18px;
          flex-wrap: wrap;
        }
        .inline-link {
          color: var(--gold-bright);
        }

        @media (prefers-reduced-motion: reduce) {
          .logo-row img,
          .cursor {
            animation: none;
          }
        }
      `}</style>
    </div>
  );
}
