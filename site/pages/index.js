import Head from "next/head";
import Link from "next/link";
import { useEffect, useState } from "react";

const CATALOG = {
  standard: [
    "API Endpoint Discovery (kiterunner)",
    "API Schema Fuzz Testing (Schemathesis)",
    "Archived URL Collection (gau)",
    "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)",
    "Certificate Chain Analysis (SSLyze)",
    "Certificate Transparency Lookup (crt.sh)",
    "Cloud Security Audit (Prowler)",
    "Cloud Storage Bucket Check (S3Scanner)",
    "CMS Detection (CMSeeK)",
    "Command Injection Testing (commix)",
    "Container Image Scanning (Trivy)",
    "CORS Misconfiguration Check (Corsy)",
    "Credential Audit (Impacket secretsdump)",
    "Cross-Site Scripting Test (dalfox)",
    "Deep OSINT Crawl (Photon)",
    "Deep Subdomain Discovery (amass)",
    "Default Credential Scanning (Changeme)",
    "Dependency Vulnerability Scan (OSV-Scanner)",
    "Directory & File Discovery (ffuf)",
    "DNS Reconnaissance (dnsrecon)",
    "DNS Toolkit Lookup (dnsx)",
    "DNSSEC Check (dig)",
    "Docker Host Compliance Check (Docker Bench)",
    "Document Metadata Harvesting (metagoofil)",
    "Domain Registration Lookup (whois)",
    "Domain Relationship Mapping (BloodHound collector)",
    "Drupal Security Scan (droopescan)",
    "Email Account Discovery (holehe)",
    "Exposed .git Folder Check (git-dumper)",
    "Exposed Sensitive File Check (Snallygaster)",
    "Fast Port Scan (naabu)",
    "Firebase Database Exposure Check (Firebase Scanner)",
    "Full Active Web App Scan (OWASP ZAP)",
    "Full Active Web App Scan (Wapiti)",
    "GitHub Leak Search (GitGraber)",
    "Go Code Security Scan (gosec)",
    "GraphQL Security Check (graphql-cop)",
    "Hidden Parameter Discovery (arjun)",
    "Historical URL Discovery (waybackurls)",
    "Independent Spider Crawl (GoSpider)",
    "Infrastructure-as-Code Scan (Checkov)",
    "JavaScript Endpoint Discovery (LinkFinder)",
    "Joomla Security Scan (JoomScan)",
    "JWT Security Testing (jwt_tool)",
    "Kerberoasting Audit (GetUserSPNs.py)",
    "Kubernetes CIS Compliance Check (kube-bench)",
    "Kubernetes Security Scan (kube-hunter)",
    "LDAP Directory Dump (ldapdomaindump)",
    "Live Host Probing (httpx)",
    "Live JavaScript Secret Scan (SecretFinder)",
    "Login Brute-Forcing (Hydra)",
    "Mail Server User Enumeration (smtp-user-enum)",
    "Mobile App Static Scan (mobsfscan)",
    "Multi-Cloud Config Audit (ScoutSuite)",
    "Multi-Cloud Storage Discovery (CloudBrute)",
    "Network Share Enumeration (CrackMapExec)",
    "Node.js Code Security Scan (njsscan)",
    "NoSQL Injection Testing (NoSQLMap)",
    "Open Redirect Testing (Oralyzer)",
    "Origin IP Discovery (CloudFail)",
    "Out-of-Band Interaction Testing (interactsh)",
    "Passive Parameter Discovery (ParamSpider)",
    "Password Hash Strength Check (hashcat)",
    "Phone Number OSINT (PhoneInfoga)",
    "Port & Service Scan (Nmap)",
    "Prototype Pollution Check (PPMap)",
    "Public Exposure Lookup (Shodan InternetDB)",
    "Public Info Gathering (theHarvester)",
    "Python Code Security Scan (Bandit)",
    "Quick TLS Check (sslscan)",
    "Rails Code Security Scan (Brakeman)",
    "RDP Configuration Check (rdp-sec-check)",
    "Reflected Parameter Discovery (kxss)",
    "robots.txt Analysis (Parsero)",
    "Secret & Credential Scanning (gitleaks)",
    "Security Headers Check (shcheck)",
    "Server-Side Template Injection Testing (tplmap)",
    "Site Crawling (katana)",
    "Smart Directory Discovery (Dirhunt)",
    "SMB Network Enumeration (enum4linux-ng)",
    "SQL Injection Testing (sqlmap)",
    "SSH Configuration Check (ssh-audit)",
    "SSL Labs Grade (ssllabs-scan)",
    "SSRF Testing (SSRFmap)",
    "Static Code Security Scan (Semgrep)",
    "Subdomain Discovery (Amass / subfinder)",
    "Subdomain Permutation Discovery (altdns)",
    "Subdomain Takeover Check (subzy)",
    "Technology Fingerprinting (whatweb)",
    "Templated Vulnerability Scan (Nuclei)",
    "TLS/SSL Configuration Check (testssl.sh)",
    "Typosquatting Domain Detection (dnstwist)",
    "Ultra-Fast Port Scan (RustScan)",
    "Username OSINT (Sherlock)",
    "Verified Secret Scanning (TruffleHog)",
    "Virtual Host Discovery (gobuster)",
    "VPN/IPSec Endpoint Check (ike-scan)",
    "Vulnerable JS Library Detection (retire.js)",
    "WAF Bypass Assessment (WhatWaf)",
    "WAF Detection (wafw00f)",
    "Web Security Grade (Mozilla Observatory)",
    "Web Server Vulnerability Scan (nikto)",
    "Website Screenshotting (gowitness)",
    "WordPress Security Scan (wpscan)",
    "XXE Testing (XXExploiter)",
    "ZAP Baseline Scan (OWASP ZAP)",
  ],
  pro: [],
  pro_max: [],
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
          href="https://fonts.googleapis.com/css2?family=Fraunces:ital,wght@0,500;0,600;1,500;1,600&family=Work+Sans:wght@400;500;600&display=swap"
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
