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
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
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
        <meta name="description" content="Download OPOSITE for Windows and Android. Run local tools offline and network checks directly from your device." />
        <link rel="manifest" href="/manifest.json" />
        <link rel="icon" type="image/png" href="/favicon.png" />
        <link rel="apple-touch-icon" href="/apple-touch-icon.png" />
        <meta name="theme-color" content="#0a0906" />
        <meta name="apple-mobile-web-app-capable" content="yes" />
        <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
        <meta name="apple-mobile-web-app-title" content="OPOSITE" />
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
                <img src="/icon-512.png" alt="OPOSITE logo" />
              </div>
              <h1>OPOSITE</h1>
              <p className="tagline">A plain-English interface for security testing and bug bounty work.</p>
              <p className="subtagline">
                Choose your device. OPOSITE keeps local work on your device; Android network checks connect directly from your phone, not through a hosted scanner.
              </p>

              <section className="download-section" aria-labelledby="download-heading">
                <div className="download-heading">
                  <span className="eyebrow">GET OPOSITE</span>
                  <h2 id="download-heading">Choose your platform</h2>
                  <p>Download the native app for your device. The website distributes the apps; it does not run scans.</p>
                </div>
                <div className="platform-grid">
                  <article className="platform-card">
                    <div className="platform-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M2 4.2 10.8 3v8.4H2V4.2Zm10.2-1.35L22 1.5v9.9h-9.8V2.85ZM2 12.8h8.8v8.3L2 19.9v-7.1Zm10.2 0H22v9.7l-9.8-1.35V12.8Z" fill="currentColor"/></svg></div>
                    <div className="platform-copy">
                      <h3>Windows</h3>
                      <p>Install the OPOSITE desktop app on your Windows PC.</p>
                      <a className="platform-link" href="https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE.zip">
                        <span>Download for Windows</span><span aria-hidden="true">↓</span>
                      </a>
                      <span className="platform-meta">Windows 10 and 11 · ZIP download · Extract, then open OPOSITE.exe</span>
                    </div>
                  </article>
                  <article className="platform-card">
                    <div className="platform-icon android-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M7.1 8.1 5.5 5.4m11.4 2.7 1.6-2.7M4.3 10.1c0-3.3 3.4-5.9 7.7-5.9s7.7 2.6 7.7 5.9H4.3Zm0 1.4h15.4v6.2c0 1-.8 1.8-1.8 1.8H6.1c-1 0-1.8-.8-1.8-1.8v-6.2Zm3.1 9v-2.1m9.2 2.1v-2.1" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/><circle cx="9" cy="8" r=".7" fill="currentColor"/><circle cx="15" cy="8" r=".7" fill="currentColor"/></svg></div>
                    <div className="platform-copy">
                      <h3>Android</h3>
                      <p>Native Android preview with an OPOSITE terminal layout, offline utilities, and direct-from-phone network checks.</p>
                      <a className="platform-link" href="https://github.com/zyronclipstudio-blip/OPOSITE/actions/runs/51391289868/artifacts/17686068870" target="_blank" rel="noopener noreferrer">
                        <span>Download Android preview APK</span><span aria-hidden="true">↓</span>
                      </a>
                      <span className="platform-meta">Android 8.0+ · Preview APK · Download ZIP, extract, then install the APK</span>
                    </div>
                  </article>
                </div>
                <div className="android-install" id="android-install">
                  <h3>Install the Android preview</h3>
                  <ol>
                    <li>Tap <strong>Download Android preview APK</strong> above.</li>
                    <li>Download the <strong>OPOSITE-Android-preview</strong> ZIP and extract it.</li>
                    <li>Open the APK inside the extracted folder and approve Android's install prompt if asked.</li>
                  </ol>
                  <p>This preview is debug-signed and is not yet the permanent public release. Offline tools run on your phone without internet. Network checks require a connection and use the exact target you saved in Scope. Only tools implemented and tested for Android are listed in the app.</p>
                </div>
              </section>

              <p className="note hero-note">
                Only point it at systems you own or have permission to test —{" "}
                <Link href="/legal" className="inline-link">
                  read the full policy
                </Link>
                .
              </p>
            </section>

            <section className="steps" aria-label="How the OPOSITE Windows desktop app works">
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
                  Type what you want checked in the desktop app — OPOSITE picks the right tool from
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
        .download-section {
          width: 100%;
          margin-top: 38px;
          text-align: left;
        }
        .download-heading {
          text-align: center;
          margin-bottom: 18px;
        }
        .eyebrow {
          color: var(--gold);
          font-size: 0.7rem;
          font-weight: 600;
          letter-spacing: 0.16em;
        }
        .download-heading h2 {
          margin: 7px 0;
          font-size: 1.55rem;
        }
        .download-heading p,
        .platform-card p,
        .android-install p {
          color: var(--muted);
          font-size: 0.86rem;
          line-height: 1.55;
          margin: 0;
        }
        .platform-grid {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 12px;
        }
        .platform-card {
          display: flex;
          gap: 13px;
          min-width: 0;
          padding: 17px;
          background: var(--panel);
          border: 1px solid var(--panel-border);
          border-radius: 12px;
        }
        .platform-icon {
          display: grid;
          place-items: center;
          flex: 0 0 38px;
          width: 38px;
          height: 38px;
          border-radius: 9px;
          color: var(--gold-bright);
          background: rgba(199, 160, 51, 0.12);
          font-size: 1.45rem;
        }
        .platform-copy {
          min-width: 0;
        }
        .platform-copy h3,
        .android-install h3 {
          margin: 0 0 6px;
          font-size: 1rem;
          color: var(--text);
        }
        .platform-link {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          margin-top: 13px;
          padding: 10px 11px;
          border-radius: 7px;
          background: var(--gold);
          color: #1a1304;
          text-decoration: none;
          font-size: 0.82rem;
          font-weight: 600;
        }
        .platform-link:hover {
          background: var(--gold-bright);
        }
        .platform-meta {
          display: block;
          margin-top: 8px;
          color: var(--muted);
          font-size: 0.7rem;
        }
        .android-install {
          margin-top: 12px;
          padding: 18px 20px;
          border: 1px solid var(--panel-border);
          border-radius: 10px;
          background: rgba(21, 18, 12, 0.72);
        }
        .android-install ol {
          color: var(--text);
          font-size: 0.84rem;
          line-height: 1.7;
          padding-left: 20px;
          margin: 10px 0;
        }
        .android-install p {
          font-size: 0.78rem;
        }
        @media (max-width: 560px) {
          .platform-grid {
            grid-template-columns: 1fr;
          }
          .platform-card {
            padding: 15px;
          }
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
