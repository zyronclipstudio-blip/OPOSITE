import Head from "next/head";
import Link from "next/link";
import { useEffect, useState } from "react";

const CATALOG = {
  standard: ["API Endpoint Discovery (kiterunner)", "Certificate Chain Analysis (SSLyze)", "Cloud Storage Bucket Check (S3Scanner)", "CMS Detection (CMSeeK)", "Command Injection Testing (commix)", "CORS Misconfiguration Check (Corsy)", "Cross-Site Scripting Test (dalfox)", "Deep OSINT Crawl (Photon)", "Deep Subdomain Discovery (amass)", "Default Credential Scanning (Changeme)", "Directory & File Discovery (feroxbuster)", "DNS Reconnaissance (dnsrecon)", "Document Metadata Harvesting (metagoofil)", "Drupal Security Scan (droopescan)", "Email Account Discovery (holehe)", "Exposed .git Folder Check (git-dumper)", "Fast Port Scan (naabu)", "Hidden Parameter Discovery (arjun)", "Historical URL Discovery (waybackurls)", "Joomla Security Scan (JoomScan)", "JWT Security Testing (jwt_tool)", "Live Host Probing (httpx)", "NoSQL Injection Testing (NoSQLMap)", "Open Redirect Testing (Oralyzer)", "Origin IP Discovery (CloudFail)", "Port & Service Scan (Nmap)", "Public Info Gathering (theHarvester)", "Quick TLS Check (sslscan)", "robots.txt Analysis (Parsero)", "Secret & Credential Scanning (gitleaks)", "Security Headers Check (shcheck)", "Server-Side Template Injection Testing (tplmap)", "Site Crawling (katana)", "SMB Network Enumeration (enum4linux-ng)", "SQL Injection Testing (sqlmap)", "Subdomain Discovery (Amass / subfinder)", "Subdomain Takeover Check (subzy)", "Technology Fingerprinting (whatweb)", "Templated Vulnerability Scan (Nuclei)", "TLS/SSL Configuration Check (testssl.sh)", "Typosquatting Domain Detection (dnstwist)", "Verified Secret Scanning (TruffleHog)", "Virtual Host Discovery (gobuster)", "Vulnerable JS Library Detection (retire.js)", "WAF Detection (wafw00f)", "Web Server Vulnerability Scan (nikto)", "Website Screenshotting (gowitness)", "WordPress Security Scan (wpscan)", "XXE Testing (XXExploiter)", "ZAP Baseline Scan (OWASP ZAP)"],
  pro: ["API Schema Fuzz Testing (Schemathesis)", "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)", "Certificate Transparency Lookup (crt.sh)", "Cloud Security Audit (Prowler)", "Container Image Scanning (Trivy)", "Credential Audit (Impacket secretsdump)", "Dependency Vulnerability Scan (OSV-Scanner)", "DNSSEC Check (dig)", "Docker Host Compliance Check (Docker Bench)", "DOM-Aware Web App Scan (Arachni)", "Domain Registration Lookup (whois)", "Domain Relationship Mapping (BloodHound collector)", "Exposed Sensitive File Check (Snallygaster)", "Firebase Database Exposure Check (Firebase Scanner)", "Full Active Web App Scan (Wapiti)", "GitHub Leak Search (GitGraber)", "Go Code Security Scan (gosec)", "GraphQL Security Check (graphql-cop)", "Infrastructure-as-Code Scan (Checkov)", "JavaScript Endpoint Discovery (LinkFinder)", "Kubernetes CIS Compliance Check (kube-bench)", "Kubernetes Security Scan (kube-hunter)", "LDAP Directory Dump (ldapdomaindump)", "Live JavaScript Secret Scan (SecretFinder)", "Login Brute-Forcing (Hydra)", "Mail Server User Enumeration (smtp-user-enum)", "Mobile App Static Scan (mobsfscan)", "Multi-Cloud Config Audit (ScoutSuite)", "Multi-Cloud Storage Discovery (CloudBrute)", "Network Share Enumeration (CrackMapExec)", "Node.js Code Security Scan (njsscan)", "Out-of-Band Interaction Testing (interactsh)", "Passive Parameter Discovery (ParamSpider)", "Password Hash Strength Check (hashcat)", "Phone Number OSINT (PhoneInfoga)", "Public Exposure Lookup (Shodan InternetDB)", "Python Code Security Scan (Bandit)", "Rails Code Security Scan (Brakeman)", "RDP Configuration Check (rdp-sec-check)", "Reflected Parameter Discovery (kxss)", "Smart Directory Discovery (Dirhunt)", "SSH Configuration Check (ssh-audit)", "SSL Labs Grade (ssllabs-scan)", "SSRF Testing (SSRFmap)", "Static Code Security Scan (Semgrep)", "Subdomain Permutation Discovery (altdns)", "Ultra-Fast Port Scan (RustScan)", "Username OSINT (Sherlock)", "VPN/IPSec Endpoint Check (ike-scan)", "Web Security Grade (Mozilla Observatory)"],
};

const EXAMPLES = [
  "check example.com for open ports",
  "look for leaked api keys on example.com",
  "check dnssec for example.com",
];

const CATEGORY_RULES = [
  { name: "Discovery & recon", keywords: ["Discovery", "Recon", "Enumeration", "Crawl", "OSINT", "Harvesting", "Probing", "Lookup", "Mapping", "Dump", "Gathering"] },
  { name: "Scanning & testing", keywords: ["Scan", "Testing", "Fuzz", "Brute-Forcing"] },
  { name: "Checks & audits", keywords: ["Check", "Audit", "Analysis", "Grade", "Compliance"] },
];
const CATEGORY_ORDER = ["Discovery & recon", "Scanning & testing", "Checks & audits", "Other"];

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
  return CATEGORY_ORDER.filter((cat) => groups[cat]).map((cat) => [cat, groups[cat]]);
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
  const sessionId = useSession();

  useEffect(() => {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
  }, []);

  const [lines, setLines] = useState([
    { kind: "hint", text: "Type what you want checked, in plain English — for example:" },
    { kind: "hint", text: EXAMPLES[0] },
  ]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState(null); // { text, target }
  const [preview, setPreview] = useState(null); // { description, risk } while typing
  const [helpOpen, setHelpOpen] = useState(false);

  function pushLine(kind, text) {
    setLines((prev) => [...prev, { kind, text }]);
  }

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
            setPreview({ description: data.description, risk: data.risk });
          } else {
            setPreview(null);
          }
        })
        .catch(() => setPreview(null));
    }, 450);
    return () => clearTimeout(timer);
  }, [input, pendingConfirm, busy]);

  async function runIntent(text) {
    setBusy(true);
    pushLine("system", "Running — this may take a moment...");
    try {
      const resp = await fetch(`${API_BASE}/api/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, session_id: sessionId || "" }),
      });
      const data = await resp.json();
      if (!data.ok && data.needs_authorization) {
        pushLine("error", data.message);
      } else if (!data.ok) {
        pushLine("error", data.message || "Something went wrong running that.");
      } else {
        pushLine("result", data.formatted || "Done, but there was nothing to report back.");
      }
    } catch (e) {
      pushLine("error", "Couldn't reach the server — it may be waking up. Try again in a moment.");
    }
    setBusy(false);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const text = input.trim();
    if (!text || busy) return;
    setInput("");

    if (pendingConfirm) {
      const confirmed = /^y(es)?$/i.test(text);
      const target = pendingConfirm.target;
      const originalText = pendingConfirm.text;
      setPendingConfirm(null);
      pushLine("user", text);
      if (!confirmed) {
        pushLine("system", "Okay, not running that.");
        return;
      }
      setBusy(true);
      try {
        await fetch(`${API_BASE}/api/authorize`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: sessionId || "", target }),
        });
      } catch (e) {
        pushLine("error", "Couldn't record that authorization — try again.");
        setBusy(false);
        return;
      }
      setBusy(false);
      await runIntent(originalText);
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

      if (data.needs_authorization) {
        pushLine(
          "system",
          `"${data.description}" — this actively checks ${data.target}. Reply "yes" to confirm you own it or have explicit permission to test it.`
        );
        setPendingConfirm({ text, target: data.target });
        return;
      }

      await runIntent(text);
    } catch (e) {
      setBusy(false);
      pushLine("error", "Couldn't reach the server — it may be waking up. Try again in a moment.");
    }
  }

  const features = [
    "Say what you want to check, in your own words — no commands to memorise",
    "Every scan is shown to you and confirmed before anything runs",
    "Results come back explained in plain language, never raw tool output",
  ];

  return (
    <div>
      <Head>
        <title>OPOSITE — plain-English security testing</title>
        <meta name="description" content="A plain-English interface for security testing and bug bounty work." />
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

      <button
        type="button"
        className="help-fab"
        onClick={() => setHelpOpen((v) => !v)}
        aria-label="How OPOSITE works"
        aria-expanded={helpOpen}
      >
        ?
      </button>
      {helpOpen ? (
        <div className="help-panel" role="dialog" aria-label="How OPOSITE works">
          <div className="help-panel-head">
            <h3>How it works</h3>
            <button type="button" className="help-close" onClick={() => setHelpOpen(false)} aria-label="Close">
              ×
            </button>
          </div>
          <ol>
            <li>Type what you want checked, in plain English — tap an example below the terminal to try one.</li>
            <li>If it&apos;s an active check, confirm with &ldquo;yes&rdquo; that you own or have permission to test it.</li>
            <li>Get the answer back in plain language, no raw tool output to decode.</li>
          </ol>
          <p>
            Only point it at systems you own or have permission to test —{" "}
            <Link href="/legal" className="inline-link">
              read the full policy
            </Link>
            .
          </p>
        </div>
      ) : null}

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
                Built to run in your browser — on a phone as easily as a laptop. No install, no setup.
              </p>

              <div className="terminal">
                <div className="terminal-bar">
                  <span className="dot dot-red" />
                  <span className="dot dot-amber" />
                  <span className="dot dot-green" />
                  <span className="terminal-title">oposite</span>
                </div>
                <div className="terminal-body">
                  <div className="lines-scroll">
                    {lines.map((line, i) => (
                      <div key={i} className={"line line-" + line.kind}>
                        {line.kind === "user" ? <span className="prompt">&gt; </span> : null}
                        {line.text}
                      </div>
                    ))}
                  </div>

                  <div className="example-chips">
                    {EXAMPLES.map((ex) => (
                      <button
                        key={ex}
                        type="button"
                        className="chip"
                        onClick={() => setInput(ex)}
                        disabled={busy}
                      >
                        {ex}
                      </button>
                    ))}
                  </div>

                  <form onSubmit={handleSubmit} className="input-row">
                    <span className="prompt">&gt;</span>
                    <input
                      className="terminal-input"
                      value={input}
                      onChange={(e) => setInput(e.target.value)}
                      placeholder={pendingConfirm ? "yes / no" : "e.g. " + EXAMPLES[1]}
                      disabled={busy}
                      autoComplete="off"
                      spellCheck="false"
                      aria-label="Ask OPOSITE to check something"
                    />
                    <button type="submit" className="send-btn" disabled={busy || !input.trim()} aria-label="Send">
                      &gt;
                    </button>
                  </form>

                  {preview ? (
                    <div className="preview-line">
                      Looks like: <strong>{preview.description}</strong> ({preview.risk})
                    </div>
                  ) : null}
                </div>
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
                  Both tiers are free to use right now — Pro has no paywall yet while billing
                  is being built.
                </p>
              </div>
              <div className="tool-tabs">
                <button className={"tool-tab" + (tab === "standard" ? " active" : "")} onClick={() => setTab("standard")}>
                  Standard, free
                </button>
                <button className={"tool-tab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
                  Pro, free for now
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

        .terminal {
          width: 100%;
          text-align: left;
          background: #09080600;
          border: 1px solid var(--panel-border);
          border-radius: 10px;
          overflow: hidden;
          box-shadow: 0 30px 60px -30px rgba(0, 0, 0, 0.6);
        }
        .terminal-bar {
          display: flex;
          align-items: center;
          gap: 7px;
          padding: 10px 14px;
          background: var(--panel);
          border-bottom: 1px solid var(--panel-border);
        }
        .dot {
          width: 9px;
          height: 9px;
          border-radius: 50%;
          display: inline-block;
        }
        .dot-red {
          background: #c0564a;
        }
        .dot-amber {
          background: #c7a033;
        }
        .dot-green {
          background: #6a9a5c;
        }
        .terminal-title {
          margin-left: 6px;
          color: var(--muted);
          font-size: 0.78rem;
        }
        .terminal-body {
          background: #0a0907;
          padding: clamp(16px, 4vw, 22px) clamp(14px, 4vw, 20px);
          font-family: Consolas, "SF Mono", Menlo, monospace;
          font-size: clamp(0.82rem, 3.4vw, 0.94rem);
          line-height: 1.8;
          display: flex;
          flex-direction: column;
          min-height: 46vh;
          word-break: break-word;
        }
        .lines-scroll {
          flex: 1;
          overflow-y: auto;
          min-height: 60px;
        }
        @media (max-width: 639px) {
          /* Tall, near-fullscreen terminal on phone - the terminal IS the app. */
          .terminal-body {
            min-height: 72vh;
          }
        }
        @media (min-width: 980px) {
          /* A real, roomy laptop-sized terminal instead of a small boxed-in demo. */
          .terminal-body {
            min-height: 440px;
          }
        }
        .example-chips {
          display: flex;
          flex-wrap: wrap;
          gap: 8px;
          margin: 10px 0 2px;
        }
        .chip {
          background: transparent;
          border: 1px solid var(--panel-border);
          color: var(--muted);
          font-family: inherit;
          font-size: 0.76rem;
          padding: 5px 10px;
          border-radius: 999px;
          cursor: pointer;
          transition: border-color 0.15s ease, color 0.15s ease;
        }
        .chip:hover:not(:disabled) {
          border-color: var(--gold);
          color: var(--gold-bright);
        }
        .chip:disabled {
          opacity: 0.5;
          cursor: default;
        }
        .preview-line {
          margin-top: 8px;
          color: var(--muted);
          font-size: 0.8rem;
        }
        .preview-line strong {
          color: var(--gold-bright);
          font-weight: 500;
        }
        .send-btn {
          background: transparent;
          border: 1px solid var(--panel-border);
          color: var(--gold-bright);
          font-family: inherit;
          width: 28px;
          height: 28px;
          border-radius: 6px;
          cursor: pointer;
          flex-shrink: 0;
        }
        .send-btn:disabled {
          opacity: 0.4;
          cursor: default;
        }
        .prompt {
          color: var(--gold-bright);
        }
        .line {
          white-space: pre-wrap;
        }
        .line-hint {
          color: var(--muted);
        }
        .line-user {
          color: var(--text);
        }
        .line-system {
          color: var(--gold-bright);
        }
        .line-error {
          color: #d08a7a;
        }
        .line-result {
          color: var(--text);
        }
        .input-row {
          display: flex;
          align-items: center;
          gap: 8px;
          margin-top: 4px;
        }
        .terminal-input {
          flex: 1;
          background: transparent;
          border: none;
          outline: none;
          color: var(--text);
          font: inherit;
          caret-color: var(--gold);
        }
        .terminal-input::placeholder {
          color: var(--muted);
          opacity: 0.6;
        }
        .terminal-input:disabled {
          opacity: 0.5;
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
        .help-fab {
          position: fixed;
          right: 18px;
          bottom: 18px;
          z-index: 20;
          width: 42px;
          height: 42px;
          border-radius: 50%;
          background: var(--gold);
          color: #1a1304;
          border: none;
          font-size: 1.1rem;
          font-weight: 700;
          cursor: pointer;
          box-shadow: 0 8px 22px -8px rgba(0, 0, 0, 0.6);
        }
        .help-panel {
          position: fixed;
          right: 18px;
          bottom: 68px;
          z-index: 20;
          width: min(320px, calc(100vw - 36px));
          background: var(--panel);
          border: 1px solid var(--panel-border);
          border-radius: 10px;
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
        }
        .help-close {
          background: transparent;
          border: none;
          color: var(--muted);
          font-size: 1.1rem;
          cursor: pointer;
          line-height: 1;
        }
        .help-panel ol {
          margin: 0 0 10px;
          padding-left: 18px;
          color: var(--text);
          font-size: 0.82rem;
          line-height: 1.6;
        }
        .help-panel p {
          margin: 0;
          color: var(--muted);
          font-size: 0.78rem;
          line-height: 1.5;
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
