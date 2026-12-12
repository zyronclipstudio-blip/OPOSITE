import Head from "next/head";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";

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
  const [busy, setBusy] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState(null); // { text, target }
  const [preview, setPreview] = useState(null); // { description, risk } while typing
  const [helpOpen, setHelpOpen] = useState(false);

  function pushLine(kind, text) {
    setLines((prev) => [...prev, { kind, text }]);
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
              standard/
            </button>
            <button className={"etab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
              pro/
            </button>
          </div>
          <div className="explorer-tree">
            {groupByCategory(CATALOG[tab]).map(([cat, names]) => (
              <details key={cat} open>
                <summary>{cat}</summary>
                <ul>
                  {names.map((name) => (
                    <li key={name} title={name}>
                      {name}
                    </li>
                  ))}
                </ul>
              </details>
            ))}
          </div>
        </aside>
        {explorerOpen ? <div className="scrim" onClick={() => setExplorerOpen(false)} aria-hidden="true" /> : null}

        {/* Main editor pane */}
        <main className="editor-pane">
          <div className="tab-bar">
            <div className="file-tab active">
              <span className="file-dot" />
              terminal.ops
            </div>
          </div>

          <div className="editor-surface">
            <form onSubmit={handleSubmit} className="input-row">
              <span className="gutter">&gt;</span>
              <input
                className="terminal-input"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder={pendingConfirm ? "yes / no" : "e.g. " + EXAMPLES[1]}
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

            {preview ? (
              <div className="preview-line">
                Looks like: <strong>{preview.description}</strong> ({preview.risk})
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
            <div className="help-panel" role="dialog" aria-label="How OPOSITE works">
              <div className="help-panel-head">
                <h3>How it works</h3>
                <button type="button" className="help-close" onClick={() => setHelpOpen(false)} aria-label="Close">
                  ×
                </button>
              </div>
              <ol>
                <li>Type what you want checked, in plain English — tap an example chip to try one.</li>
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
        </main>
      </div>

      {/* Status bar, like VS Code's bottom bar */}
      <div className="statusbar">
        <span className="status-item">
          <span className={"status-dot" + (sessionId ? " on" : "")} />
          {sessionId ? "session ready" : API_BASE ? "connecting…" : "offline"}
        </span>
        <span className="status-item">{tab}</span>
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
          width: 48px;
          flex-shrink: 0;
          background: #202020;
          border-right: 1px solid var(--ide-border);
          display: flex;
          flex-direction: column;
          align-items: center;
          gap: 4px;
          padding-top: 10px;
        }
        .activity-icon {
          width: 40px;
          height: 40px;
          display: flex;
          align-items: center;
          justify-content: center;
          background: transparent;
          border: none;
          color: var(--ide-muted);
          cursor: pointer;
          border-left: 2px solid transparent;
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
            width: 280px;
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
          padding: 5px 6px;
          color: var(--ide-text);
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
          border-radius: 4px;
        }
        .explorer-tree li:hover {
          background: rgba(255, 255, 255, 0.05);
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
      `}</style>
    </div>
  );
}
