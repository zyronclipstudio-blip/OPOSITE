import Head from "next/head";
import { useEffect, useState } from "react";

const CATALOG = {
  standard: ["API Endpoint Discovery (kiterunner)", "Certificate Chain Analysis (SSLyze)", "Cloud Storage Bucket Check (S3Scanner)", "CMS Detection (CMSeeK)", "Command Injection Testing (commix)", "CORS Misconfiguration Check (Corsy)", "Cross-Site Scripting Test (dalfox)", "Deep OSINT Crawl (Photon)", "Deep Subdomain Discovery (amass)", "Default Credential Scanning (Changeme)", "Directory & File Discovery (feroxbuster)", "DNS Reconnaissance (dnsrecon)", "Document Metadata Harvesting (metagoofil)", "Drupal Security Scan (droopescan)", "Email Account Discovery (holehe)", "Exposed .git Folder Check (git-dumper)", "Fast Port Scan (naabu)", "Hidden Parameter Discovery (arjun)", "Historical URL Discovery (waybackurls)", "Joomla Security Scan (JoomScan)", "JWT Security Testing (jwt_tool)", "Live Host Probing (httpx)", "NoSQL Injection Testing (NoSQLMap)", "Open Redirect Testing (Oralyzer)", "Origin IP Discovery (CloudFail)", "Port & Service Scan (Nmap)", "Public Info Gathering (theHarvester)", "Quick TLS Check (sslscan)", "robots.txt Analysis (Parsero)", "Secret & Credential Scanning (gitleaks)", "Security Headers Check (shcheck)", "Server-Side Template Injection Testing (tplmap)", "Site Crawling (katana)", "SMB Network Enumeration (enum4linux-ng)", "SQL Injection Testing (sqlmap)", "Subdomain Discovery (Amass / subfinder)", "Subdomain Takeover Check (subzy)", "Technology Fingerprinting (whatweb)", "Templated Vulnerability Scan (Nuclei)", "TLS/SSL Configuration Check (testssl.sh)", "Typosquatting Domain Detection (dnstwist)", "Verified Secret Scanning (TruffleHog)", "Virtual Host Discovery (gobuster)", "Vulnerable JS Library Detection (retire.js)", "WAF Detection (wafw00f)", "Web Server Vulnerability Scan (nikto)", "Website Screenshotting (gowitness)", "WordPress Security Scan (wpscan)", "XXE Testing (XXExploiter)", "ZAP Baseline Scan (OWASP ZAP)"],
  pro: ["API Schema Fuzz Testing (Schemathesis)", "AWS IAM Privilege-Escalation Risk Scan (Cloudsplaining)", "Certificate Transparency Lookup (crt.sh)", "Cloud Security Audit (Prowler)", "Container Image Scanning (Trivy)", "Credential Audit (Impacket secretsdump)", "Dependency Vulnerability Scan (OSV-Scanner)", "DNSSEC Check (dig)", "Docker Host Compliance Check (Docker Bench)", "DOM-Aware Web App Scan (Arachni)", "Domain Registration Lookup (whois)", "Domain Relationship Mapping (BloodHound collector)", "Exposed Sensitive File Check (Snallygaster)", "Firebase Database Exposure Check (Firebase Scanner)", "Full Active Web App Scan (Wapiti)", "GitHub Leak Search (GitGraber)", "Go Code Security Scan (gosec)", "GraphQL Security Check (graphql-cop)", "Infrastructure-as-Code Scan (Checkov)", "JavaScript Endpoint Discovery (LinkFinder)", "Kubernetes CIS Compliance Check (kube-bench)", "Kubernetes Security Scan (kube-hunter)", "LDAP Directory Dump (ldapdomaindump)", "Live JavaScript Secret Scan (SecretFinder)", "Login Brute-Forcing (Hydra)", "Mail Server User Enumeration (smtp-user-enum)", "Mobile App Static Scan (mobsfscan)", "Multi-Cloud Config Audit (ScoutSuite)", "Multi-Cloud Storage Discovery (CloudBrute)", "Network Share Enumeration (CrackMapExec)", "Node.js Code Security Scan (njsscan)", "Out-of-Band Interaction Testing (interactsh)", "Passive Parameter Discovery (ParamSpider)", "Password Hash Strength Check (hashcat)", "Phone Number OSINT (PhoneInfoga)", "Public Exposure Lookup (Shodan InternetDB)", "Python Code Security Scan (Bandit)", "Rails Code Security Scan (Brakeman)", "RDP Configuration Check (rdp-sec-check)", "Reflected Parameter Discovery (kxss)", "Smart Directory Discovery (Dirhunt)", "SSH Configuration Check (ssh-audit)", "SSL Labs Grade (ssllabs-scan)", "SSRF Testing (SSRFmap)", "Static Code Security Scan (Semgrep)", "Subdomain Permutation Discovery (altdns)", "Ultra-Fast Port Scan (RustScan)", "Username OSINT (Sherlock)", "VPN/IPSec Endpoint Check (ike-scan)", "Web Security Grade (Mozilla Observatory)"],
};

const SCENARIOS = [
  { phrase: "check example.com for open ports", result: "Running <b>Nmap</b> port &amp; service scan on example.com..." },
  { phrase: "look for leaked api keys on example.com", result: "Running <b>TruffleHog</b> secret scan on example.com..." },
  { phrase: "scan example.com for sql injection", result: "Running <b>sqlmap</b> injection test on example.com..." },
];

export default function Home() {
  const [tab, setTab] = useState("standard");
  const [typed, setTyped] = useState("");
  const [result, setResult] = useState("");
  const [showResult, setShowResult] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

    async function typeText(text) {
      setTyped("");
      for (let c = 0; c < text.length; c++) {
        if (cancelled) return;
        setTyped((prev) => prev + text[c]);
        await sleep(28);
      }
    }

    async function eraseText(text) {
      for (let c = text.length; c > 0; c--) {
        if (cancelled) return;
        setTyped(text.slice(0, c - 1));
        await sleep(12);
      }
    }

    async function loop() {
      let i = 0;
      while (!cancelled) {
        const scenario = SCENARIOS[i % SCENARIOS.length];
        i++;

        setShowResult(false);
        setResult("");

        await typeText(scenario.phrase);
        if (cancelled) return;
        await sleep(500);

        setResult(scenario.result);
        setShowResult(true);
        await sleep(2200);

        setShowResult(false);
        await sleep(300);
        await eraseText(scenario.phrase);
        await sleep(400);
      }
    }

    loop();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <>
      <Head>
        <title>OPOSITE</title>
        <link rel="icon" type="image/png" href="/favicon.png" />
      </Head>
      <main>
        <div className="logo-row">
          <img src="/favicon.png" alt="OPOSITE logo" />
          <h1>OPOSITE</h1>
        </div>
        <p className="tagline">A plain-English interface for security testing and bug bounty work.</p>
        <p className="tagline" style={{ marginTop: "-24px", fontSize: "0.85rem" }}>Proudly by Zyron</p>

        <div className="card">
          <p>
            Tell it what you want to check, in ordinary English. OPOSITE turns that
            into a real, proven security tool running behind the scenes - and shows
            you exactly what it&apos;s about to do before anything runs.
          </p>

          <div className="demo">
            <span className="prompt">&gt;</span>
            <span className="typed">{typed}</span>
            <span className="cursor"></span>
            <span className={"result" + (showResult ? " show" : "")} dangerouslySetInnerHTML={{ __html: result }} />
          </div>

          <a className="btn" style={{ marginTop: "20px" }} href="https://github.com/zyronclipstudio-blip/OPOSITE/actions/workflows/build-exe.yml" target="_blank" rel="noopener noreferrer">
            Get the Windows App
          </a>
          <a className="btn-secondary" href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">
            View the Code
          </a>

          <p className="note">
            That button opens the latest build on GitHub. Click the newest run at
            the top, then grab <strong>OPOSITE.exe</strong> under &quot;Artifacts&quot; near
            the bottom of that page (this needs a free GitHub sign-in - that part&apos;s
            on GitHub, not us). Double-click the file afterward - no Python or
            anything else to install first.
          </p>
        </div>

        <div className="card">
          <strong>What it&apos;s for</strong>
          <ul>
            <li>Checking a target you&apos;re authorized to test, in plain English</li>
            <li>Every scan is previewed and confirmed before it runs - nothing fires silently</li>
            <li>Results come back explained in plain language, not raw tool output</li>
          </ul>
        </div>

        <div className="card">
          <strong>All 100 tools</strong>
          <p className="note" style={{ marginTop: "6px" }}>
            This is a reference list, not a live scanner - nothing here runs
            from your browser. Inside the app, you either type what you want
            in plain English, or open its own &quot;Tools&quot; panel and click a tool
            to run it directly - no browser, no typing required either way.
          </p>
          <div className="tool-tabs">
            <button className={"tool-tab" + (tab === "standard" ? " active" : "")} onClick={() => setTab("standard")}>
              Standard (free)
            </button>
            <button className={"tool-tab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
              Pro
            </button>
          </div>
          <div className={"tool-pane" + (tab === "standard" ? " active" : "")}>
            <div className="tool-grid">
              {CATALOG.standard.map((name) => (
                <div key={name}>{name}</div>
              ))}
            </div>
          </div>
          <div className={"tool-pane" + (tab === "pro" ? " active" : "")}>
            <div className="tool-grid">
              {CATALOG.pro.map((name) => (
                <div key={name}>{name}</div>
              ))}
            </div>
          </div>
        </div>

        <footer>
          <a href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">
            github.com/zyronclipstudio-blip/OPOSITE
          </a>
        </footer>
      </main>

      <style jsx global>{`
        :root {
          --bg: #0b0b0a;
          --panel: #141210;
          --text: #efe9dc;
          --muted: #9a917e;
          --accent: #d4af37;
          --accent-soft: #ebcd78;
          --border: #2a2520;
        }
        * {
          box-sizing: border-box;
        }
        body {
          margin: 0;
          background: var(--bg);
          color: var(--text);
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
          display: flex;
          flex-direction: column;
          align-items: center;
          min-height: 100vh;
          padding: 16px;
        }
        main {
          max-width: 640px;
          width: 100%;
          margin-top: 8vh;
        }
        h1 {
          font-size: 2.4rem;
          margin: 0 0 4px 0;
          letter-spacing: 0.5px;
        }
        .tagline {
          color: var(--muted);
          font-size: 1.05rem;
          margin: 0 0 32px 0;
        }
        .card {
          background: var(--panel);
          border: 1px solid var(--border);
          border-radius: 12px;
          padding: 28px;
          margin-bottom: 20px;
        }
        .logo-row {
          display: flex;
          flex-direction: column;
          align-items: center;
          gap: 14px;
          margin-bottom: 10px;
          text-align: center;
        }
        .logo-row img {
          width: 104px;
          height: 104px;
          border-radius: 22px;
          animation: logoGlow 3.6s ease-in-out infinite;
        }
        @keyframes logoGlow {
          0%, 100% {
            box-shadow: 0 0 0px rgba(212, 175, 55, 0);
            filter: brightness(1);
          }
          50% {
            box-shadow: 0 0 36px 6px rgba(212, 175, 55, 0.55);
            filter: brightness(1.12);
          }
        }
        .btn {
          display: inline-block;
          background: var(--accent);
          color: #1a1304;
          font-weight: 700;
          text-decoration: none;
          padding: 14px 24px;
          border-radius: 8px;
          font-size: 1.05rem;
        }
        .btn:hover {
          opacity: 0.88;
        }
        .btn-secondary {
          display: inline-block;
          background: transparent;
          color: var(--text);
          border: 1px solid var(--border);
          text-decoration: none;
          padding: 13px 22px;
          border-radius: 8px;
          font-size: 0.95rem;
          margin-left: 10px;
        }
        .note {
          color: var(--muted);
          font-size: 0.9rem;
          margin-top: 14px;
          line-height: 1.5;
        }
        ul {
          color: var(--muted);
          line-height: 1.7;
          padding-left: 20px;
        }
        footer {
          margin-top: 40px;
          color: var(--muted);
          font-size: 0.85rem;
        }
        footer a {
          color: var(--muted);
        }
        .tool-tabs {
          display: flex;
          gap: 8px;
          margin-bottom: 14px;
        }
        .tool-tab {
          background: transparent;
          border: 1px solid var(--border);
          color: var(--muted);
          font: inherit;
          font-size: 0.9rem;
          padding: 8px 16px;
          border-radius: 7px;
          cursor: pointer;
        }
        .tool-tab.active {
          background: var(--accent);
          border-color: var(--accent);
          color: #1a1304;
          font-weight: 700;
        }
        .tool-grid {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 6px 18px;
        }
        @media (max-width: 480px) {
          .tool-grid {
            grid-template-columns: 1fr;
          }
        }
        .tool-grid div {
          color: var(--text);
          font-size: 0.88rem;
          padding: 5px 0;
          border-bottom: 1px solid var(--border);
        }
        .tool-pane {
          display: none;
        }
        .tool-pane.active {
          display: block;
        }
        .demo {
          background: #0a0908;
          border: 1px solid var(--border);
          border-radius: 10px;
          padding: 20px 22px;
          font-family: Consolas, "SF Mono", Menlo, monospace;
          font-size: 0.95rem;
          line-height: 1.8;
          min-height: 92px;
        }
        .demo .prompt {
          color: var(--accent-soft);
        }
        .demo .typed {
          color: var(--text);
        }
        .demo .cursor {
          display: inline-block;
          width: 8px;
          height: 1em;
          background: var(--accent);
          vertical-align: text-bottom;
          margin-left: 2px;
          animation: blink 0.9s steps(1) infinite;
        }
        .demo .result {
          color: var(--muted);
          display: block;
          margin-top: 10px;
          opacity: 0;
          transition: opacity 0.4s ease;
        }
        .demo .result.show {
          opacity: 1;
        }
        .demo .result b {
          color: var(--accent);
        }
        @keyframes blink {
          50% {
            opacity: 0;
          }
        }
      `}</style>
    </>
  );
}
