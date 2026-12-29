import Head from "next/head";
import Link from "next/link";
import { useEffect, useState } from "react";

const API_BASE = ""; // Same-origin API: this site is served by the Railway FastAPI app.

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
  for (const tool of list) {
    const cat = categorize(tool.name);
    (groups[cat] = groups[cat] || []).push(tool);
  }
  return CATEGORY_ORDER.filter((cat) => groups[cat]).map((cat) => [cat, groups[cat].slice().sort((a, b) => a.name.localeCompare(b.name))]);
}

function RingMark({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="2" />
      <line x1="6.2" y1="17.8" x2="17.8" y2="6.2" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}


export default function Home() {
  const [tab, setTab] = useState("standard");
  const [catalog, setCatalog] = useState({ standard: [], pro: [], pro_max: [] });
  const [catalogState, setCatalogState] = useState("loading");

  useEffect(() => {
    let active = true;
    fetch(`${API_BASE}/api/catalog`, { cache: "no-store" })
      .then((response) => {
        if (!response.ok) throw new Error("Catalogue request failed");
        return response.json();
      })
      .then((data) => {
        if (!active) return;
        const tiers = data?.tiers;
        const validTiers = ["standard", "pro", "pro_max"].every(
          (tier) => Array.isArray(tiers?.[tier])
        );
        if (data?.ok !== true || !validTiers) {
          setCatalogState("error");
          return;
        }
        setCatalog(tiers);
        setCatalogState("ready");
      })
      .catch(() => {
        if (active) setCatalogState("error");
      });
    return () => { active = false; };
  }, []);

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
    "Active and intrusive checks require confirmation; every target must be in your authorized scope",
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
          href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap"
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
                <h3>Review higher-risk actions</h3>
                <p>Passive checks run after scope validation. Active and intrusive checks show the planned action and require your approval.</p>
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
                <h2>Integrated tool catalogue</h2>
                <p className="note">
                  Type what you want checked in the terminal — OPOSITE picks the right one from
                  this list.
                </p>
                <p className="note">
                  All released Standard and Pro tools are free during public beta. Pro Max has not been released, and checkout is disabled.
                </p>
              </div>
              <div className="tool-tabs">
                <button className={"tool-tab" + (tab === "standard" ? " active" : "")} onClick={() => setTab("standard")}>
                  Standard ({catalog.standard.length})
                </button>
                <button className={"tool-tab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
                  Pro ({catalog.pro.length}, free beta)
                </button>
                <button className={"tool-tab" + (tab === "pro_max" ? " active" : "")} onClick={() => setTab("pro_max")} disabled={catalog.pro_max.length === 0}>
                  Pro Max ({catalog.pro_max.length})
                </button>
              </div>
              <div className={"tool-pane" + (tab === "standard" ? " active" : "")}>
                {catalogState === "loading" ? <p className="note">Loading the current tool catalogue…</p> : null}
                {catalogState === "error" ? <p className="note">The tool catalogue could not be loaded. Refresh the page to try again.</p> : null}
                
                {groupByCategory(catalog.standard).map(([cat, tools]) => (
                  <div key={cat} className="tool-category">
                    <h3>{cat}</h3>
                    <div className="tool-grid">
                      {tools.map((tool) => (
                        <div key={tool.id}>
                          <strong>{tool.name}</strong>
                          {tool.paused ? <small className="tool-status">Temporarily paused</small> : null}
                          {tool.summary ? <p>{tool.summary}</p> : null}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <div className={"tool-pane" + (tab === "pro" ? " active" : "")}>
                {catalogState === "loading" ? <p className="note">Loading the current tool catalogue…</p> : null}
                {catalogState === "error" ? <p className="note">The tool catalogue could not be loaded. Refresh the page to try again.</p> : null}
                
                {groupByCategory(catalog.pro).map(([cat, tools]) => (
                  <div key={cat} className="tool-category">
                    <h3>{cat}</h3>
                    <div className="tool-grid">
                      {tools.map((tool) => (
                        <div key={tool.id}>
                          <strong>{tool.name}</strong>
                          {tool.paused ? <small className="tool-status">Temporarily paused</small> : null}
                          {tool.summary ? <p>{tool.summary}</p> : null}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <div className={"tool-pane" + (tab === "pro_max" ? " active" : "")}>
                {catalogState === "loading" ? <p className="note">Loading the current tool catalogue…</p> : null}
                {catalogState === "error" ? <p className="note">The tool catalogue could not be loaded. Refresh the page to try again.</p> : null}
                {catalogState === "ready" && catalog.pro_max.length === 0 ? <p className="note">Pro Max tools have not been released yet.</p> : null}
                {groupByCategory(catalog.pro_max).map(([cat, tools]) => (
                  <div key={cat} className="tool-category">
                    <h3>{cat}</h3>
                    <div className="tool-grid">
                      {tools.map((tool) => (
                        <div key={tool.id}>
                          <strong>{tool.name}</strong>
                          {tool.paused ? <small className="tool-status">Temporarily paused</small> : null}
                          {tool.summary ? <p>{tool.summary}</p> : null}
                        </div>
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
        .tool-grid p { color: var(--muted); font-size: 0.76rem; line-height: 1.45; margin: 5px 0 2px; }
        .tool-status { display: inline-block; margin-left: 8px; color: var(--gold-bright); font-size: 0.7rem; }
        .tool-tab:disabled { opacity: 0.45; cursor: not-allowed; }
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

        /* Premium, restrained website refresh: preserve OPOSITE's identity and gold accent. */
        :root {
          --bg: #090b0f;
          --panel: #11151b;
          --panel-border: #252c35;
          --text: #f4f6f8;
          --muted: #a1aab6;
          --gold: #d4b15d;
          --gold-bright: #f0d98e;
        }
        html, body { background: var(--bg); color: var(--text); }
        body { font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
        h1, h2, .step-num, .step h3, .tool-category h3 {
          font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }
        main { max-width: 1240px; padding-top: clamp(54px, 8vh, 88px); }
        @media (min-width: 980px) {
          .dashboard { grid-template-columns: minmax(0, 1fr) 360px; gap: clamp(36px, 5vw, 68px); }
        }
        .noise {
          background:
            radial-gradient(ellipse 900px 540px at 50% -14%, rgba(212,177,93,.10), transparent 65%),
            linear-gradient(180deg, rgba(255,255,255,.018), transparent 38%);
        }
        .gleam { opacity: .32; }
        .hero { margin-bottom: 54px; }
        .logo-row img {
          width: 76px; height: 76px; border-radius: 19px;
          animation: none; margin-bottom: 23px;
          box-shadow: 0 12px 36px rgba(0,0,0,.28);
        }
        h1 {
          font-size: clamp(2.8rem, 7vw, 4.65rem);
          line-height: 1.02; letter-spacing: -.075em; font-weight: 800;
        }
        .tagline {
          font-size: clamp(1.08rem, 2.3vw, 1.28rem);
          letter-spacing: -.025em; line-height: 1.55; max-width: 42ch;
        }
        .subtagline {
          color: var(--muted); font-size: .94rem; line-height: 1.7;
          max-width: 52ch; margin-top: 9px;
        }
        .btn {
          padding: 15px 25px; border-radius: 10px; font-size: .94rem;
          font-weight: 700; letter-spacing: -.01em;
          box-shadow: 0 8px 24px rgba(212,177,93,.13);
          transition: transform .18s ease, background .18s ease, box-shadow .18s ease;
        }
        .btn:hover { background: var(--gold-bright); transform: translateY(-2px); box-shadow: 0 12px 30px rgba(212,177,93,.2); }
        .note { color: var(--muted); }
        .steps { margin: 72px 0 58px; gap: 0 24px; }
        .step { gap: 9px; }
        .step-num { font-size: .75rem; font-weight: 700; }
        .step h3 { font-size: .96rem; letter-spacing: -.025em; }
        .step p { line-height: 1.7; }
        .card {
          background: linear-gradient(145deg, rgba(20,25,32,.98), rgba(14,18,24,.98));
          border: 1px solid var(--panel-border); border-radius: 18px;
          padding: 28px; box-shadow: 0 18px 55px rgba(0,0,0,.16);
        }
        .card-head h2 { font-size: 1.18rem; letter-spacing: -.04em; font-weight: 700; }
        .feature-list { gap: 18px; }
        .feature-list li { font-size: .91rem; line-height: 1.65; }
        .feature-list li > svg { color: var(--gold-bright); }
        .tool-tabs { gap: 7px; flex-wrap: wrap; }
        .tool-tab {
          border-color: #303844; color: #b6bfca; border-radius: 8px;
          padding: 9px 12px; font-size: .78rem; transition: all .18s ease;
        }
        .tool-tab.active { background: var(--gold); border-color: var(--gold); color: #17130a; }
        .tool-grid div { border-color: #252d37; padding: 9px 0; line-height: 1.5; }
        .tool-category h3 { font-weight: 700; letter-spacing: -.01em; }
        footer { border-top: 1px solid #252c35; padding-top: 20px; }
        footer a { text-decoration: none; }
        footer a:hover, .inline-link { color: var(--gold-bright); }
        a:focus-visible, button:focus-visible { outline: 2px solid var(--gold-bright); outline-offset: 4px; }
        @media (max-width: 979px) {
          main { max-width: 760px; }
          .dashboard { gap: 28px; }
        }
        @media (max-width: 640px) {
          main { padding-top: 46px; }
          .hero { margin-bottom: 38px; }
          .steps { margin: 48px 0 38px; }
          .card { padding: 22px 19px; border-radius: 15px; }
          .footer-links { gap: 12px; }
        }
        @media (prefers-reduced-motion: reduce) {
          .btn, .tool-tab { transition: none; }
        }

      `}</style>
    </div>
  );
}
