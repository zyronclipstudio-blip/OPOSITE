import Head from "next/head";
import Link from "next/link";
import { useEffect, useState } from "react";

const API_BASE = ""; // Same-origin API: this site is served by the Railway FastAPI app.

const CATEGORY_RULES = [
  { name: "Discovery & recon", keywords: ["Discovery", "Recon", "Enumeration", "Crawl", "OSINT", "Harvesting", "Probing", "Lookup", "Mapping", "Dump", "Gathering", "Search", "Leak"] },
  { name: "Scanning & testing", keywords: ["Scan", "Testing", "Test", "Fuzz", "Brute-Forcing"] },
  { name: "Checks & audits", keywords: ["Check", "Audit", "Analysis", "Grade", "Compliance"] },
  { name: "Detection & fingerprinting", keywords: ["Detection", "Fingerprinting", "Screenshotting"] },
];
const CATEGORY_ORDER = ["Discovery & recon", "Scanning & testing", "Checks & audits", "Detection & fingerprinting", "Other"];

function categorize(name) {
  for (const rule of CATEGORY_RULES) {
    if (rule.keywords.some((keyword) => name.includes(keyword))) return rule.name;
  }
  return "Other";
}

function groupByCategory(list) {
  const groups = {};
  for (const tool of list) {
    const category = categorize(tool.name);
    (groups[category] = groups[category] || []).push(tool);
  }
  return CATEGORY_ORDER
    .filter((category) => groups[category])
    .map((category) => [category, groups[category].slice().sort((a, b) => a.name.localeCompare(b.name))]);
}

function RingMark({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="2" />
      <line x1="6.2" y1="17.8" x2="17.8" y2="6.2" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

function ToolGroups({ items }) {
  return groupByCategory(items).map(([category, tools]) => (
    <section className="tool-category" key={category}>
      <h3>{category}</h3>
      <div className="tool-grid">
        {tools.map((tool) => (
          <article className="tool-item" key={tool.id}>
            <div className="tool-name">
              <strong>{tool.name}</strong>
              {tool.paused ? <small className="tool-status">Temporarily paused</small> : null}
            </div>
            {tool.summary ? <p>{tool.summary}</p> : null}
          </article>
        ))}
      </div>
    </section>
  ));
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
    <div className="site-shell">
      <Head>
        <title>OPOSITE — Windows security tool manager</title>
        <meta name="description" content="Download OPOSITE for Windows. Discover, install, update, and manage security tools from one local desktop app." />
        <link rel="icon" type="image/png" href="/favicon.png" />
        <meta name="theme-color" content="#090c10" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="true" />
        <link
          href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap"
          rel="stylesheet"
        />
      </Head>

      <div className="page-glow" aria-hidden="true" />
      <div className="page-grid" aria-hidden="true" />

      <header className="site-header">
        <Link href="/" className="brand" aria-label="OPOSITE home">
          <img src="/favicon.png" alt="OPOSITE logo" />
          <span>OPOSITE</span>
        </Link>
        <nav className="site-nav" aria-label="Main navigation">
          <a href="#how-it-works">How it works</a>
          <a href="#tool-catalogue">Tool catalogue</a>
          <Link href="/legal">Authorized use</Link>
        </nav>
        <Link href="/download" className="header-download">Download for Windows <span aria-hidden="true">↗</span></Link>
      </header>

      <main className="site-main">
        <section className="hero">
          <div className="hero-copy">
            <div className="eyebrow"><span className="eyebrow-dot" /> WINDOWS DESKTOP APP</div>
            <h1>OPOSITE<span className="hero-period">.</span></h1>
            <p className="tagline">Your Windows home for offensive security tools.</p>
            <p className="subtagline">
              Discover, install, and manage your security toolkit from one clean Windows desktop app.
            </p>
            <div className="hero-actions">
              <Link href="/download" className="btn">Download OPOSITE for Windows <span aria-hidden="true">↗</span></Link>
              <a href="#how-it-works" className="btn-quiet">See how it works <span aria-hidden="true">↓</span></a>
            </div>
            <p className="permission-note">
              Only point it at systems you own or have permission to test —{" "}
              <Link href="/legal" className="inline-link">read the full policy</Link>.
            </p>
            <div className="hero-facts" aria-label="Product details">
              <span><i aria-hidden="true" /> Windows 10 and 11</span>
              <span><i aria-hidden="true" /> Local-first workflow</span>
              <span><i aria-hidden="true" /> Free public beta</span>
            </div>
          </div>

          <div className="hero-visual">
            <div className="visual-label"><span>PRODUCT OVERVIEW</span><span>ILLUSTRATIVE PREVIEW</span></div>
            <div className="app-preview">
              <div className="preview-titlebar">
                <div className="window-dots" aria-hidden="true"><i /><i /><i /></div>
                <div className="preview-wordmark"><img src="/favicon.png" alt="" /> OPOSITE <span>/ WORKSPACE</span></div>
                <span className="preview-window-mark">DESKTOP</span>
              </div>
              <div className="preview-layout">
                <aside className="preview-sidebar" aria-hidden="true">
                  <div className="preview-side-label">OPOSITE</div>
                  <div className="preview-nav-item selected"><span className="preview-nav-icon">⌂</span> Dashboard</div>
                  <div className="preview-nav-item"><span className="preview-nav-icon">▦</span> Discover tools</div>
                  <div className="preview-nav-item"><span className="preview-nav-icon">✓</span> Installed tools</div>
                  <div className="preview-nav-item"><span className="preview-nav-icon">↻</span> Updates</div>
                  <div className="preview-nav-item"><span className="preview-nav-icon">⚙</span> Settings</div>
                  <div className="preview-sidebar-bottom"><span className="local-indicator" /> WINDOWS DESKTOP</div>
                </aside>
                <div className="preview-content">
                  <div className="preview-overline">YOUR SECURITY TOOLKIT</div>
                  <h2>Everything you install, in one place.</h2>
                  <p className="preview-description">Find a tool, install it into Kali Linux, and track its setup from the Windows app.</p>
                  <div className="request-card">
                    <span className="request-label">TOOL INSTALLATION</span>
                    <p>Metasploit Framework · Available</p>
                    <div className="request-bottom"><span>Kali Linux environment</span><span className="request-arrow">↗</span></div>
                  </div>
                  <div className="preview-process">
                    <div><span>01</span><strong>Discover</strong></div>
                    <div><span>02</span><strong>Install</strong></div>
                    <div><span>03</span><strong>Keep updated</strong></div>
                  </div>
                </div>
              </div>
            </div>
            <p className="preview-caption">Illustrative preview of the Windows tool manager. Installation and management are handled from OPOSITE.</p>
          </div>
        </section>

        <section className="workflow-section" id="how-it-works" aria-labelledby="workflow-title">
          <div className="section-heading">
            <div>
              <p className="section-kicker">A CLEARER WORKFLOW</p>
              <h2 id="workflow-title">From discovery to installation.</h2>
            </div>
            <p className="section-summary">A simple way to find the tools you need and keep their installation status organized.</p>
          </div>
          <div className="workflow-grid">
            <article className="workflow-card">
              <span className="step-number">01</span>
              <h3>Find the right tool</h3>
              <p>Browse a curated catalogue of offensive security tools with clear descriptions.</p>
            </article>
            <article className="workflow-card">
              <span className="step-number">02</span>
              <h3>Install through Kali</h3>
              <p>OPOSITE uses Kali Linux on Windows as the installation environment instead of maintaining a separate tool runtime.</p>
            </article>
            <article className="workflow-card">
              <span className="step-number">03</span>
              <h3>Manage from Windows</h3>
              <p>See what is installed, what needs attention, and which updates are available.</p>
            </article>
          </div>
        </section>

        <section className="principles-card" aria-label="OPOSITE features">
          <div className="principles-intro">
            <p className="section-kicker">BUILT AROUND CLARITY</p>
            <h2>Powerful tools.<br /><span>Clear decisions.</span></h2>
          </div>
          <ul className="feature-list">
            {features.map((feature) => (
              <li key={feature}><RingMark /><span>{feature}</span></li>
            ))}
          </ul>
        </section>

        <section className="catalogue-section" id="tool-catalogue" aria-labelledby="catalogue-title">
          <div className="section-heading catalogue-heading">
            <div>
              <p className="section-kicker">INTEGRATED TOOLING</p>
              <h2 id="catalogue-title">Integrated tool catalogue</h2>
              <p className="catalogue-description">Type what you want checked in the terminal — OPOSITE picks the right one from this list.</p>
            </div>
            <div className="beta-note">
              <span className="beta-dot" />
              <div><strong>Public beta</strong><small>All released Standard and Pro tools are free. Pro Max has not been released, and checkout is disabled.</small></div>
            </div>
          </div>

          <div className="catalogue-card">
            <div className="catalogue-toolbar">
              <div className="catalogue-tabs" role="tablist" aria-label="Tool tiers">
                <button type="button" role="tab" aria-selected={tab === "standard"} className={"tool-tab" + (tab === "standard" ? " active" : "")} onClick={() => setTab("standard")}>
                  Standard <span>{catalog.standard.length}</span>
                </button>
                <button type="button" role="tab" aria-selected={tab === "pro"} className={"tool-tab" + (tab === "pro" ? " active" : "")} onClick={() => setTab("pro")}>
                  Pro <span>{catalog.pro.length}</span>
                </button>
                <button type="button" role="tab" aria-selected={tab === "pro_max"} className={"tool-tab" + (tab === "pro_max" ? " active" : "")} onClick={() => setTab("pro_max")} disabled={catalog.pro_max.length === 0}>
                  Pro Max <span>{catalog.pro_max.length}</span>
                </button>
              </div>
              <span className="catalogue-count">
                {catalogState === "ready" ? `${catalog[tab].length} tools in this tier` : "Catalogue status"}
              </span>
            </div>

            <div className="catalogue-content">
              {catalogState === "loading" ? <p className="catalogue-message">Loading the current tool catalogue…</p> : null}
              {catalogState === "error" ? <p className="catalogue-message">The tool catalogue could not be loaded. Refresh the page to try again.</p> : null}
              {catalogState === "ready" && tab === "pro_max" && catalog.pro_max.length === 0 ? <p className="catalogue-message">Pro Max tools have not been released yet.</p> : null}
              {catalogState === "ready" ? <ToolGroups items={catalog[tab]} /> : null}
            </div>
          </div>
        </section>

        <footer className="site-footer">
          <span>Built for responsible security work</span>
          <div className="footer-links">
            <Link href="/legal">Authorized use policy</Link>
            <a href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">github.com/zyronclipstudio-blip/OPOSITE</a>
          </div>
        </footer>
      </main>

      <style jsx global>{`
        :root {
          color-scheme: dark;
          --bg: #090c10;
          --surface: #10151c;
          --surface-raised: #151c25;
          --line: #293340;
          --text: #edf1f6;
          --muted: #a3a3a3;
          --muted-soft: #858d97;
          --gold: #d4af37;
          --gold-light: #ead18c;
        }
        * { box-sizing: border-box; }
        html { scroll-behavior: smooth; background: var(--bg); }
        body {
          margin: 0;
          background: var(--bg);
          color: var(--text);
          font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
          -webkit-font-smoothing: antialiased;
        }
        a { color: inherit; }
        button { font: inherit; }
        .site-shell { min-height: 100vh; position: relative; overflow: hidden; isolation: isolate; }
        .page-glow {
          position: absolute; z-index: -2; pointer-events: none;
          width: 1100px; height: 850px; top: -510px; left: 50%; transform: translateX(-50%);
          background: radial-gradient(ellipse, rgba(212,175,55,.15), transparent 68%);
        }
        .page-grid {
          position: absolute; z-index: -1; inset: 0; pointer-events: none; opacity: .17;
          background-image: linear-gradient(rgba(255,255,255,.035) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.035) 1px, transparent 1px);
          background-size: 54px 54px;
          mask-image: linear-gradient(to bottom, black, transparent 72%);
        }
        .site-header {
          width: min(1240px, calc(100% - 64px)); min-height: 82px; margin: 0 auto;
          display: flex; align-items: center; justify-content: space-between; gap: 28px;
          border-bottom: 1px solid rgba(255,255,255,.08);
        }
        .brand { display: inline-flex; align-items: center; gap: 12px; text-decoration: none; font-size: .92rem; font-weight: 800; letter-spacing: .12em; flex-shrink: 0; }
        .brand img { display: block; width: 38px; height: 38px; border-radius: 10px; }
        .site-nav { display: flex; align-items: center; gap: clamp(20px, 3vw, 38px); }
        .site-nav a, .btn-quiet { text-decoration: none; color: var(--muted); font-size: .84rem; transition: color .18s ease; }
        .site-nav a:hover, .btn-quiet:hover, .footer-links a:hover { color: var(--gold-light); }
        .header-download {
          display: inline-flex; align-items: center; gap: 10px; padding: 11px 15px;
          color: var(--text); text-decoration: none; border: 1px solid #3a414b; border-radius: 8px;
          font-size: .8rem; font-weight: 650; transition: border-color .18s ease, background .18s ease;
          flex-shrink: 0;
        }
        .header-download:hover { border-color: var(--gold); background: rgba(212,175,55,.07); }
        .header-download span { color: var(--gold-light); }
        .site-main { width: min(1240px, calc(100% - 64px)); margin: 0 auto; padding: 0 0 36px; }
        .hero {
          display: grid; grid-template-columns: minmax(0, .92fr) minmax(0, 1.08fr);
          gap: clamp(42px, 6vw, 84px); align-items: center; padding: 80px 0 88px;
        }
        .hero-copy { min-width: 0; }
        .eyebrow {
          display: inline-flex; align-items: center; gap: 9px; padding: 8px 11px;
          border: 1px solid rgba(212,175,55,.27); border-radius: 999px;
          color: var(--gold-light); background: rgba(212,175,55,.055);
          font-size: .66rem; font-weight: 750; letter-spacing: .16em;
        }
        .eyebrow-dot, .beta-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--gold); box-shadow: 0 0 13px rgba(212,175,55,.65); }
        h1 { margin: 28px 0 17px; font-size: clamp(4.1rem, 8vw, 7rem); line-height: .94; letter-spacing: -.09em; font-weight: 850; }
        .hero-period { color: var(--gold); }
        .tagline { max-width: 34ch; color: var(--text); margin: 0; font-size: clamp(1.2rem, 2.2vw, 1.55rem); line-height: 1.5; letter-spacing: -.04em; font-weight: 550; }
        .subtagline { max-width: 52ch; margin: 15px 0 0; color: var(--muted); font-size: .94rem; line-height: 1.8; }
        .hero-actions { display: flex; align-items: center; gap: 23px; flex-wrap: wrap; margin-top: 28px; }
        .btn {
          display: inline-flex; align-items: center; gap: 19px; min-height: 49px; padding: 0 18px;
          border-radius: 8px; background: var(--gold); color: #17130a; text-decoration: none;
          font-size: .84rem; font-weight: 750; box-shadow: 0 10px 28px rgba(212,175,55,.14);
          transition: background .18s ease, transform .18s ease, box-shadow .18s ease;
        }
        .btn:hover { background: var(--gold-light); transform: translateY(-2px); box-shadow: 0 13px 30px rgba(212,175,55,.2); }
        .btn span { font-size: 1rem; }
        .btn-quiet { display: inline-flex; align-items: center; gap: 8px; }
        .permission-note { margin: 25px 0 0; color: var(--muted-soft); font-size: .76rem; line-height: 1.7; }
        .inline-link { color: var(--gold-light); text-decoration: underline; text-decoration-color: rgba(240,217,142,.4); text-underline-offset: 3px; }
        .hero-facts { display: flex; gap: 17px 21px; flex-wrap: wrap; margin-top: 35px; padding-top: 19px; border-top: 1px solid var(--line); }
        .hero-facts span { display: inline-flex; align-items: center; gap: 7px; color: var(--muted); font-size: .7rem; }
        .hero-facts i { width: 5px; height: 5px; display: inline-block; border-radius: 50%; background: var(--gold); }
        .hero-visual { min-width: 0; }
        .visual-label { display: flex; justify-content: space-between; gap: 14px; margin: 0 0 11px; color: var(--muted-soft); font-size: .59rem; font-weight: 750; letter-spacing: .14em; }
        .app-preview {
          overflow: hidden; border: 1px solid #39414b; border-radius: 14px;
          background: #0e1218; box-shadow: 0 30px 90px rgba(0,0,0,.4), 0 0 0 7px rgba(255,255,255,.015);
        }
        .preview-titlebar { min-height: 46px; padding: 0 15px; display: flex; align-items: center; justify-content: space-between; gap: 12px; border-bottom: 1px solid #252d37; background: #121820; }
        .window-dots { display: flex; gap: 5px; }
        .window-dots i { display: block; width: 6px; height: 6px; border-radius: 50%; background: #56616e; }
        .window-dots i:first-child { background: #a17d42; }
        .preview-wordmark { display: inline-flex; align-items: center; gap: 7px; color: #e9edf1; font-size: .58rem; font-weight: 800; letter-spacing: .09em; }
        .preview-wordmark img { width: 17px; height: 17px; border-radius: 4px; }
        .preview-wordmark span { color: #77818d; font-weight: 550; }
        .preview-window-mark { color: #7f8a96; font-size: .52rem; letter-spacing: .1em; }
        .preview-layout { display: grid; grid-template-columns: 145px minmax(0, 1fr); min-height: 340px; }
        .preview-sidebar { display: flex; flex-direction: column; gap: 7px; padding: 20px 12px 13px; border-right: 1px solid #252d37; background: #0c1016; }
        .preview-side-label { margin: 1px 7px 12px; color: #77818e; font-size: .53rem; font-weight: 750; letter-spacing: .13em; }
        .preview-nav-item { padding: 10px 8px; border-radius: 6px; color: #8c97a3; font-size: .62rem; white-space: nowrap; }
        .preview-nav-item.selected { background: rgba(212,175,55,.11); color: #ead18c; }
        .preview-nav-icon { display: inline-block; width: 19px; color: #d4af37; font-size: .78rem; }
        .preview-sidebar-bottom { display: flex; align-items: center; gap: 7px; margin: auto 4px 0; padding-top: 14px; border-top: 1px solid #242c36; color: #7e8995; font-size: .49rem; letter-spacing: .06em; }
        .local-indicator { width: 5px; height: 5px; border-radius: 50%; background: #8caf8e; }
        .preview-content { min-width: 0; padding: clamp(19px, 3vw, 29px); }
        .preview-overline { color: var(--gold-light); font-size: .55rem; font-weight: 750; letter-spacing: .14em; }
        .preview-content h2 { max-width: 380px; margin: 13px 0 7px; color: #f1f3f6; font-size: clamp(1.05rem, 2vw, 1.4rem); line-height: 1.25; letter-spacing: -.045em; }
        .preview-description { max-width: 370px; margin: 0; color: #8c97a3; font-size: .68rem; line-height: 1.65; }
        .request-card { margin-top: 23px; padding: 14px; border: 1px solid #3a414a; border-radius: 9px; background: linear-gradient(145deg, #151c25, #11161d); }
        .request-label { color: #d8bd76; font-size: .51rem; font-weight: 750; letter-spacing: .12em; }
        .request-card p { margin: 12px 0 19px; color: #dce2e8; font-size: .76rem; line-height: 1.5; }
        .request-bottom { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-top: 10px; border-top: 1px solid #2b333d; color: #788491; font-size: .53rem; }
        .request-arrow { display: grid; place-items: center; width: 23px; height: 23px; border-radius: 6px; background: var(--gold); color: #19150d; font-size: .8rem; }
        .preview-process { display: grid; grid-template-columns: repeat(3, 1fr); gap: 9px; margin-top: 13px; }
        .preview-process div { display: flex; flex-direction: column; gap: 5px; min-width: 0; padding: 10px 9px; border: 1px solid #29323c; border-radius: 7px; background: rgba(255,255,255,.015); }
        .preview-process span { color: var(--gold-light); font-size: .5rem; font-weight: 750; }
        .preview-process strong { color: #c4cdd6; font-size: .55rem; font-weight: 600; }
        .preview-caption { margin: 13px 0 0; color: var(--muted-soft); font-size: .67rem; line-height: 1.5; }
        .workflow-section, .catalogue-section { padding-top: 42px; }
        .section-heading { display: flex; align-items: end; justify-content: space-between; gap: 30px; margin-bottom: 23px; }
        .section-kicker { margin: 0 0 11px; color: var(--gold-light); font-size: .63rem; font-weight: 750; letter-spacing: .16em; }
        .section-heading h2, .principles-intro h2 { margin: 0; font-size: clamp(1.75rem, 4vw, 2.55rem); line-height: 1.12; letter-spacing: -.065em; font-weight: 750; }
        .section-summary { max-width: 380px; margin: 0 0 3px; color: var(--muted); font-size: .82rem; line-height: 1.7; }
        .workflow-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
        .workflow-card { min-height: 190px; padding: 25px 24px; border: 1px solid var(--line); border-radius: 11px; background: linear-gradient(145deg, #141a22, #10151b); transition: transform .18s ease, border-color .18s ease; }
        .workflow-card:hover { transform: translateY(-3px); border-color: #49515d; }
        .step-number { color: var(--gold-light); font-size: .67rem; font-weight: 800; letter-spacing: .13em; }
        .workflow-card h3 { margin: 19px 0 8px; font-size: 1.03rem; letter-spacing: -.035em; }
        .workflow-card p { max-width: 42ch; margin: 0; color: var(--muted); font-size: .79rem; line-height: 1.75; }
        .principles-card { display: grid; grid-template-columns: .72fr 1.28fr; gap: 40px; align-items: center; margin-top: 22px; padding: 31px 34px; border: 1px solid #35404b; border-radius: 13px; background: linear-gradient(120deg, rgba(212,175,55,.09), rgba(18,23,30,.96) 42%); }
        .principles-intro h2 { font-size: clamp(1.55rem, 3vw, 2rem); }
        .principles-intro h2 span { color: var(--gold-light); }
        .feature-list { display: flex; flex-direction: column; gap: 13px; margin: 0; padding: 0; list-style: none; }
        .feature-list li { display: flex; align-items: flex-start; gap: 12px; color: #dce2e8; font-size: .8rem; line-height: 1.6; }
        .feature-list svg { flex: 0 0 auto; margin-top: 1px; color: var(--gold-light); }
        .catalogue-section { padding-top: 76px; }
        .catalogue-heading { align-items: center; margin-bottom: 22px; }
        .catalogue-description { margin: 11px 0 0; color: var(--muted); font-size: .82rem; line-height: 1.65; }
        .beta-note { display: flex; gap: 11px; align-items: flex-start; max-width: 360px; padding: 13px 15px; border: 1px solid rgba(212,175,55,.2); border-radius: 9px; background: rgba(212,175,55,.045); }
        .beta-dot { flex: 0 0 auto; margin-top: 5px; width: 6px; height: 6px; }
        .beta-note strong, .beta-note small { display: block; }
        .beta-note strong { margin-bottom: 4px; color: #e7d7ae; font-size: .72rem; }
        .beta-note small { color: var(--muted); font-size: .66rem; line-height: 1.55; }
        .catalogue-card { overflow: hidden; border: 1px solid #303a46; border-radius: 13px; background: #10151c; box-shadow: 0 20px 65px rgba(0,0,0,.18); }
        .catalogue-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 15px; padding: 15px 18px; border-bottom: 1px solid var(--line); background: #141a22; }
        .catalogue-tabs { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .tool-tab { display: inline-flex; align-items: center; gap: 9px; padding: 9px 12px; border: 1px solid transparent; border-radius: 7px; background: transparent; color: var(--muted); cursor: pointer; font-size: .72rem; font-weight: 650; transition: color .18s ease, background .18s ease, border-color .18s ease; }
        .tool-tab span { display: inline-grid; place-items: center; min-width: 20px; height: 20px; padding: 0 5px; border-radius: 5px; background: rgba(255,255,255,.06); color: #aab4bf; font-size: .62rem; }
        .tool-tab:hover:not(:disabled) { color: var(--text); background: rgba(255,255,255,.035); }
        .tool-tab.active { border-color: rgba(212,175,55,.28); background: rgba(212,175,55,.1); color: var(--gold-light); }
        .tool-tab.active span { background: rgba(212,175,55,.15); color: var(--gold-light); }
        .tool-tab:disabled { opacity: .45; cursor: not-allowed; }
        .catalogue-count { color: var(--muted-soft); font-size: .66rem; }
        .catalogue-content { min-height: 150px; padding: 21px; }
        .catalogue-message { margin: 6px 0; color: var(--muted); font-size: .82rem; }
        .tool-category { min-width: 0; overflow: hidden; border: 1px solid #29323d; border-radius: 9px; background: rgba(255,255,255,.012); }
        .tool-category h3 { margin: 0; padding: 12px 14px; border-bottom: 1px solid #29323d; color: var(--gold-light); font-size: .73rem; font-weight: 750; letter-spacing: .01em; }
        .tool-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 18px; padding: 4px 14px 8px; }
        .tool-item { min-width: 0; padding: 10px 0; border-bottom: 1px solid rgba(255,255,255,.055); }
        .tool-name { display: flex; align-items: baseline; flex-wrap: wrap; gap: 4px 8px; }
        .tool-item strong { color: #e7ebef; font-size: .73rem; font-weight: 650; }
        .tool-item p { margin: 5px 0 0; color: var(--muted-soft); font-size: .67rem; line-height: 1.55; }
        .tool-status { color: var(--gold-light); font-size: .58rem; }
        .site-footer { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; margin-top: 58px; padding-top: 19px; border-top: 1px solid var(--line); color: var(--muted-soft); font-size: .72rem; }
        .footer-links { display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
        .footer-links a { color: var(--muted); text-decoration: none; transition: color .18s ease; }
        a:focus-visible, button:focus-visible { outline: 2px solid var(--gold-light); outline-offset: 4px; }
        @media (max-width: 1020px) {
          .hero { grid-template-columns: 1fr; gap: 42px; padding-top: 61px; }
          .hero-copy { max-width: 760px; }
          .hero-visual { max-width: 780px; width: 100%; }
          .site-main, .site-header { width: min(100% - 48px, 820px); }
          .principles-card { grid-template-columns: 1fr 1.3fr; }
        }
        @media (max-width: 700px) {
          .site-header { min-height: 72px; width: calc(100% - 36px); gap: 12px; }
          .brand { font-size: .82rem; gap: 9px; }
          .brand img { width: 33px; height: 33px; }
          .site-nav { display: none; }
          .header-download { padding: 10px 11px; font-size: .7rem; }
          .site-main { width: calc(100% - 36px); }
          .hero { padding: 54px 0 61px; gap: 35px; }
          h1 { font-size: clamp(3.5rem, 18vw, 5.2rem); }
          .tagline { font-size: 1.15rem; }
          .hero-actions { gap: 17px; }
          .hero-facts { gap: 12px 17px; }
          .preview-layout { grid-template-columns: 104px minmax(0, 1fr); min-height: 300px; }
          .preview-sidebar { padding: 16px 8px 11px; }
          .preview-nav-item { padding: 9px 5px; font-size: .54rem; }
          .preview-nav-icon { width: 15px; font-size: .66rem; }
          .preview-content { padding: 18px 14px; }
          .preview-content h2 { font-size: 1.05rem; }
          .preview-process { gap: 5px; }
          .preview-process div { padding: 8px 6px; }
          .preview-process strong { font-size: .48rem; }
          .section-heading { align-items: flex-start; flex-direction: column; gap: 12px; }
          .workflow-grid { grid-template-columns: 1fr; }
          .workflow-card { min-height: 0; padding: 22px; }
          .principles-card { grid-template-columns: 1fr; gap: 24px; padding: 24px 21px; }
          .catalogue-section { padding-top: 60px; }
          .catalogue-heading { align-items: flex-start; }
          .beta-note { max-width: none; }
          .catalogue-toolbar { align-items: flex-start; flex-direction: column; }
          .catalogue-content { padding: 13px; }
          .tool-category h3 { padding: 11px; }
          .tool-grid { grid-template-columns: 1fr; padding: 3px 11px 7px; }
          .site-footer { flex-direction: column; align-items: flex-start; margin-top: 43px; }
          .footer-links { gap: 12px 18px; }
        }
        @media (max-width: 390px) {
          .header-download { font-size: .64rem; gap: 6px; }
          .preview-sidebar { display: none; }
          .preview-layout { grid-template-columns: 1fr; }
          .visual-label { font-size: .52rem; }
          .tool-tab { padding: 8px 9px; gap: 6px; }
        }
        @media (prefers-reduced-motion: reduce) {
          *, *::before, *::after { scroll-behavior: auto !important; animation-duration: .01ms !important; transition-duration: .01ms !important; }
        }
      `}</style>
    </div>
  );
}
