import Head from "next/head";
import Link from "next/link";

const INSTALLER_URL =
  "https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE-Setup.exe";
const PORTABLE_URL =
  "https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE-Portable.zip";

const highlights = [
  {
    number: "01",
    title: "Runs on your PC",
    description: "The desktop terminal and its local features run on your Windows computer.",
  },
  {
    number: "02",
    title: "Your work stays local",
    description: "Your saved scope, settings, and history are stored on your PC.",
  },
  {
    number: "03",
    title: "Internet only when needed",
    description: "Network scans, online lookups, downloads, and update checks need a connection.",
  },
];

export default function DownloadPage() {
  return (
    <div className="page-shell">
      <Head>
        <title>Download OPOSITE for Windows</title>
        <meta
          name="description"
          content="Get OPOSITE for Windows. A plain-English desktop terminal for security testing, built to run locally on your PC."
        />
        <meta name="theme-color" content="#0a0906" />
        <meta property="og:title" content="Download OPOSITE for Windows" />
        <meta
          property="og:description"
          content="Install the OPOSITE desktop terminal and run local security workflows from your Windows PC."
        />
        <link rel="icon" type="image/png" href="/favicon.png" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="true" />
        <link
          href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap"
          rel="stylesheet"
        />
      </Head>

      <div className="ambient ambient-one" aria-hidden="true" />
      <div className="ambient ambient-two" aria-hidden="true" />

      <header className="topbar">
        <Link href="/" className="brand" aria-label="OPOSITE home">
          <img src="/favicon.png" alt="" width="38" height="38" />
          <span>OPOSITE</span>
        </Link>
        <Link href="/" className="back-link">Back to website <span aria-hidden="true">↗</span></Link>
      </header>

      <main>
        <section className="hero">
          <div className="eyebrow"><span className="status-dot" /> WINDOWS DESKTOP APP</div>
          <h1>Security work.<br /><em>In plain English.</em></h1>
          <p className="intro">
            Download OPOSITE for Windows. Describe what you want to check, review the action,
            and get results explained clearly. The desktop terminal runs locally on your PC.
          </p>
        </section>

        <section className="download-panel" aria-labelledby="download-title">
          <div className="panel-copy">
            <p className="panel-kicker">GET STARTED</p>
            <h2 id="download-title">Choose your download</h2>
            <p className="panel-description">
              The installer is the recommended option. Choose the portable version if you
              prefer to extract and run the app yourself.
            </p>
            <div className="requirements">
              <span className="windows-mark" aria-hidden="true">▦</span>
              <span><strong>Windows 10 or Windows 11</strong><small>For Windows desktop PCs</small></span>
            </div>
          </div>

          <div className="download-actions">
            <a className="primary-download" href={INSTALLER_URL}>
              <span className="download-icon" aria-hidden="true">↓</span>
              <span><strong>Download installer</strong><small>Recommended · .exe</small></span>
              <span className="action-arrow" aria-hidden="true">↗</span>
            </a>
            <a className="secondary-download" href={PORTABLE_URL}>
              <span><strong>Download portable ZIP</strong><small>Extract the folder, then run OPOSITE.exe</small></span>
              <span aria-hidden="true">↓</span>
            </a>
            <p className="download-note">Downloads are provided through the OPOSITE GitHub releases.</p>
          </div>
        </section>

        <section className="steps-section" aria-labelledby="install-title">
          <div className="section-heading">
            <p className="panel-kicker">INSTALLATION</p>
            <h2 id="install-title">Up and running in a few steps</h2>
          </div>
          <div className="steps-grid">
            <article className="step-card">
              <span className="step-number">01</span>
              <h3>Download</h3>
              <p>Choose the Windows installer above and let the download finish.</p>
            </article>
            <article className="step-card">
              <span className="step-number">02</span>
              <h3>Install</h3>
              <p>Open the installer and follow the prompts. It installs in your user profile; administrator access is not required.</p>
            </article>
            <article className="step-card">
              <span className="step-number">03</span>
              <h3>Open OPOSITE</h3>
              <p>Launch the desktop app and start with a plain-English request.</p>
            </article>
          </div>
        </section>

        <section className="features-section" aria-labelledby="local-title">
          <div className="section-heading">
            <p className="panel-kicker">BUILT FOR YOUR DESKTOP</p>
            <h2 id="local-title">Local by design</h2>
          </div>
          <div className="feature-list">
            {highlights.map((item) => (
              <article className="feature-row" key={item.number}>
                <span className="feature-number">{item.number}</span>
                <div><h3>{item.title}</h3><p>{item.description}</p></div>
              </article>
            ))}
          </div>
        </section>

        <aside className="notice">
          <span className="notice-mark" aria-hidden="true">i</span>
          <div>
            <strong>Windows only</strong>
            <p>OPOSITE is a Windows desktop app. There is no Android, iPhone, or mobile-browser terminal. Some features work offline; internet-dependent features require a connection.</p>
          </div>
        </aside>

        <footer>
          <span>OPOSITE <span className="footer-divider">/</span> Built by Zyron</span>
          <div>
            <Link href="/legal">Authorized use policy</Link>
            <a href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">GitHub ↗</a>
          </div>
        </footer>
      </main>

      <style jsx global>{`
        :root {
          color-scheme: dark;
          --bg: #0a0906;
          --panel: rgba(21, 18, 12, 0.92);
          --panel-soft: #11100c;
          --border: #302819;
          --text: #eee7d8;
          --muted: #a49a83;
          --gold: #c7a033;
          --gold-light: #efd17b;
        }
        * { box-sizing: border-box; }
        html, body { margin: 0; min-height: 100%; background: var(--bg); color: var(--text); }
        body {
          font-family: "Work Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          -webkit-font-smoothing: antialiased;
        }
        a { color: inherit; }
        .page-shell { min-height: 100vh; overflow: hidden; position: relative; }
        .ambient { position: absolute; pointer-events: none; z-index: 0; }
        .ambient-one {
          width: 900px; height: 620px; top: -340px; left: 50%; transform: translateX(-50%);
          background: radial-gradient(ellipse, rgba(199,160,51,.17), transparent 67%);
        }
        .ambient-two {
          width: 560px; height: 560px; top: 500px; right: -380px;
          background: radial-gradient(ellipse, rgba(199,160,51,.07), transparent 68%);
        }
        .topbar, main { position: relative; z-index: 1; }
        .topbar {
          max-width: 1120px; margin: 0 auto; padding: 24px 28px;
          display: flex; align-items: center; justify-content: space-between;
          border-bottom: 1px solid rgba(199,160,51,.13);
        }
        .brand { display: inline-flex; align-items: center; gap: 11px; text-decoration: none; font-weight: 700; letter-spacing: .12em; font-size: .88rem; }
        .brand img { border-radius: 10px; }
        .back-link { color: var(--muted); text-decoration: none; font-size: .85rem; }
        .back-link:hover, footer a:hover { color: var(--gold-light); }
        main { max-width: 1000px; margin: 0 auto; padding: 70px 28px 34px; }
        .hero { max-width: 700px; margin: 0 auto 42px; text-align: center; }
        .eyebrow, .panel-kicker {
          color: var(--gold-light); font-size: .7rem; font-weight: 700; letter-spacing: .18em;
        }
        .eyebrow { display: inline-flex; align-items: center; gap: 9px; padding: 9px 13px; border: 1px solid rgba(199,160,51,.28); border-radius: 999px; background: rgba(199,160,51,.06); }
        .status-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--gold); box-shadow: 0 0 12px rgba(199,160,51,.7); }
        h1, h2, h3 { font-family: "Fraunces", Georgia, serif; }
        h1 { font-size: clamp(3rem, 8vw, 5.3rem); line-height: .99; letter-spacing: -.045em; margin: 25px 0 18px; }
        h1 em { color: var(--gold-light); font-weight: 500; }
        .intro { color: var(--muted); max-width: 590px; margin: 0 auto; font-size: 1rem; line-height: 1.8; }
        .download-panel {
          display: grid; grid-template-columns: 1fr 1fr; gap: 38px; align-items: center;
          padding: clamp(24px, 5vw, 44px); border: 1px solid #4b3a1c; border-radius: 18px;
          background: linear-gradient(130deg, rgba(32,26,15,.98), rgba(16,14,10,.98) 70%);
          box-shadow: 0 24px 80px rgba(0,0,0,.24), inset 0 1px rgba(255,255,255,.025);
        }
        .panel-kicker { margin: 0 0 12px; }
        .panel-copy h2, .section-heading h2 { font-size: clamp(1.65rem, 4vw, 2.25rem); margin: 0; letter-spacing: -.02em; }
        .panel-description { color: var(--muted); line-height: 1.7; font-size: .91rem; margin: 13px 0 24px; max-width: 430px; }
        .requirements { display: flex; align-items: center; gap: 12px; }
        .windows-mark { display: grid; place-items: center; width: 40px; height: 40px; border-radius: 10px; background: rgba(199,160,51,.12); color: var(--gold-light); font-size: 1.4rem; }
        .requirements strong, .requirements small, .download-actions strong, .download-actions small { display: block; }
        .requirements strong { font-size: .84rem; }
        .requirements small { color: var(--muted); font-size: .75rem; margin-top: 4px; }
        .download-actions { display: flex; flex-direction: column; gap: 12px; }
        .primary-download, .secondary-download {
          display: flex; align-items: center; gap: 14px; border-radius: 10px; text-decoration: none;
          transition: transform .18s ease, border-color .18s ease, background .18s ease;
        }
        .primary-download { min-height: 76px; padding: 14px 17px; background: var(--gold); color: #1b1507; box-shadow: 0 8px 28px rgba(199,160,51,.15); }
        .primary-download:hover { transform: translateY(-2px); background: var(--gold-light); }
        .download-icon { display: grid; place-items: center; width: 39px; height: 39px; border-radius: 9px; background: rgba(26,19,4,.12); font-size: 1.55rem; }
        .primary-download strong, .secondary-download strong { font-size: .94rem; }
        .primary-download small { opacity: .72; font-size: .75rem; margin-top: 4px; }
        .action-arrow { margin-left: auto; font-size: 1.1rem; }
        .secondary-download { justify-content: space-between; padding: 14px 17px; min-height: 66px; border: 1px solid var(--border); background: rgba(0,0,0,.16); }
        .secondary-download:hover { border-color: var(--gold); background: rgba(199,160,51,.06); }
        .secondary-download strong { font-size: .84rem; }
        .secondary-download small { color: var(--muted); font-size: .72rem; line-height: 1.5; margin-top: 4px; }
        .secondary-download > span:last-child { color: var(--gold-light); font-size: 1.2rem; }
        .download-note { color: #81765e; font-size: .7rem; line-height: 1.5; margin: 2px 0 0; text-align: center; }
        .steps-section, .features-section { margin-top: 78px; }
        .section-heading { margin-bottom: 23px; }
        .steps-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
        .step-card { min-height: 165px; padding: 22px; border: 1px solid var(--border); border-radius: 12px; background: var(--panel-soft); }
        .step-number, .feature-number { color: var(--gold-light); font-size: .72rem; font-weight: 700; letter-spacing: .1em; }
        .step-card h3, .feature-row h3 { font-size: 1.13rem; margin: 13px 0 7px; }
        .step-card p, .feature-row p { color: var(--muted); font-size: .82rem; line-height: 1.65; margin: 0; }
        .feature-list { border-top: 1px solid var(--border); }
        .feature-row { display: grid; grid-template-columns: 60px 1fr; gap: 10px; padding: 21px 5px; border-bottom: 1px solid var(--border); }
        .feature-row h3 { margin: 0 0 5px; }
        .feature-number { padding-top: 4px; }
        .notice { display: flex; align-items: flex-start; gap: 13px; margin-top: 38px; padding: 18px 20px; border: 1px solid rgba(199,160,51,.2); border-radius: 11px; background: rgba(199,160,51,.045); }
        .notice-mark { display: grid; place-items: center; flex: 0 0 22px; height: 22px; border: 1px solid var(--gold); border-radius: 50%; color: var(--gold-light); font-size: .78rem; font-weight: 700; }
        .notice strong { font-size: .84rem; }
        .notice p { color: var(--muted); font-size: .78rem; line-height: 1.65; margin: 5px 0 0; }
        footer { display: flex; justify-content: space-between; gap: 14px; flex-wrap: wrap; margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border); color: var(--muted); font-size: .75rem; }
        footer > div { display: flex; gap: 20px; }
        footer a { color: var(--muted); text-decoration: none; }
        .footer-divider { color: var(--gold); padding: 0 5px; }
        a:focus-visible { outline: 2px solid var(--gold-light); outline-offset: 4px; }
        @media (max-width: 700px) {
          .topbar { padding: 17px 20px; }
          main { padding: 52px 20px 28px; }
          .download-panel { grid-template-columns: 1fr; gap: 25px; }
          .steps-grid { grid-template-columns: 1fr; }
          .step-card { min-height: 0; }
          .steps-section, .features-section { margin-top: 58px; }
        }
        @media (max-width: 420px) {
          .back-link { font-size: .75rem; }
          .brand { font-size: .78rem; }
          .brand img { width: 32px; height: 32px; }
          .download-panel { padding: 22px 17px; }
          footer { flex-direction: column; }
        }
        @media (prefers-reduced-motion: reduce) {
          *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; animation-duration: .01ms !important; }
        }

        /* Premium, restrained website refresh: preserve OPOSITE's identity and gold accent. */
        :root {
          color-scheme: dark;
          --bg: #090b0f;
          --panel: #11151b;
          --panel-soft: #10141a;
          --border: #28313b;
          --text: #f4f6f8;
          --muted: #a1aab6;
          --gold: #d4b15d;
          --gold-light: #f0d98e;
        }
        html, body { background: var(--bg); color: var(--text); }
        body { font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
        h1, h2, h3 { font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
        .ambient-one {
          background: radial-gradient(ellipse, rgba(212,177,93,.12), transparent 68%);
        }
        .ambient-two {
          background: radial-gradient(ellipse, rgba(212,177,93,.055), transparent 68%);
        }
        .topbar {
          max-width: 1180px; border-bottom-color: rgba(255,255,255,.08);
        }
        .brand { letter-spacing: .1em; font-weight: 800; }
        .back-link { transition: color .18s ease; }
        main { max-width: 1080px; padding-top: 76px; }
        .hero { max-width: 760px; margin-bottom: 52px; }
        .eyebrow, .panel-kicker { color: var(--gold-light); letter-spacing: .15em; }
        .eyebrow {
          border-color: rgba(212,177,93,.25);
          background: rgba(212,177,93,.055);
        }
        h1 {
          font-size: clamp(3.2rem, 8vw, 5.6rem);
          line-height: 1.01; letter-spacing: -.075em; font-weight: 800;
          margin: 27px 0 20px;
        }
        h1 em { color: var(--gold-light); font-style: normal; font-weight: 600; }
        .intro { color: var(--muted); font-size: 1.02rem; line-height: 1.8; max-width: 620px; }
        .download-panel {
          gap: 48px; border-color: #303844; border-radius: 20px;
          background: linear-gradient(145deg, rgba(20,25,32,.98), rgba(13,17,23,.98));
          box-shadow: 0 26px 80px rgba(0,0,0,.24), inset 0 1px rgba(255,255,255,.035);
        }
        .panel-copy h2, .section-heading h2 {
          font-size: clamp(1.7rem, 4vw, 2.25rem); font-weight: 700; letter-spacing: -.055em;
        }
        .panel-description { color: var(--muted); line-height: 1.75; }
        .windows-mark { background: rgba(212,177,93,.11); color: var(--gold-light); }
        .primary-download, .secondary-download { border-radius: 11px; }
        .primary-download {
          background: var(--gold); color: #17130a;
          box-shadow: 0 10px 28px rgba(212,177,93,.14);
        }
        .primary-download:hover { background: var(--gold-light); transform: translateY(-2px); }
        .secondary-download { border-color: #303844; background: rgba(255,255,255,.018); }
        .secondary-download:hover { border-color: var(--gold); background: rgba(212,177,93,.055); }
        .secondary-download > span:last-child { color: var(--gold-light); }
        .download-note { color: #8993a0; }
        .steps-section, .features-section { margin-top: 88px; }
        .step-card {
          border-color: #28313b; border-radius: 14px;
          background: linear-gradient(145deg, #131820, #10141a);
          padding: 24px; transition: transform .18s ease, border-color .18s ease;
        }
        .step-card:hover { transform: translateY(-3px); border-color: #49515d; }
        .step-number, .feature-number { color: var(--gold-light); }
        .step-card h3, .feature-row h3 { font-size: 1.08rem; font-weight: 700; letter-spacing: -.035em; }
        .step-card p, .feature-row p { color: var(--muted); line-height: 1.75; }
        .feature-list, .feature-row { border-color: #28313b; }
        .notice {
          border-color: rgba(212,177,93,.18); border-radius: 13px;
          background: rgba(212,177,93,.04);
        }
        .notice-mark { border-color: var(--gold); color: var(--gold-light); }
        .notice p { color: var(--muted); line-height: 1.75; }
        footer { border-top-color: #28313b; }
        footer a:hover, .back-link:hover { color: var(--gold-light); }
        a:focus-visible { outline-color: var(--gold-light); }
        @media (max-width: 700px) {
          main { padding-top: 52px; }
          .download-panel { gap: 28px; }
          .steps-section, .features-section { margin-top: 64px; }
        }
        @media (prefers-reduced-motion: reduce) {
          .step-card, .primary-download, .secondary-download { transition: none; }
        }

      `}</style>
    </div>
  );
}
