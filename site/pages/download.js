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
    <div className="download-shell">
      <Head>
        <title>Download OPOSITE for Windows</title>
        <meta
          name="description"
          content="Get OPOSITE for Windows. A plain-English desktop terminal for security testing, built to run locally on your PC."
        />
        <meta name="theme-color" content="#090c10" />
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

      <div className="download-glow" aria-hidden="true" />
      <div className="download-grid" aria-hidden="true" />

      <header className="download-header">
        <Link href="/" className="brand" aria-label="OPOSITE home">
          <img src="/favicon.png" alt="OPOSITE logo" />
          <span>OPOSITE</span>
        </Link>
        <div className="header-meta"><span className="header-status-dot" /> WINDOWS DESKTOP</div>
        <Link href="/" className="back-link">Back to website <span aria-hidden="true">↗</span></Link>
      </header>

      <main className="download-main">
        <section className="download-hero">
          <div className="hero-copy">
            <div className="eyebrow"><span className="eyebrow-dot" /> WINDOWS DESKTOP APP</div>
            <h1>Security work.<br /><em>In plain English.</em></h1>
            <p className="intro">
              Download OPOSITE for Windows. Describe what you want to check, review the action,
              and get results explained clearly. The desktop terminal runs locally on your PC.
            </p>
            <div className="hero-details">
              <div className="detail-icon" aria-hidden="true">▦</div>
              <div><strong>Windows 10 or Windows 11</strong><small>For Windows desktop PCs</small></div>
            </div>
            <div className="hero-footnote"><span className="footnote-mark">✓</span> Local-first desktop workflow. Some online features require an internet connection.</div>
          </div>

          <section className="download-card" aria-labelledby="download-title">
            <div className="download-card-heading">
              <div className="card-icon"><img src="/favicon.png" alt="" /></div>
              <div><p className="panel-kicker">GET STARTED</p><span className="card-version">OPOSITE FOR WINDOWS</span></div>
            </div>
            <h2 id="download-title">Choose your download</h2>
            <p className="panel-description">
              The installer is the recommended option. Choose the portable version if you
              prefer to extract and run the app yourself.
            </p>
            <div className="download-options">
              <a className="primary-download" href={INSTALLER_URL}>
                <span className="download-icon" aria-hidden="true">↓</span>
                <span className="download-option-copy"><strong>Download installer</strong><small>Recommended · .exe</small></span>
                <span className="action-arrow" aria-hidden="true">↗</span>
              </a>
              <a className="secondary-download" href={PORTABLE_URL}>
                <span className="download-option-copy"><strong>Download portable ZIP</strong><small>Extract the folder, then run OPOSITE.exe</small></span>
                <span className="portable-arrow" aria-hidden="true">↓</span>
              </a>
            </div>
            <p className="download-note">Downloads are provided through the OPOSITE GitHub releases.</p>
          </section>
        </section>

        <section className="installation-section" aria-labelledby="install-title">
          <div className="section-heading">
            <div><p className="section-kicker">INSTALLATION</p><h2 id="install-title">Up and running in a few steps</h2></div>
            <span className="section-aside">01 — 03 <i /></span>
          </div>
          <div className="steps-grid">
            <article className="step-card">
              <span className="step-number">01</span>
              <div className="step-line" />
              <h3>Download</h3>
              <p>Choose the Windows installer above and let the download finish.</p>
            </article>
            <article className="step-card">
              <span className="step-number">02</span>
              <div className="step-line" />
              <h3>Install</h3>
              <p>Open the installer and follow the prompts. It installs in your user profile; administrator access is not required.</p>
            </article>
            <article className="step-card">
              <span className="step-number">03</span>
              <div className="step-line" />
              <h3>Open OPOSITE</h3>
              <p>Launch the desktop app and start with a plain-English request.</p>
            </article>
          </div>
        </section>

        <section className="local-section" aria-labelledby="local-title">
          <div className="local-heading">
            <p className="section-kicker">BUILT FOR YOUR DESKTOP</p>
            <h2 id="local-title">Local by design</h2>
            <p>The desktop app keeps your day-to-day workspace on your PC.</p>
          </div>
          <div className="local-grid">
            {highlights.map((item) => (
              <article className="local-card" key={item.number}>
                <span className="local-number">{item.number}</span>
                <h3>{item.title}</h3>
                <p>{item.description}</p>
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

        <footer className="download-footer">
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
        html { background: var(--bg); }
        body { margin: 0; background: var(--bg); color: var(--text); font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; -webkit-font-smoothing: antialiased; }
        a { color: inherit; }
        .download-shell { min-height: 100vh; position: relative; overflow: hidden; isolation: isolate; }
        .download-glow { position: absolute; z-index: -2; pointer-events: none; width: 1050px; height: 780px; top: -510px; left: 49%; transform: translateX(-50%); background: radial-gradient(ellipse, rgba(212,175,55,.15), transparent 68%); }
        .download-grid { position: absolute; z-index: -1; inset: 0; pointer-events: none; opacity: .15; background-image: linear-gradient(rgba(255,255,255,.035) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.035) 1px, transparent 1px); background-size: 54px 54px; mask-image: linear-gradient(to bottom, black, transparent 74%); }
        .download-header { width: min(1240px, calc(100% - 64px)); min-height: 82px; margin: 0 auto; display: flex; align-items: center; justify-content: space-between; gap: 25px; border-bottom: 1px solid rgba(255,255,255,.08); }
        .brand { display: inline-flex; align-items: center; gap: 12px; text-decoration: none; font-size: .92rem; font-weight: 800; letter-spacing: .12em; }
        .brand img { display: block; width: 38px; height: 38px; border-radius: 10px; }
        .header-meta { display: inline-flex; align-items: center; gap: 9px; color: var(--muted-soft); font-size: .62rem; font-weight: 750; letter-spacing: .15em; }
        .header-status-dot, .eyebrow-dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: var(--gold); box-shadow: 0 0 12px rgba(212,175,55,.65); }
        .back-link { color: var(--muted); text-decoration: none; font-size: .78rem; transition: color .18s ease; }
        .back-link span { margin-left: 5px; color: var(--gold-light); }
        .back-link:hover, .download-footer a:hover { color: var(--gold-light); }
        .download-main { width: min(1240px, calc(100% - 64px)); margin: 0 auto; padding: 0 0 35px; }
        .download-hero { display: grid; grid-template-columns: minmax(0, 1fr) minmax(390px, .82fr); gap: clamp(42px, 6vw, 90px); align-items: center; padding: 76px 0 86px; }
        .hero-copy { max-width: 620px; }
        .eyebrow { display: inline-flex; align-items: center; gap: 9px; padding: 8px 11px; border: 1px solid rgba(212,175,55,.27); border-radius: 999px; color: var(--gold-light); background: rgba(212,175,55,.055); font-size: .65rem; font-weight: 750; letter-spacing: .16em; }
        h1 { margin: 27px 0 19px; font-size: clamp(3.4rem, 6.7vw, 5.8rem); line-height: .99; letter-spacing: -.08em; font-weight: 800; }
        h1 em { color: var(--gold-light); font-style: normal; font-weight: 650; }
        .intro { max-width: 560px; margin: 0; color: var(--muted); font-size: .95rem; line-height: 1.85; }
        .hero-details { display: flex; align-items: center; gap: 12px; margin-top: 31px; }
        .detail-icon { display: grid; place-items: center; width: 41px; height: 41px; border: 1px solid rgba(212,175,55,.24); border-radius: 9px; background: rgba(212,175,55,.08); color: var(--gold-light); font-size: 1.3rem; }
        .hero-details strong, .hero-details small { display: block; }
        .hero-details strong { font-size: .81rem; font-weight: 700; }
        .hero-details small { margin-top: 4px; color: var(--muted-soft); font-size: .7rem; }
        .hero-footnote { display: flex; align-items: flex-start; gap: 8px; max-width: 450px; margin-top: 24px; color: var(--muted-soft); font-size: .71rem; line-height: 1.65; }
        .footnote-mark { color: var(--gold-light); font-weight: 800; }
        .download-card { position: relative; padding: clamp(25px, 3vw, 36px); border: 1px solid #3b414a; border-radius: 15px; background: linear-gradient(145deg, rgba(22,28,36,.98), rgba(14,18,24,.98)); box-shadow: 0 28px 90px rgba(0,0,0,.35), inset 0 1px rgba(255,255,255,.035); }
        .download-card::before { content: ""; position: absolute; top: -1px; left: 26px; right: 26px; height: 2px; background: linear-gradient(90deg, transparent, var(--gold), transparent); opacity: .75; }
        .download-card-heading { display: flex; align-items: center; gap: 12px; padding-bottom: 21px; border-bottom: 1px solid var(--line); }
        .card-icon { display: grid; place-items: center; width: 43px; height: 43px; border: 1px solid rgba(212,175,55,.23); border-radius: 10px; background: rgba(212,175,55,.07); }
        .card-icon img { display: block; width: 28px; height: 28px; border-radius: 6px; }
        .panel-kicker { margin: 0 0 5px; color: var(--gold-light); font-size: .62rem; font-weight: 800; letter-spacing: .16em; }
        .card-version { color: var(--muted-soft); font-size: .61rem; letter-spacing: .1em; }
        .download-card h2 { margin: 24px 0 9px; font-size: 1.7rem; line-height: 1.2; letter-spacing: -.055em; }
        .panel-description { max-width: 440px; margin: 0; color: var(--muted); font-size: .8rem; line-height: 1.75; }
        .download-options { display: flex; flex-direction: column; gap: 11px; margin-top: 25px; }
        .primary-download, .secondary-download { display: flex; align-items: center; gap: 13px; border-radius: 9px; text-decoration: none; transition: transform .18s ease, border-color .18s ease, background .18s ease, box-shadow .18s ease; }
        .primary-download { min-height: 72px; padding: 13px 15px; background: var(--gold); color: #17130a; box-shadow: 0 10px 28px rgba(212,175,55,.14); }
        .primary-download:hover { transform: translateY(-2px); background: var(--gold-light); box-shadow: 0 14px 32px rgba(212,175,55,.19); }
        .download-icon { display: grid; place-items: center; flex: 0 0 39px; height: 39px; border-radius: 8px; background: rgba(26,19,4,.12); font-size: 1.5rem; }
        .download-option-copy { min-width: 0; flex: 1; }
        .download-option-copy strong, .download-option-copy small { display: block; }
        .primary-download strong { font-size: .86rem; font-weight: 800; }
        .primary-download small { margin-top: 4px; opacity: .72; font-size: .69rem; }
        .action-arrow { margin-left: auto; font-size: 1.05rem; }
        .secondary-download { min-height: 66px; justify-content: space-between; padding: 13px 15px; border: 1px solid #39424d; background: rgba(255,255,255,.018); }
        .secondary-download:hover { border-color: var(--gold); background: rgba(212,175,55,.055); }
        .secondary-download strong { color: var(--text); font-size: .8rem; font-weight: 700; }
        .secondary-download small { margin-top: 4px; color: var(--muted); font-size: .67rem; line-height: 1.5; }
        .portable-arrow { color: var(--gold-light); font-size: 1.15rem; }
        .download-note { margin: 13px 0 0; color: var(--muted-soft); font-size: .65rem; line-height: 1.5; text-align: center; }
        .installation-section { padding-top: 23px; }
        .section-heading { display: flex; align-items: end; justify-content: space-between; gap: 22px; margin-bottom: 22px; }
        .section-kicker { margin: 0 0 10px; color: var(--gold-light); font-size: .62rem; font-weight: 800; letter-spacing: .16em; }
        .section-heading h2, .local-heading h2 { margin: 0; font-size: clamp(1.7rem, 3.8vw, 2.45rem); letter-spacing: -.06em; line-height: 1.15; }
        .section-aside { display: flex; align-items: center; gap: 10px; color: var(--muted-soft); font-size: .63rem; letter-spacing: .11em; }
        .section-aside i { width: 34px; height: 1px; background: var(--gold); }
        .steps-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
        .step-card { min-height: 183px; padding: 23px; border: 1px solid var(--line); border-radius: 10px; background: linear-gradient(145deg, #141a22, #10151b); }
        .step-number { color: var(--gold-light); font-size: .67rem; font-weight: 800; letter-spacing: .14em; }
        .step-line { width: 33px; height: 1px; margin: 15px 0; background: var(--gold); opacity: .75; }
        .step-card h3 { margin: 0 0 8px; font-size: 1rem; letter-spacing: -.035em; }
        .step-card p { max-width: 38ch; margin: 0; color: var(--muted); font-size: .77rem; line-height: 1.75; }
        .local-section { display: grid; grid-template-columns: .75fr 1.25fr; gap: 45px; align-items: center; margin-top: 80px; padding: 33px; border: 1px solid #323c47; border-radius: 13px; background: linear-gradient(120deg, rgba(212,175,55,.08), rgba(17,22,29,.95) 47%); }
        .local-heading p:last-child { max-width: 34ch; margin: 12px 0 0; color: var(--muted); font-size: .77rem; line-height: 1.7; }
        .local-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 11px; }
        .local-card { min-height: 155px; padding: 17px 15px; border: 1px solid rgba(255,255,255,.08); border-radius: 9px; background: rgba(9,12,17,.42); }
        .local-number { color: var(--gold-light); font-size: .62rem; font-weight: 800; letter-spacing: .12em; }
        .local-card h3 { margin: 17px 0 7px; font-size: .85rem; letter-spacing: -.025em; }
        .local-card p { margin: 0; color: var(--muted); font-size: .68rem; line-height: 1.65; }
        .notice { display: flex; align-items: flex-start; gap: 13px; margin-top: 40px; padding: 18px 20px; border: 1px solid rgba(212,175,55,.2); border-radius: 10px; background: rgba(212,175,55,.04); }
        .notice-mark { display: grid; place-items: center; flex: 0 0 22px; height: 22px; border: 1px solid var(--gold); border-radius: 50%; color: var(--gold-light); font-size: .75rem; font-weight: 800; }
        .notice strong { font-size: .8rem; }
        .notice p { margin: 5px 0 0; color: var(--muted); font-size: .74rem; line-height: 1.7; }
        .download-footer { display: flex; justify-content: space-between; gap: 14px; flex-wrap: wrap; margin-top: 49px; padding-top: 20px; border-top: 1px solid var(--line); color: var(--muted-soft); font-size: .7rem; }
        .download-footer > div { display: flex; gap: 20px; }
        .download-footer a { color: var(--muted); text-decoration: none; transition: color .18s ease; }
        .footer-divider { padding: 0 5px; color: var(--gold); }
        a:focus-visible { outline: 2px solid var(--gold-light); outline-offset: 4px; }
        @media (max-width: 980px) {
          .download-header, .download-main { width: min(100% - 48px, 820px); }
          .download-hero { grid-template-columns: 1fr; gap: 38px; padding-top: 59px; }
          .hero-copy { max-width: 750px; }
          .download-card { max-width: 700px; width: 100%; }
          .local-section { grid-template-columns: 1fr; gap: 25px; }
          .local-heading p:last-child { max-width: 52ch; }
        }
        @media (max-width: 700px) {
          .download-header { width: calc(100% - 36px); min-height: 72px; gap: 10px; }
          .download-main { width: calc(100% - 36px); }
          .brand { gap: 9px; font-size: .82rem; }
          .brand img { width: 33px; height: 33px; }
          .header-meta { display: none; }
          .back-link { font-size: .72rem; }
          .download-hero { padding: 52px 0 58px; gap: 31px; }
          h1 { font-size: clamp(3.1rem, 14vw, 4.8rem); }
          .download-card { padding: 23px 19px; }
          .steps-grid { grid-template-columns: 1fr; }
          .step-card { min-height: 0; padding: 21px; }
          .local-section { margin-top: 61px; padding: 24px 20px; }
          .local-grid { grid-template-columns: 1fr; }
          .local-card { min-height: 0; }
          .local-card h3 { margin-top: 10px; }
          .section-heading { align-items: flex-start; }
          .download-footer { flex-direction: column; }
        }
        @media (max-width: 390px) {
          .back-link { font-size: .66rem; }
          .download-footer > div { gap: 14px; }
        }
        @media (prefers-reduced-motion: reduce) {
          *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; animation-duration: .01ms !important; }
        }
      `}</style>
    </div>
  );
}
