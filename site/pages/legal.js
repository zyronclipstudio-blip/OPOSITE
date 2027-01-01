import Head from "next/head";
import Link from "next/link";

export default function Legal() {
  return (
    <div>
      <Head>
        <title>Authorized use only — OPOSITE</title>
        <meta name="description" content="OPOSITE is for testing systems you own or have explicit written permission to test. Read this before you scan anything." />
        <link rel="icon" type="image/png" href="/favicon.png" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="true" />
        <link
          href="https://fonts.googleapis.com/css2?family=Fraunces:ital,wght@0,500;0,600;1,500;1,600&family=Work+Sans:wght@400;500;600&display=swap"
          rel="stylesheet"
        />
      </Head>

      <div className="noise" aria-hidden="true" />

      <main>
        <Link href="/" className="back">
          ← Back
        </Link>

        <h1>Authorized use only</h1>
        <p className="lede">
          OPOSITE is a Windows desktop tool manager. It helps you discover, install, update, and manage security tools through Kali Linux. The tools themselves can perform powerful actions, so use them only where you have permission.
        </p>

        <section>
          <h2>The one rule</h2>
          <p>
            Only point OPOSITE at a system you own, or one you have explicit written
            permission to test — a signed scope document, a bug bounty program's published
            rules, or your own employer's infrastructure with sign-off. &ldquo;I think it's
            probably fine&rdquo; is not permission.
          </p>
        </section>

        <section>
          <h2>Why this matters</h2>
          <p>
            Scanning or attacking a system without authorization is illegal in most countries,
            even when no damage is done and even when you&apos;re &ldquo;just testing.&rdquo;
            This applies whether you meant harm or not — intent doesn&apos;t change the law,
            and it won&apos;t change what happens to your account on the platform you used to
            get access either.
          </p>
        </section>

        <section>
          <h2>What OPOSITE does to help</h2>
          <ul>
            <li>OPOSITE is an installation and management interface. It does not itself authorize you to use an installed tool against a system.</li>
            <li>OPOSITE does not independently verify bug-bounty scope or permission to test third-party systems. You must check the program's written rules yourself.</li>
            <li>The website provides product information and Windows downloads. Tool execution happens in the environment where you choose to run the installed tool, not on the OPOSITE website.</li>
          </ul>
          <p>
            None of that is a substitute for actually having permission. It&apos;s there to stop
            mistakes, not to make unauthorized testing acceptable.
          </p>
        </section>

        <section>
          <h2>If you're doing bug bounty work</h2>
          <p>
            Stick to the exact scope published in the program&apos;s rules — subdomains,
            IP ranges, and the specific testing types allowed (some programs exclude things
            like automated scanners, DoS-style tests, or social engineering even if the rest
            of the domain is in scope). When in doubt, the program's scope page is the only
            source of truth, not this page and not your own judgment.
          </p>
        </section>

        <p className="closing">
          By using OPOSITE to obtain or manage security tools, you agree to use those tools only on systems you own or have explicit permission to test. You remain responsible for complying with applicable laws, contracts, and each tool’s own terms. OPOSITE’s safeguards do not replace authorization.
        </p>

        <footer>
          <span>Built for responsible security work</span>
          <a href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">
            github.com/zyronclipstudio-blip/OPOSITE
          </a>
        </footer>
      </main>

      <style jsx global>{`
        :root {
          --bg: #090c10;
          --panel: #151a20;
          --panel-border: #293340;
          --text: #edf1f6;
          --muted: #a3a3a3;
          --gold: #d4af37;
          --gold-bright: #ead18c;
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
          font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
          -webkit-font-smoothing: antialiased;
        }
        h1,
        h2 {
          font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
          font-weight: 700;
          margin: 0;
        }
        .noise {
          position: fixed;
          inset: 0;
          pointer-events: none;
          z-index: 0;
          background:
            radial-gradient(ellipse 900px 500px at 50% -10%, rgba(212, 175, 55, 0.1), transparent 60%),
            repeating-linear-gradient(transparent 0, transparent 27px, rgba(255, 255, 255, 0.014) 28px);
        }
        main {
          position: relative;
          z-index: 1;
          max-width: 620px;
          width: 100%;
          margin: 0 auto;
          padding: 8vh 20px 60px;
        }
        .back {
          color: var(--muted);
          text-decoration: none;
          font-size: 0.9rem;
          display: inline-block;
          margin-bottom: 28px;
        }
        .back:hover {
          color: var(--gold-bright);
        }
        h1 {
          font-size: 2.1rem;
          margin-bottom: 14px;
        }
        .lede {
          color: var(--muted);
          font-size: 1.02rem;
          line-height: 1.6;
          margin: 0 0 36px;
        }
        section {
          margin-bottom: 28px;
        }
        h2 {
          font-size: 1.1rem;
          margin-bottom: 10px;
        }
        p {
          line-height: 1.7;
          font-size: 0.96rem;
          margin: 0 0 10px;
        }
        ul {
          margin: 10px 0;
          padding-left: 20px;
        }
        li {
          line-height: 1.7;
          font-size: 0.96rem;
          margin-bottom: 6px;
        }
        .closing {
          background: var(--panel);
          border: 1px solid var(--panel-border);
          border-radius: 10px;
          padding: 18px 20px;
          color: var(--text);
          margin-top: 36px;
        }
        footer {
          display: flex;
          justify-content: space-between;
          align-items: center;
          flex-wrap: wrap;
          gap: 8px;
          margin-top: 40px;
          color: var(--muted);
          font-size: 0.82rem;
        }
        footer a {
          color: var(--muted);
        }
        footer a:hover {
          color: var(--gold-bright);
        }
      `}</style>
    </div>
  );
}
