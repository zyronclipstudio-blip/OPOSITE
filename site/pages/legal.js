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
          OPOSITE runs real security tools — real port scans, real injection tests, real
          credential checks. That is exactly why this page exists. Read it before your first
          scan, not after.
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
            <li>Active or intrusive checks in the Windows app require a separate confirmation before each run. Target-based checks must also pass Guardian's authorized-scope gate.</li>
            <li>OPOSITE does not independently verify bug-bounty scope or permission to test third-party systems. You must check the program's written rules yourself.</li>
            <li>The hosted website provides the tool catalogue and Windows downloads; it does not execute security scans. Desktop activity is recorded in the local audit log.</li>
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
          By using OPOSITE, you&apos;re confirming you have the right to test whatever you
          point it at. We built the safeguards above to help you stay inside that line — using
          them responsibly is on you.
        </p>

        <footer>
          <span>Proudly built by Zyron</span>
          <a href="https://github.com/zyronclipstudio-blip/OPOSITE" target="_blank" rel="noopener noreferrer">
            github.com/zyronclipstudio-blip/OPOSITE
          </a>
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
