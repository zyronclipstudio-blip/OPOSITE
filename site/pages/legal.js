import Head from "next/head";
import Link from "next/link";
import terms from "../data/authorized-use-terms.json";

export default function Legal() {
  return (
    <div>
      <Head>
        <title>Authorized use only — OPOSITE</title>
        <meta name="description" content="OPOSITE is for testing systems you own or have explicit written permission to test. Read this before you scan anything." />
        <link rel="icon" type="image/png" href="/favicon.png" />
      </Head>

      <div className="noise" aria-hidden="true" />

      <main>
        <Link href="/" className="back">
          ← Back
        </Link>

        <h1>{terms.title}</h1>
        <p className="lede">{terms.summary}</p>
        <p className="version">Terms version {terms.version}</p>

        {terms.sections.map((section) => (
          <section key={section.heading}>
            <h2>{section.heading}</h2>
            {section.paragraphs?.map((paragraph, index) => (
              <p key={index}>{paragraph}</p>
            ))}
            {section.bullets?.length > 0 && (
              <ul>
                {section.bullets.map((bullet, index) => <li key={index}>{bullet}</li>)}
              </ul>
            )}
          </section>
        ))}

        <p className="closing">{terms.agreement}</p>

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
        .version {
          color: var(--gold-bright);
          font-size: 0.82rem;
          margin: -24px 0 28px;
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
