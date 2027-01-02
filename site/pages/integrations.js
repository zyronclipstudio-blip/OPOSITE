import Head from "next/head";
import Link from "next/link";

export default function IntegrationsPage() {
  return (
    <>
      <Head>
        <title>Local MCP · OPOSITE</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="theme-color" content="#090c10" />
      </Head>
      <main className="wrap">
        <header className="top">
          <Link className="brand" href="/">OPOSITE<span>.</span></Link>
          <Link className="back" href="/download/">Back to download page</Link>
        </header>
        <section className="hero">
          <p className="eyebrow">LOCAL INTEGRATION / MCP</p>
          <h1>Connect your local AI tools.</h1>
          <p className="sub">
            OPOSITE includes an optional local MCP server. It runs on your Windows PC
            and reads your Kali environment. There is no remote MCP account or hosted scanner service.
          </p>
        </section>
        <section className="panel">
          <p className="eyebrow">READ-ONLY PERMISSIONS</p>
          <h2>Keep execution in Kali.</h2>
          <p className="muted">
            The local MCP server can report WSL2/Kali readiness, list packages from local
            Kali APT metadata, and optionally read the authorized-scope list. It cannot
            install packages, change scope, run scanners, or execute shell commands.
          </p>
          <div className="permission"><strong>oposite:status:read</strong><span>Read local WSL2 and Kali readiness.</span></div>
          <div className="permission"><strong>oposite:catalog:read</strong><span>Read package information from the local Kali catalogue.</span></div>
          <div className="permission"><strong>oposite:scope:read</strong><span>Optional. Read saved authorized targets without changing them.</span></div>
        </section>
        <section className="panel">
          <p className="eyebrow">PAIRING</p>
          <h2>Pair each AI client separately.</h2>
          <p className="muted">
            The installer places <code>OPOSITE-MCP.exe</code> and
            <code> OPOSITE-MCP-Pair.exe</code> beside the main app. The pairing utility
            creates a short-lived, single-use code and stores only a hash of each client token.
          </p>
          <ol>
            <li>Open a terminal in the OPOSITE installation folder.</li>
            <li>Generate a one-time code with <code>OPOSITE-MCP-Pair.exe issue --client "Your AI app"</code>.</li>
            <li>Redeem it with <code>OPOSITE-MCP-Pair.exe authorize CODE --client-format generic</code>.</li>
            <li>Merge the returned local stdio server entry into that AI app's MCP configuration.</li>
          </ol>
          <p className="muted">
            The default grant includes status and catalogue read access only. Grant
            <code> oposite:scope:read</code> separately only when needed. Revoke a client
            using <code>OPOSITE-MCP-Pair.exe list</code> and
            <code> OPOSITE-MCP-Pair.exe revoke CLIENT_ID</code>.
          </p>
        </section>
        <footer>OPOSITE · Local-first, user-controlled integration.</footer>
      </main>
      <style jsx>{`
        :global(*){box-sizing:border-box}
        :global(body){margin:0;background:#090c10;color:#edf1f6;font-family:"Segoe UI",system-ui,sans-serif}
        .wrap{max-width:920px;margin:0 auto;padding:28px 22px 60px}
        .top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #293340;padding-bottom:18px}
        .brand{font-weight:900;letter-spacing:.12em;color:#edf1f6;text-decoration:none;font-size:19px}.brand span{color:#d4af37}
        .back{color:#ead18c;text-decoration:none;font-size:13px}
        .hero{padding:48px 0 24px}.eyebrow{color:#d4af37;font-size:10px;font-weight:800;letter-spacing:.18em;margin:0 0 10px}
        .hero h1{font-size:clamp(32px,6vw,52px);letter-spacing:-.045em;margin:0}.sub,.muted{color:#a3a3a3;max-width:720px;line-height:1.7;font-size:13px}
        .panel{border:1px solid #293340;background:#10151c;padding:26px;border-radius:18px;margin-top:16px}
        h2{font-size:23px;margin:0 0 8px}.permission{display:flex;flex-direction:column;gap:4px;border-top:1px solid #293340;padding:14px 0;color:#d8dfe7;font-size:13px}
        .permission strong{color:#ead18c;font-family:Consolas,monospace}.permission span{color:#a3a3a3}
        ol{color:#c5cdd6;font-size:13px;line-height:1.9;padding-left:22px}
        code{color:#ead18c;overflow-wrap:anywhere}footer{margin-top:24px;color:#858d97;font-size:12px}
        @media(max-width:600px){.panel{padding:20px}.hero{padding-top:34px}}
      `}</style>
    </>
  );
}
