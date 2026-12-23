import Head from "next/head";
import Link from "next/link";

export default function BrowserWorkspaceUnavailable() {
  return (
    <main style={{
      minHeight: "100vh",
      display: "grid",
      placeItems: "center",
      padding: "32px 20px",
      background: "#0a0906",
      color: "#ece4d3",
      fontFamily: "Arial, sans-serif",
      textAlign: "center"
    }}>
      <Head>
        <title>OPOSITE — Windows desktop app</title>
        <meta name="description" content="OPOSITE runs as a local Windows desktop terminal. Download it for offline local use." />
        <meta name="theme-color" content="#0a0906" />
      </Head>
      <section style={{maxWidth: 620}}>
        <img src="/favicon.png" alt="OPOSITE" width="76" height="76" style={{borderRadius: 16, marginBottom: 20}} />
        <p style={{color: "#c7a033", letterSpacing: "0.16em", fontSize: 12, fontWeight: 700}}>WINDOWS DESKTOP</p>
        <h1 style={{fontSize: "clamp(30px, 6vw, 48px)", margin: "12px 0"}}>The terminal runs on your PC.</h1>
        <p style={{color: "#b9b6ad", lineHeight: 1.7}}>
          The browser terminal has been retired. Download OPOSITE for Windows, extract the app, and open OPOSITE.exe. The desktop terminal runs locally; internet is only needed for tools and updates that depend on online services.
        </p>
        <p style={{color: "#b9b6ad", lineHeight: 1.7}}>
          OPOSITE is not an Android or mobile app. Open this download page on a Windows 10 or Windows 11 PC.
        </p>
        <Link href="/download" style={{
          display: "inline-block",
          marginTop: 18,
          padding: "13px 22px",
          borderRadius: 8,
          background: "#c7a033",
          color: "#1a1304",
          fontWeight: 700,
          textDecoration: "none"
        }}>
          Download OPOSITE for Windows
        </Link>
        <p style={{marginTop: 28}}>
          <Link href="/" style={{color: "#e9c96c"}}>Back to OPOSITE</Link>
        </p>
      </section>
    </main>
  );
}
