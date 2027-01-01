import Head from "next/head";
import Link from "next/link";

export default function BrowserWorkspaceUnavailable() {
  return (
    <main style={{
      minHeight: "100vh",
      display: "grid",
      placeItems: "center",
      padding: "32px 20px",
      background: "#090c10",
      color: "#edf1f6",
      fontFamily: "'Segoe UI', Arial, sans-serif",
      textAlign: "center"
    }}>
      <Head>
        <title>OPOSITE — Windows desktop app</title>
        <meta name="description" content="OPOSITE is a Windows desktop app for discovering and managing security tools through Kali Linux." />
        <meta name="theme-color" content="#090c10" />
      </Head>
      <section style={{maxWidth: 620}}>
        <img src="/favicon.png" alt="OPOSITE" width="76" height="76" style={{borderRadius: 16, marginBottom: 20}} />
        <p style={{color: "#d4af37", letterSpacing: "0.16em", fontSize: 12, fontWeight: 700}}>WINDOWS DESKTOP</p>
        <h1 style={{fontSize: "clamp(30px, 6vw, 48px)", margin: "12px 0"}}>Manage your security tools on Windows.</h1>
        <p style={{color: "#a3a3a3", lineHeight: 1.7}}>
          The browser workspace has been retired. Download OPOSITE for Windows, install it, and use the desktop app to discover and manage tools through Kali Linux. Tool downloads and updates require an internet connection.
        </p>
        <p style={{color: "#a3a3a3", lineHeight: 1.7}}>
          OPOSITE is not an Android or mobile app. Open this download page on a Windows 10 or Windows 11 PC.
        </p>
        <Link href="/download" style={{
          display: "inline-block",
          marginTop: 18,
          padding: "13px 22px",
          borderRadius: 8,
          background: "#d4af37",
          color: "#17130a",
          fontWeight: 700,
          textDecoration: "none"
        }}>
          Download OPOSITE for Windows
        </Link>
        <p style={{marginTop: 28}}>
          <Link href="/" style={{color: "#ead18c"}}>Back to OPOSITE</Link>
        </p>
      </section>
    </main>
  );
}
