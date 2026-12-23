import Head from "next/head";
import Link from "next/link";

const DOWNLOAD_URL = "https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE.zip";
const RELEASES_URL = "https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest";

export default function DownloadPage() {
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
        <title>Download OPOSITE for Windows</title>
        <meta name="description" content="Download the OPOSITE local Windows desktop terminal." />
        <meta name="theme-color" content="#0a0906" />
      </Head>
      <section style={{maxWidth: 660}}>
        <img src="/favicon.png" alt="OPOSITE" width="76" height="76" style={{borderRadius: 16, marginBottom: 20}} />
        <p style={{color: "#c7a033", letterSpacing: "0.16em", fontSize: 12, fontWeight: 700}}>OPOSITE DESKTOP</p>
        <h1 style={{fontSize: "clamp(30px, 6vw, 48px)", margin: "12px 0"}}>Download for Windows</h1>
        <p style={{color: "#b9b6ad", lineHeight: 1.7}}>
          OPOSITE is a native Windows desktop terminal. Download the ZIP, extract the complete OPOSITE folder, then open OPOSITE.exe. You do not need to keep this website open to use the desktop app.
        </p>
        <a href={DOWNLOAD_URL} style={{
          display: "inline-block",
          marginTop: 18,
          padding: "14px 24px",
          borderRadius: 8,
          background: "#c7a033",
          color: "#1a1304",
          fontWeight: 700,
          textDecoration: "none"
        }}>
          Download OPOSITE.zip
        </a>
        <p style={{color: "#b9b6ad", lineHeight: 1.7, marginTop: 22}}>
          Windows 10 or Windows 11. Extract the ZIP before opening OPOSITE.exe; do not run the EXE from inside the ZIP preview.
        </p>
        <p style={{color: "#b9b6ad", lineHeight: 1.7}}>
          Local terminal features, saved scope, settings, and history run on your PC. Network scans, online lookups, downloads, and update checks need an internet connection.
        </p>
        <p style={{color: "#b9b6ad", lineHeight: 1.7}}>
          This is Windows-only. There is no Android, iPhone, or mobile-browser terminal.
        </p>
        <p style={{marginTop: 28}}>
          <a href={RELEASES_URL} style={{color: "#e9c96c"}}>View release notes and versions</a>
          {" · "}
          <Link href="/" style={{color: "#e9c96c"}}>Back to OPOSITE</Link>
        </p>
      </section>
    </main>
  );
}
