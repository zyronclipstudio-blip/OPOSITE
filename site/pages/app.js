import Head from "next/head";
import Link from "next/link";

// Keep old bookmarks working without maintaining a browser workspace.
// OPOSITE's supported product is the Windows desktop application.
export default function RetiredBrowserWorkspace() {
  return (
    <>
      <Head>
        <title>OPOSITE — Windows download</title>
        <meta httpEquiv="refresh" content="0;url=/download" />
        <meta name="robots" content="noindex" />
      </Head>
      <main style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: 24,
        background: "#090c10",
        color: "#edf1f6",
        fontFamily: "'Segoe UI', Arial, sans-serif",
        textAlign: "center"
      }}>
        <section>
          <p style={{color: "#d4af37", fontSize: 11, fontWeight: 700, letterSpacing: "0.14em"}}>
            WINDOWS DESKTOP APP
          </p>
          <h1>OPOSITE has moved to Windows desktop.</h1>
          <p style={{color: "#a3a3a3", lineHeight: 1.6}}>
            The browser workspace has been retired. OPOSITE is available for Windows 10 or Windows 11. Continue to the official download page.
          </p>
          <Link href="/download" style={{color: "#ead18c"}}>Go to OPOSITE download</Link>
        </section>
      </main>
    </>
  );
}
