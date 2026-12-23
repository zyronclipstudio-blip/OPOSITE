import Head from "next/head";
import Link from "next/link";

export default function BrowserWorkspaceUnavailable() {
  return (
    <>
      <Head>
        <title>OPOSITE downloads</title>
        <meta name="robots" content="noindex" />
        <meta
          name="description"
          content="The browser terminal has been retired. Choose the native OPOSITE app for your device."
        />
      </Head>
      <main style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: "32px 20px",
        background: "#0a0906",
        color: "#f3f1ea",
        fontFamily: "Arial, sans-serif",
      }}>
        <section style={{ maxWidth: 620, textAlign: "center" }}>
          <p style={{ color: "#d5ad55", letterSpacing: "0.18em", fontSize: 12 }}>
            OPOSITE
          </p>
          <h1 style={{ fontSize: "clamp(32px, 6vw, 52px)", margin: "12px 0" }}>
            Runs on your device.
          </h1>
          <p style={{ color: "#b9b6ad", lineHeight: 1.7 }}>
            The browser terminal has been retired. OPOSITE runs as a native app on your
            device. Local tools stay on your device; Android network checks connect
            directly to the authorized target from your phone.
          </p>
          <p style={{ color: "#b9b6ad", lineHeight: 1.7 }}>
            Android and Windows downloads are available from the OPOSITE downloads page.
          </p>
          <p style={{ marginTop: 28 }}>
            <Link href="/" style={{
              color: "#0a0906",
              background: "#d5ad55",
              padding: "12px 18px",
              borderRadius: 8,
              textDecoration: "none",
              fontWeight: 700,
            }}>
              Go to downloads
            </Link>
          </p>
        </section>
      </main>
    </>
  );
}
