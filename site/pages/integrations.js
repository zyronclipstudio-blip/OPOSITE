import Head from "next/head";
import { useCallback, useEffect, useState } from "react";

const API_BASE = ""; // Same-origin API: this site is served by the Railway FastAPI app.

function readCookie(name) {
  if (typeof document === "undefined") return "";
  const part = document.cookie.split("; ").find((item) => item.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
}

export default function IntegrationsPage() {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [user, setUser] = useState(null);
  const [connections, setConnections] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [approvalAuth, setApprovalAuth] = useState({});
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [googleEnabled, setGoogleEnabled] = useState(false);
  const [mcpEnabled, setMcpEnabled] = useState(null);
  const [mcpEndpoint, setMcpEndpoint] = useState("/mcp/");
  const api = API_BASE;

  const request = useCallback(async (path, options = {}) => {
    const response = await fetch(api + path, {
      credentials: "include",
      ...options,
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.message || data.error_description || data.error || "Request failed.");
    return data;
  }, [api]);

  const loadAccount = useCallback(async () => {
    try {
      const data = await request("/auth/me");
      setUser(data.user);
      const connected = await request("/auth/connections");
      setConnections(connected.connections || []);
      try {
        const review = await request("/auth/approvals");
        setApprovals(review.approvals || []);
      } catch {
        setApprovals([]);
      }
    } catch {
      setUser(null);
      setConnections([]);
      setApprovals([]);
    }
  }, [request]);

  useEffect(() => {
    setMcpEndpoint(new URL("/mcp/", window.location.origin).toString());
    request("/api/mcp/status").then((status) => {
      const enabled = status.enabled === true;
      setMcpEnabled(enabled);
      if (enabled) {
        loadAccount();
        request("/auth/providers").then((data) => setGoogleEnabled(Boolean(data.google))).catch(() => setGoogleEnabled(false));
      }
    }).catch(() => setMcpEnabled(false));
  }, [loadAccount, request]);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const payload = { email, password };
      if (mode === "register") payload.display_name = displayName;
      const data = await request(mode === "register" ? "/auth/register" : "/auth/login", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setMessage(data.message || (mode === "register" ? "Check your inbox to verify your email." : "Signed in."));
      if (mode === "login") await loadAccount();
      else setMode("login");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function resendVerification() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const data = await request("/auth/resend-verification", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      setMessage(data.message);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function approvalValues(approvalId) {
    return approvalAuth[approvalId] || {
      confirmed: false,
      authorization_type: "asset",
      authorization_reference: "",
    };
  }

  function updateApprovalValues(approvalId, patch) {
    setApprovalAuth((current) => ({
      ...current,
      [approvalId]: {
        confirmed: false,
        authorization_type: "asset",
        authorization_reference: "",
        ...(current[approvalId] || {}),
        ...patch,
      },
    }));
  }

  async function decideApproval(item, decision) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const payload = { decision };
      if (decision === "approve" && item.risk !== "passive") {
        const auth = approvalValues(item.approval_id);
        if (!auth.confirmed) {
          throw new Error("Confirm that you own this target or have explicit permission to test it.");
        }
        if (auth.authorization_type === "bug_bounty" && !/^https:\/\/[^/]+/i.test(auth.authorization_reference.trim())) {
          throw new Error("Enter the HTTPS URL of the bug-bounty programme or its scope page.");
        }
        payload.authorization_confirmed = true;
        payload.authorization_type = auth.authorization_type;
        payload.authorization_reference = auth.authorization_reference.trim();
      }
      await request("/auth/approvals/" + encodeURIComponent(item.approval_id) + "/decision", {
        method: "POST",
        headers: { "X-OPOSITE-CSRF": readCookie("oposite_csrf") },
        body: JSON.stringify(payload),
      });
      await loadAccount();
      setMessage(decision === "approve"
        ? "Approved. This one-time action is bound to its target and a server-created OPOSITE session. The connected MCP client must also have the separate execution permission before it can run."
        : "Request denied. No tool was run.");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function disconnect(clientId) {
    setBusy(true);
    setError("");
    try {
      await request("/auth/connections/" + encodeURIComponent(clientId), {
        method: "DELETE",
        headers: { "X-OPOSITE-CSRF": readCookie("oposite_csrf") },
      });
      await loadAccount();
      setMessage("AI client disconnected. Its OPOSITE tokens have been revoked.");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    setBusy(true);
    try {
      await request("/auth/logout", {
        method: "POST",
        headers: { "X-OPOSITE-CSRF": readCookie("oposite_csrf") },
        body: "{}",
      });
      setUser(null);
      setConnections([]);
      setMessage("Signed out.");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function copyEndpoint() {
    try {
      await navigator.clipboard.writeText(new URL("/mcp/", window.location.origin).toString());
      setMessage("MCP endpoint copied.");
    } catch {
      setError("Clipboard access was blocked. Copy the endpoint manually.");
    }
  }

  return (
    <>
      <Head>
        <title>AI Connections · OPOSITE</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="theme-color" content="#090c10" />
      </Head>
      <main className="wrap">
        <header className="top">
          <a className="brand" href="/">OPOSITE<span>.</span></a>
          <a className="back" href="/download/">Back to download page</a>
        </header>
        <section className="hero">
          <p className="eyebrow">INTEGRATIONS / MCP</p>
          <h1>Connect your AI tools.</h1>
          <p className="sub">Give compatible AI assistants a secure, account-scoped connection to OPOSITE. You control the access and can revoke it whenever you want.</p>
        </section>

        {message ? <div className="notice">{message}</div> : null}
        {error ? <div className="error">{error}</div> : null}

        {mcpEnabled === null ? (
          <section className="panel"><p className="muted">Checking MCP availability…</p></section>
        ) : !mcpEnabled ? (
          <section className="panel">
            <h2>Remote MCP is not enabled yet.</h2>
            <p className="muted">OPOSITE keeps remote MCP disabled until its account-verification email and OAuth provider credentials are configured. No client can connect or request actions yet.</p>
          </section>
        ) : user ? (
          <section className="panel">
            <div className="panelHead">
              <div><p className="eyebrow">SIGNED IN</p><h2>{user.email}</h2></div>
              <button className="quiet" onClick={logout} disabled={busy}>Sign out</button>
            </div>
            <div className="connect">
              <div><p className="eyebrow">REMOTE MCP SERVER</p><h3>OPOSITE MCP</h3><p className="muted">Use this single endpoint in a compatible MCP client. The client will open OPOSITE's authorization page for consent.</p></div>
              <div className="endpoint"><code>{mcpEndpoint}</code><button onClick={copyEndpoint}>Copy endpoint</button></div>
            </div>
            <div className="setupGuide">
              <h3>Connect an AI client</h3>
              <ol>
                <li>Copy the OPOSITE MCP endpoint above.</li>
                <li>In your AI app, open its integrations or MCP settings and add a remote Streamable HTTP server.</li>
                <li>Paste the endpoint. When the client opens OPOSITE, sign in and review the exact permissions it requests before approving.</li>
              </ol>
              <p className="muted">Read permission enables discovery. Action-request permission lets the client queue a request for your review. Action-execution permission lets it execute only a one-time request you approved in OPOSITE. Grant only the permissions you intend to use. Remote MCP and OAuth support vary by client and account plan.</p>
            </div>
            <div className="clientList">
              <div className="listHead"><h3>Pending action approvals</h3><span>{approvals.filter((item) => item.status === "pending").length} pending</span></div>
              {approvals.length ? approvals.map((item) => (
                <article className="connection" key={item.approval_id}>
                  <div className="approvalDetails">
                    <strong>{item.tool}</strong>
                    <p className="muted">Target: {item.target}</p>
                    <p className="muted">Request: {item.request_text}</p>
                    <small>Requested by {item.client_name} · {item.risk} risk · Expires {item.expires_at ? new Date(item.expires_at).toLocaleString() : "soon"}</small>
                    <p className="approvalStatus">Status: {item.status}</p>
                    {item.execution_finished_at ? <small>Execution finished {new Date(item.execution_finished_at).toLocaleString()} · {item.execution_ok ? "Tool completed successfully" : "Tool returned an error"}</small> : null}
                    {item.execution_error ? <p className="muted">{item.execution_error}</p> : null}
                    {item.status === "approved" ? <p className="muted">Approved and bound to this target. The MCP client can execute it once if it has the separate execution permission.</p> : null}
                    {item.status === "executing" ? <p className="muted">The one-time action has been claimed and is running.</p> : null}
                  </div>
                  {item.status === "pending" ? <div className="approvalActions">
                    {item.risk !== "passive" ? (() => {
                      const auth = approvalValues(item.approval_id);
                      return <div className="approvalAuthorization">
                        <label>
                          <input type="checkbox" checked={auth.confirmed} onChange={(event) => updateApprovalValues(item.approval_id, { confirmed: event.target.checked })} />
                          I own this target or have explicit permission to test it.
                        </label>
                        <label className="muted" htmlFor={"authorization-type-" + item.approval_id}>Authorization basis</label>
                        <select id={"authorization-type-" + item.approval_id} value={auth.authorization_type} onChange={(event) => updateApprovalValues(item.approval_id, { authorization_type: event.target.value })}>
                          <option value="asset">My own asset</option>
                          <option value="bug_bounty">Bug-bounty programme</option>
                          <option value="client">Authorized client</option>
                          <option value="lab">Local lab</option>
                        </select>
                        <input type="url" value={auth.authorization_reference} onChange={(event) => updateApprovalValues(item.approval_id, { authorization_reference: event.target.value })} placeholder={auth.authorization_type === "bug_bounty" ? "HTTPS programme/scope URL (required)" : "Optional authorization reference"} />
                      </div>;
                    })() : null}
                    <button className="primary small" onClick={() => decideApproval(item, "approve")} disabled={busy}>Approve request</button>
                    <button className="danger" onClick={() => decideApproval(item, "deny")} disabled={busy}>Deny</button>
                  </div> : null}
                </article>
              )) : <p className="muted empty">No action requests to review.</p>}
            </div>
            <div className="clientList">
              <div className="listHead"><h3>Connected AI clients</h3><span>{connections.length} active</span></div>
              {connections.length ? connections.map((item) => (
                <article className="connection" key={item.client_id}>
                  <div><strong>{item.client_name}</strong><p className="muted">{(item.scopes || []).join(", ")}</p><small>Connected {item.connected_at ? new Date(item.connected_at).toLocaleDateString() : "recently"}</small></div>
                  <button className="danger" onClick={() => disconnect(item.client_id)} disabled={busy}>Revoke</button>
                </article>
              )) : <p className="muted empty">No AI clients are connected yet. Add the endpoint above in an MCP-compatible client to start authorization.</p>}
            </div>
          </section>
        ) : (
          <section className="panel authPanel">
            <div className="switch">
              <button className={mode === "login" ? "selected" : ""} onClick={() => {setMode("login");setError("");setMessage("");}}>Sign in</button>
              <button className={mode === "register" ? "selected" : ""} onClick={() => {setMode("register");setError("");setMessage("");}}>Create account</button>
            </div>
            <h2>{mode === "login" ? "Welcome back." : "Create your OPOSITE account."}</h2>
            <p className="muted">Email verification is required before an AI client can be authorized.</p>
            <form onSubmit={submit}>
              {mode === "register" ? <label>Display name<input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={80} autoComplete="name" /></label> : null}
              <label>Email address<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" /></label>
              <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} maxLength={1024} autoComplete={mode === "login" ? "current-password" : "new-password"} /></label>
              <button className="primary" type="submit" disabled={busy}>{busy ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"}</button>
            </form>
            {googleEnabled ? <a className="google" href={api + "/auth/google/start"}>Continue with Google</a> : <p className="muted foot">Google sign-in becomes available when OPOSITE finishes its Google provider configuration.</p>}
            {mode === "login" ? <button className="textButton" onClick={resendVerification} disabled={busy || !email}>Resend verification email</button> : <p className="muted foot">Use at least 12 characters.</p>}
          </section>
        )}

        <section className="safety">
          <h3>What access does this grant?</h3>
          <p>The read scope allows tool discovery and status metadata. The optional action-request scope only lets an AI client place a request in your approval queue. Approving a request does not authorize a target or run a tool. Every run still requires workspace authorization and your separate confirmation.</p>
        </section>
        <footer>OPOSITE · You stay in control of connected clients.</footer>
      </main>
      <style jsx>{`
        :global(*){box-sizing:border-box}:global(body){margin:0;background:#090c10;color:#edf1f6;font-family:"Segoe UI",system-ui,-apple-system,sans-serif}
        .wrap{max-width:920px;margin:0 auto;padding:28px 22px 60px}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #293340;padding-bottom:18px}
        .brand{font-weight:900;letter-spacing:.12em;color:#edf1f6;text-decoration:none;font-size:19px}.brand span{color:#d4af37}.back{color:#ead18c;text-decoration:none;font-size:13px}
        .hero{padding:48px 0 24px}.eyebrow{color:#d4af37;font-size:10px;font-weight:800;letter-spacing:.18em;margin:0 0 10px}.hero h1{font-size:clamp(32px,6vw,52px);letter-spacing:-.045em;margin:0}.sub{color:#a3a3a3;max-width:620px;line-height:1.7}
        .panel{border:1px solid #293340;background:#10151c;padding:26px;border-radius:18px;margin-top:16px}.authPanel{max-width:540px}.panelHead,.listHead,.connection,.connect{display:flex;justify-content:space-between;gap:20px;align-items:center}
        h2{font-size:23px;margin:0 0 8px}h3{font-size:16px;margin:0 0 8px}.muted{color:#a3a3a3;line-height:1.6;font-size:13px}.quiet,.danger,.endpoint button,.primary{border:1px solid #6b5528;border-radius:9px;padding:10px 14px;background:#151a20;color:#ead18c;cursor:pointer}
        .connect{padding:22px 0;border-bottom:1px solid #293340;align-items:flex-start}.endpoint{display:flex;gap:10px;align-items:center;flex-wrap:wrap;max-width:100%}.endpoint code{overflow-wrap:anywhere;color:#ead18c;font-size:12px}
        .setupGuide{padding:20px 0 4px;border-bottom:1px solid #293340}.setupGuide ol{color:#c5cdd6;font-size:13px;line-height:1.8;padding-left:20px}.setupGuide li{padding:3px 0}.clientList{padding-top:22px}.approvalDetails{min-width:0;flex:1}.approvalDetails p{overflow-wrap:anywhere}.approvalStatus{color:#ead18c;font-size:12px}.approvalActions{display:flex;gap:8px;flex-wrap:wrap}.small{width:auto;margin:0}.listHead{margin-bottom:10px}.listHead span,.connection small{color:#858d97;font-size:12px}.connection{padding:16px 0;border-top:1px solid #293340}.connection p{margin:4px 0}.danger{border-color:#75413d;color:#edaaa0}.empty{padding:14px 0}
        .switch{display:flex;gap:8px;margin-bottom:26px}.switch button{background:#151c25;border:1px solid #293340;color:#aaa;padding:9px 15px;border-radius:8px;cursor:pointer}.switch .selected{border-color:#a98a45;color:#e9d59e}
        form{margin-top:20px}label{display:block;color:#c5cdd6;font-size:13px;margin:16px 0}input{display:block;width:100%;margin-top:7px;padding:13px;background:#090c10;border:1px solid #293340;border-radius:9px;color:white;font:inherit}
        .primary{width:100%;background:#d4af37;color:#10151c;font-weight:800;margin-top:8px}.primary.small{width:auto;padding:9px 12px}.google{display:block;text-align:center;margin-top:14px;padding:12px;border:1px solid #6b5528;border-radius:9px;color:#eee2c2;text-decoration:none}.textButton{margin-top:15px;border:0;background:none;color:#ead18c;cursor:pointer;padding:0}
        .notice,.error{padding:13px 16px;border-radius:10px;margin:12px 0;font-size:13px}.notice{background:#171c20;border:1px solid #6b5528;color:#ead18c}.error{background:#211719;border:1px solid #75413d;color:#edaaa0}
        .safety{border-left:2px solid #d4af37;padding:16px 18px;margin-top:28px;background:#10151c}.safety p{color:#a3a3a3;font-size:13px;line-height:1.7;margin-bottom:0}.safety code{color:#ead18c}footer{color:#858d97;font-size:12px;margin-top:40px;text-align:center}
        button:disabled{opacity:.5;cursor:not-allowed}@media(max-width:640px){.panel{padding:18px}.connect,.panelHead,.connection{align-items:flex-start;flex-direction:column}.endpoint{width:100%}.endpoint button{width:100%}.back{font-size:12px}}
      `}</style>
    </>
  );
}
