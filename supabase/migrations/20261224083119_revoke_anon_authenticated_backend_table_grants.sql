-- Backend-managed tables are accessed only by OPOSITE's server-side service role.
-- RLS remains enabled; remove unused Data API privileges from browser roles.
REVOKE ALL PRIVILEGES ON TABLE
  public.oposite_authorized_targets,
  public.oposite_run_log,
  public.oposite_web_sessions,
  public.rate_hits
FROM anon, authenticated;
