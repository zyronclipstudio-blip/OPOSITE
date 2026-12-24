-- License records are accessed only by OPOSITE's server-side service role.
REVOKE ALL PRIVILEGES ON TABLE public.oposite_licenses FROM anon, authenticated;
