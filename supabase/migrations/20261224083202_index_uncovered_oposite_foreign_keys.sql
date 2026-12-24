-- Cover foreign-key columns so parent-row updates/deletes do not require
-- full scans of the referencing tables.
CREATE INDEX IF NOT EXISTS oposite_email_verifications_user_id_idx
  ON public.oposite_email_verifications (user_id);
CREATE INDEX IF NOT EXISTS oposite_mcp_action_approvals_client_id_idx
  ON public.oposite_mcp_action_approvals (client_id);
CREATE INDEX IF NOT EXISTS oposite_mcp_action_approvals_decision_user_id_idx
  ON public.oposite_mcp_action_approvals (decision_user_id);
CREATE INDEX IF NOT EXISTS oposite_oauth_authorization_codes_client_id_idx
  ON public.oposite_oauth_authorization_codes (client_id);
CREATE INDEX IF NOT EXISTS oposite_oauth_authorization_codes_user_id_idx
  ON public.oposite_oauth_authorization_codes (user_id);
CREATE INDEX IF NOT EXISTS oposite_oauth_grants_client_id_idx
  ON public.oposite_oauth_grants (client_id);
CREATE INDEX IF NOT EXISTS oposite_run_log_session_id_idx
  ON public.oposite_run_log (session_id);
