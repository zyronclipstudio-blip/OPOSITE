-- Bind each owner-approved MCP action to a backend-created workspace session.
-- Execution is single-use and transitions through approved -> executing -> completed/failed.
alter table public.oposite_mcp_action_approvals
  add column if not exists execution_session_id uuid
    references public.oposite_web_sessions(session_id) on delete set null,
  add column if not exists execution_started_at timestamptz,
  add column if not exists execution_finished_at timestamptz,
  add column if not exists execution_ok boolean,
  add column if not exists execution_error text;

alter table public.oposite_mcp_action_approvals
  drop constraint if exists oposite_mcp_action_approvals_status_check;

alter table public.oposite_mcp_action_approvals
  add constraint oposite_mcp_action_approvals_status_check
  check (status in (
    'pending', 'approved', 'denied', 'expired', 'cancelled',
    'executing', 'completed', 'failed'
  ));

create index if not exists oposite_mcp_approvals_execution_session_idx
  on public.oposite_mcp_action_approvals(execution_session_id)
  where execution_session_id is not null;

-- The existing table remains backend-service-only. These column changes do not
-- add browser privileges or RLS policies.
