-- Pending human approvals requested by authenticated MCP clients.
-- Requests never execute tools. A separate OPOSITE browser approval path must
-- bind the approved action to a real web session before execution is enabled.
create table if not exists public.oposite_mcp_action_approvals (
  approval_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.oposite_users(user_id) on delete cascade,
  client_id text not null references public.oposite_oauth_clients(client_id) on delete cascade,
  request_text text not null check (char_length(request_text) between 1 and 4096),
  tool text not null,
  target text not null,
  risk text not null check (risk in ('passive','active','intrusive')),
  status text not null default 'pending'
    check (status in ('pending','approved','denied','expired','cancelled')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  decided_at timestamptz,
  decision_user_id uuid references public.oposite_users(user_id) on delete set null,
  decision_note text
);
create index if not exists oposite_mcp_approvals_user_status_idx
  on public.oposite_mcp_action_approvals(user_id,status,created_at desc);
create index if not exists oposite_mcp_approvals_expiry_idx
  on public.oposite_mcp_action_approvals(expires_at) where status = 'pending';
alter table public.oposite_mcp_action_approvals enable row level security;
-- Backend service-role only. No browser/anon/authenticated policies.

-- Keep approval records inaccessible to browser roles even if policies change.
revoke all on table public.oposite_mcp_action_approvals from anon, authenticated;
grant select, insert, update, delete on table public.oposite_mcp_action_approvals to service_role;
