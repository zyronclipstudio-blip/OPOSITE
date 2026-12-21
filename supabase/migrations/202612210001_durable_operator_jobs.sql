-- Durable OPOSITE job records.
-- This migration only stages the schema. It does not apply itself to production.
-- All reads/writes must go through the backend service role; browser clients get no table policies.

create table if not exists public.oposite_jobs (
  job_id uuid primary key default gen_random_uuid(),
  session_id uuid not null references public.oposite_web_sessions(session_id) on delete cascade,
  request_text text not null check (char_length(request_text) between 1 and 4096),
  permission_confirmed boolean not null default false,
  tool text,
  target text,
  status text not null default 'queued'
    check (status in ('queued', 'running', 'cancelling', 'succeeded', 'failed', 'cancelled', 'interrupted')),
  cancel_requested boolean not null default false,
  attempt_count integer not null default 0 check (attempt_count >= 0),
  lease_owner text,
  lease_expires_at timestamptz,
  result jsonb,
  error_message text,
  created_at timestamptz not null default now(),
  started_at timestamptz,
  finished_at timestamptz,
  updated_at timestamptz not null default now()
);

create index if not exists oposite_jobs_session_created_idx
  on public.oposite_jobs (session_id, created_at desc);

create index if not exists oposite_jobs_queue_idx
  on public.oposite_jobs (created_at)
  where status = 'queued';

create index if not exists oposite_jobs_expired_lease_idx
  on public.oposite_jobs (lease_expires_at)
  where status in ('running', 'cancelling');

alter table public.oposite_jobs enable row level security;

-- Deliberately no anon/authenticated policies. The backend service role owns access.
