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


-- Claim one queued job atomically. Multiple worker replicas can safely poll this function.
create or replace function public.claim_oposite_job(
  p_worker_id text,
  p_lease_seconds integer default 420
)
returns setof public.oposite_jobs
language plpgsql
security definer
set search_path = public
as $$
begin
  if p_worker_id is null or length(trim(p_worker_id)) = 0 then
    raise exception 'worker id is required';
  end if;
  if p_lease_seconds < 30 or p_lease_seconds > 600 then
    raise exception 'lease duration must be between 30 and 600 seconds';
  end if;

  return query
  with candidate as (
    select job_id
    from public.oposite_jobs
    where status = 'queued' and cancel_requested = false
    order by created_at
    for update skip locked
    limit 1
  )
  update public.oposite_jobs as jobs
  set status = 'running',
      lease_owner = p_worker_id,
      lease_expires_at = now() + make_interval(secs => p_lease_seconds),
      started_at = coalesce(started_at, now()),
      attempt_count = attempt_count + 1,
      updated_at = now()
  from candidate
  where jobs.job_id = candidate.job_id
  returning jobs.*;
end;
$$;

-- Renew a worker lease and expose cancellation requests to the worker.
create or replace function public.heartbeat_oposite_job(
  p_job_id uuid,
  p_worker_id text,
  p_lease_seconds integer default 420
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  should_continue boolean := false;
begin
  if p_lease_seconds < 30 or p_lease_seconds > 600 then
    raise exception 'lease duration must be between 30 and 600 seconds';
  end if;

  update public.oposite_jobs
  set lease_expires_at = now() + make_interval(secs => p_lease_seconds),
      status = case when cancel_requested then 'cancelling' else 'running' end,
      updated_at = now()
  where job_id = p_job_id
    and lease_owner = p_worker_id
    and status in ('running', 'cancelling')
  returning not cancel_requested into should_continue;

  return coalesce(should_continue, false);
end;
$$;

-- A worker may finish only the job it currently owns.
create or replace function public.finish_oposite_job(
  p_job_id uuid,
  p_worker_id text,
  p_result jsonb,
  p_error_message text default null
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  updated_count integer;
begin
  update public.oposite_jobs
  set status = case when cancel_requested then 'cancelled'
                    when p_error_message is null then 'succeeded'
                    else 'failed' end,
      result = p_result,
      error_message = p_error_message,
      finished_at = now(),
      lease_owner = null,
      lease_expires_at = null,
      updated_at = now()
  where job_id = p_job_id
    and lease_owner = p_worker_id
    and status in ('running', 'cancelling');

  get diagnostics updated_count = row_count;
  return updated_count = 1;
end;
$$;

-- Expired jobs are marked interrupted, never automatically re-queued.
-- This avoids silently duplicating scans when a worker disappears mid-execution.
create or replace function public.recover_expired_oposite_jobs()
returns integer
language plpgsql
security definer
set search_path = public
as $oposite$
declare
  recovered_count integer;
begin
  update public.oposite_jobs
  set status = 'interrupted',
      error_message = coalesce(error_message, 'Worker lease expired. The job was not automatically retried to avoid duplicate execution.'),
      finished_at = now(),
      lease_owner = null,
      lease_expires_at = null,
      updated_at = now()
  where status in ('running', 'cancelling')
    and lease_expires_at is not null
    and lease_expires_at < now();

  get diagnostics recovered_count = row_count;
  return recovered_count;
end;
$oposite$;

revoke all on function public.recover_expired_oposite_jobs() from public, anon, authenticated;
grant execute on function public.recover_expired_oposite_jobs() to service_role;

revoke all on function public.claim_oposite_job(text, integer) from public, anon, authenticated;
revoke all on function public.heartbeat_oposite_job(uuid, text, integer) from public, anon, authenticated;
revoke all on function public.finish_oposite_job(uuid, text, jsonb, text) from public, anon, authenticated;
grant execute on function public.claim_oposite_job(text, integer) to service_role;
grant execute on function public.heartbeat_oposite_job(uuid, text, integer) to service_role;
grant execute on function public.finish_oposite_job(uuid, text, jsonb, text) to service_role;
