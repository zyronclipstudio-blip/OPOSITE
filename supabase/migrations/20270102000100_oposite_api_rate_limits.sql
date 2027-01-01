-- A versioned, service-role-only rate-limit store for the hosted API.
-- The function is atomic under concurrent requests and fails closed in the API
-- if Supabase cannot execute it.

create table if not exists public.oposite_api_rate_limits (
  bucket_key text primary key,
  window_started_at timestamptz not null,
  request_count integer not null check (request_count > 0),
  updated_at timestamptz not null default now(),
  constraint oposite_api_rate_limits_bucket_key_length
    check (char_length(bucket_key) between 1 and 160)
);

create index if not exists oposite_api_rate_limits_updated_at_idx
  on public.oposite_api_rate_limits(updated_at);

alter table public.oposite_api_rate_limits enable row level security;

revoke all privileges on table public.oposite_api_rate_limits
  from public, anon, authenticated;
revoke all privileges on table public.oposite_api_rate_limits
  from service_role;

create or replace function public.oposite_rate_limit_hit(
  p_key text,
  p_max integer,
  p_window_seconds integer
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog
as $$
declare
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_count integer;
begin
  if p_key is null
     or pg_catalog.char_length(p_key) < 1
     or pg_catalog.char_length(p_key) > 160
     or p_max is null
     or p_max < 1
     or p_max > 10000
     or p_window_seconds is null
     or p_window_seconds < 1
     or p_window_seconds > 86400 then
    raise exception 'Invalid rate-limit parameters'
      using errcode = '22023';
  end if;

  delete from public.oposite_api_rate_limits
  where updated_at < v_now - interval '1 day'
    and bucket_key <> p_key;

  insert into public.oposite_api_rate_limits (
    bucket_key, window_started_at, request_count, updated_at
  )
  values (p_key, v_now, 1, v_now)
  on conflict (bucket_key) do update
  set
    window_started_at = case
      when public.oposite_api_rate_limits.window_started_at
        <= v_now - pg_catalog.make_interval(secs => p_window_seconds)
      then v_now
      else public.oposite_api_rate_limits.window_started_at
    end,
    request_count = case
      when public.oposite_api_rate_limits.window_started_at
        <= v_now - pg_catalog.make_interval(secs => p_window_seconds)
      then 1
      else least(public.oposite_api_rate_limits.request_count + 1, p_max + 1)
    end,
    updated_at = v_now
  returning request_count into v_count;

  return v_count <= p_max;
end;
$$;

revoke all on function public.oposite_rate_limit_hit(text, integer, integer)
  from public, anon, authenticated;
grant execute on function public.oposite_rate_limit_hit(text, integer, integer)
  to service_role;
