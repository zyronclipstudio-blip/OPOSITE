-- OPOSITE-owned identity and MCP OAuth persistence.
-- Staged only: this migration is NOT applied to any live database.
-- No Supabase Auth is used. Access is backend-only through the service role.

create table if not exists public.oposite_users (
  user_id uuid primary key default gen_random_uuid(),
  email text not null,
  email_normalized text generated always as (lower(btrim(email))) stored,
  display_name text,
  password_hash text,
  email_verified_at timestamptz,
  disabled_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint oposite_users_email_nonempty check (length(btrim(email)) between 3 and 320),
  constraint oposite_users_password_hash_format check (password_hash is null or password_hash like 'scrypt$%')
);
create unique index if not exists oposite_users_email_normalized_uidx on public.oposite_users(email_normalized);

create table if not exists public.oposite_user_identities (
  identity_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.oposite_users(user_id) on delete cascade,
  provider text not null check (provider in ('google')),
  provider_subject text not null,
  provider_email text not null,
  created_at timestamptz not null default now(),
  unique(provider, provider_subject)
);
create index if not exists oposite_user_identities_user_idx on public.oposite_user_identities(user_id);

create table if not exists public.oposite_auth_sessions (
  session_hash text primary key,
  user_id uuid not null references public.oposite_users(user_id) on delete cascade,
  csrf_hash text not null,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists oposite_auth_sessions_user_idx on public.oposite_auth_sessions(user_id);

create table if not exists public.oposite_email_verifications (
  token_hash text primary key,
  user_id uuid not null references public.oposite_users(user_id) on delete cascade,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.oposite_google_auth_states (
  state_hash text primary key,
  nonce_hash text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists oposite_google_auth_states_expiry_idx on public.oposite_google_auth_states(expires_at);

create table if not exists public.oposite_oauth_clients (
  client_id text primary key,
  client_secret_hash text,
  client_name text not null,
  redirect_uris jsonb not null default '[]'::jsonb,
  grant_types text[] not null default array['authorization_code','refresh_token'],
  response_types text[] not null default array['code'],
  token_endpoint_auth_method text not null default 'none'
    check (token_endpoint_auth_method in ('none','client_secret_post','client_secret_basic')),
  created_at timestamptz not null default now(),
  disabled_at timestamptz,
  constraint oposite_oauth_redirects_array check (jsonb_typeof(redirect_uris) = 'array')
);

create table if not exists public.oposite_oauth_authorization_codes (
  code_hash text primary key,
  client_id text not null references public.oposite_oauth_clients(client_id) on delete cascade,
  user_id uuid not null references public.oposite_users(user_id) on delete cascade,
  redirect_uri text not null,
  scopes text[] not null default '{}',
  code_challenge text not null,
  code_challenge_method text not null check (code_challenge_method = 'S256'),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists oposite_oauth_codes_expiry_idx on public.oposite_oauth_authorization_codes(expires_at);

create table if not exists public.oposite_oauth_grants (
  grant_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.oposite_users(user_id) on delete cascade,
  client_id text not null references public.oposite_oauth_clients(client_id) on delete cascade,
  scopes text[] not null default '{}',
  granted_at timestamptz not null default now(),
  revoked_at timestamptz,
  unique(user_id, client_id)
);

create table if not exists public.oposite_oauth_tokens (
  token_id uuid primary key default gen_random_uuid(),
  grant_id uuid not null references public.oposite_oauth_grants(grant_id) on delete cascade,
  token_hash text not null unique,
  token_type text not null check (token_type in ('access','refresh')),
  scopes text[] not null default '{}',
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists oposite_oauth_tokens_grant_idx on public.oposite_oauth_tokens(grant_id, token_type);
create index if not exists oposite_oauth_tokens_expiry_idx on public.oposite_oauth_tokens(expires_at);

create table if not exists public.oposite_auth_events (
  event_id bigint generated always as identity primary key,
  user_id uuid references public.oposite_users(user_id) on delete set null,
  client_id text,
  event_type text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists oposite_auth_events_user_idx on public.oposite_auth_events(user_id, created_at desc);

alter table public.oposite_users enable row level security;
alter table public.oposite_user_identities enable row level security;
alter table public.oposite_auth_sessions enable row level security;
alter table public.oposite_email_verifications enable row level security;
alter table public.oposite_google_auth_states enable row level security;
alter table public.oposite_oauth_clients enable row level security;
alter table public.oposite_oauth_authorization_codes enable row level security;
alter table public.oposite_oauth_grants enable row level security;
alter table public.oposite_oauth_tokens enable row level security;
alter table public.oposite_auth_events enable row level security;
-- Deliberately no anon/authenticated policies. Access is backend-only.

-- RLS is defense in depth; remove direct table privileges from browser roles.
revoke all on table
  public.oposite_users,
  public.oposite_user_identities,
  public.oposite_auth_sessions,
  public.oposite_email_verifications,
  public.oposite_google_auth_states,
  public.oposite_oauth_clients,
  public.oposite_oauth_authorization_codes,
  public.oposite_oauth_grants,
  public.oposite_oauth_tokens,
  public.oposite_auth_events
from anon, authenticated;
grant select, insert, update, delete on table
  public.oposite_users,
  public.oposite_user_identities,
  public.oposite_auth_sessions,
  public.oposite_email_verifications,
  public.oposite_google_auth_states,
  public.oposite_oauth_clients,
  public.oposite_oauth_authorization_codes,
  public.oposite_oauth_grants,
  public.oposite_oauth_tokens,
  public.oposite_auth_events
to service_role;

-- The audit event table uses an identity sequence. Supabase's default
-- sequence privileges include browser roles, so explicitly lock this down too.
revoke all on sequence public.oposite_auth_events_event_id_seq from anon, authenticated;
grant usage, select, update on sequence public.oposite_auth_events_event_id_seq to service_role;
