-- Store why a visitor is authorized to test a specific target.
-- This is an explicit user attestation, not independent programme verification.
alter table public.oposite_authorized_targets
  add column if not exists authorization_type text,
  add column if not exists authorization_reference text,
  add column if not exists authorization_attested_at timestamptz;

alter table public.oposite_authorized_targets
  drop constraint if exists oposite_authorized_targets_authorization_type_check;

alter table public.oposite_authorized_targets
  add constraint oposite_authorized_targets_authorization_type_check
  check (
    authorization_type is null
    or authorization_type in ('asset', 'bug_bounty', 'client', 'lab')
  );
