-- Additional social-channel credentials for the providers that are not covered
-- by the legacy provider-specific account tables.
create table if not exists public.social_accounts (
  user_id uuid not null references auth.users(id) on delete cascade,
  provider text not null check (provider in (
    'facebook', 'linkedin', 'x', 'bluesky', 'mastodon', 'google_business'
  )),
  account_id text,
  display_name text,
  avatar_url text,
  access_token text not null,
  refresh_token text,
  access_expires_at timestamptz,
  refresh_expires_at timestamptz,
  client_id text,
  client_secret text,
  instance_url text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (user_id, provider)
);

create index if not exists social_accounts_provider_idx
  on public.social_accounts(provider);

alter table public.social_accounts enable row level security;
revoke all on table public.social_accounts from anon, authenticated;
grant all on table public.social_accounts to service_role;

-- OAuth state is single-use, short-lived, and stored server-side. This is
-- required for PKCE (X) and per-instance OAuth apps (Mastodon).
create table if not exists public.social_oauth_states (
  state_hash text primary key,
  provider text not null check (provider in (
    'facebook', 'linkedin', 'x', 'mastodon', 'google_business'
  )),
  user_id uuid not null references auth.users(id) on delete cascade,
  verifier text,
  client_id text,
  client_secret text,
  instance_url text,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create index if not exists social_oauth_states_expiry_idx
  on public.social_oauth_states(expires_at);

alter table public.social_oauth_states enable row level security;
revoke all on table public.social_oauth_states from anon, authenticated;
grant all on table public.social_oauth_states to service_role;
