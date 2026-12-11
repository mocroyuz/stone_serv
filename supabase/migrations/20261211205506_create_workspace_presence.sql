create table if not exists public.workspace_presence (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  last_seen_at timestamptz not null default now(),
  primary key (workspace_id, user_id)
);

create index if not exists workspace_presence_online_lookup_idx
  on public.workspace_presence (workspace_id, last_seen_at desc);

alter table public.workspace_presence enable row level security;
revoke all on table public.workspace_presence from anon, authenticated;
grant all on table public.workspace_presence to service_role;
