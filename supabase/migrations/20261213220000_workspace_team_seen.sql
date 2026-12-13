-- « Vu » des nouveautés d'équipe, par membre et par espace, pour le retrouver
-- sur tous ses appareils. Lu et écrit uniquement par l'API (service_role).
create table if not exists public.workspace_team_seen (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  seen_before timestamptz not null default now(),
  seen_ids text[] not null default '{}',
  updated_at timestamptz not null default now(),
  primary key (workspace_id, user_id)
);

create index if not exists workspace_team_seen_user_id_idx
  on public.workspace_team_seen (user_id);

alter table public.workspace_team_seen enable row level security;
revoke all on table public.workspace_team_seen from anon, authenticated;
grant all on table public.workspace_team_seen to service_role;

notify pgrst, 'reload schema';
