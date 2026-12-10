-- Persist Create ideas inside each workspace rather than the browser profile.
begin;

create table if not exists public.workspace_ideas (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  created_by uuid not null references auth.users(id) on delete cascade,
  title text not null check (char_length(btrim(title)) between 1 and 500),
  description text not null default '',
  image_url text,
  group_id text not null default 'unassigned',
  tag_ids text[] not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists workspace_ideas_workspace_created_idx
  on public.workspace_ideas(workspace_id, created_at desc);

alter table public.workspace_ideas enable row level security;
revoke all on public.workspace_ideas from anon, authenticated;
grant select, insert, update, delete on public.workspace_ideas to authenticated;
grant all on public.workspace_ideas to service_role;

drop policy if exists workspace_members_manage_ideas on public.workspace_ideas;
create policy workspace_members_manage_ideas
  on public.workspace_ideas for all to authenticated
  using (public.is_workspace_member(workspace_id, (select auth.uid())))
  with check (public.is_workspace_member(workspace_id, (select auth.uid())));

notify pgrst, 'reload schema';
commit;
