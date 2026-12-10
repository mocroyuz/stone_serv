-- Move workspace-owned board metadata and saved replies into workspace scope.
begin;

alter table public.tags
  add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade;
alter table public.groups
  add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade;
alter table public.saved_replies
  add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade;

update public.tags t
set workspace_id = w.id
from public.workspaces w
where w.owner_id = t.user_id and w.kind = 'personal' and t.workspace_id is null;

update public.groups g
set workspace_id = w.id
from public.workspaces w
where w.owner_id = g.user_id and w.kind = 'personal' and g.workspace_id is null;

update public.saved_replies r
set workspace_id = w.id
from public.workspaces w
where w.owner_id = r.user_id and w.kind = 'personal' and r.workspace_id is null;

alter table public.tags alter column workspace_id set not null;
alter table public.groups alter column workspace_id set not null;
alter table public.saved_replies alter column workspace_id set not null;

create index if not exists tags_workspace_name_idx on public.tags(workspace_id, name);
create index if not exists groups_workspace_name_idx on public.groups(workspace_id, name);
create index if not exists saved_replies_workspace_created_idx on public.saved_replies(workspace_id, created_at);

create unique index if not exists tags_workspace_name_unique_idx on public.tags(workspace_id, lower(name));
create unique index if not exists groups_workspace_name_unique_idx on public.groups(workspace_id, lower(name));
create unique index if not exists saved_replies_workspace_name_unique_idx on public.saved_replies(workspace_id, lower(name));

drop policy if exists "Users can view own tags" on public.tags;
drop policy if exists "Users can insert own tags" on public.tags;
drop policy if exists "Users can update own tags" on public.tags;
drop policy if exists "Users can delete own tags" on public.tags;
drop policy if exists groups_owner_all on public.groups;
drop policy if exists saved_replies_owner_all on public.saved_replies;

create policy workspace_members_manage_tags
  on public.tags for all to authenticated
  using (public.is_workspace_member(workspace_id, (select auth.uid())))
  with check (public.is_workspace_member(workspace_id, (select auth.uid())));

create policy workspace_members_manage_groups
  on public.groups for all to authenticated
  using (public.is_workspace_member(workspace_id, (select auth.uid())))
  with check (public.is_workspace_member(workspace_id, (select auth.uid())));

create policy workspace_members_manage_saved_replies
  on public.saved_replies for all to authenticated
  using (public.is_workspace_member(workspace_id, (select auth.uid())))
  with check (public.is_workspace_member(workspace_id, (select auth.uid())));

notify pgrst, 'reload schema';
commit;
