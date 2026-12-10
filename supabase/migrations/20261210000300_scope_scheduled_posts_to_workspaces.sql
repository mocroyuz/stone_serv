-- Scope scheduled posts and calendar items to a workspace.
begin;

alter table public.scheduled_posts
  add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade;

update public.scheduled_posts p
set workspace_id = w.id
from public.workspaces w
where w.owner_id = p.user_id
  and w.kind = 'personal'
  and p.workspace_id is null;

alter table public.scheduled_posts
  alter column workspace_id set not null;

create index if not exists scheduled_posts_workspace_created_idx
  on public.scheduled_posts(workspace_id, created_at desc);
create index if not exists scheduled_posts_workspace_schedule_idx
  on public.scheduled_posts(workspace_id, scheduled_at);

drop policy if exists "own posts" on public.scheduled_posts;
drop policy if exists workspace_members_can_access_posts on public.scheduled_posts;
create policy workspace_members_can_access_posts
  on public.scheduled_posts for all to authenticated
  using (public.is_workspace_member(workspace_id, (select auth.uid())))
  with check (public.is_workspace_member(workspace_id, (select auth.uid())));

notify pgrst, 'reload schema';
commit;
