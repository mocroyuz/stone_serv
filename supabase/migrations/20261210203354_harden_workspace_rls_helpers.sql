-- Harden workspace helper functions for projects that may have applied the
-- earlier public-schema helper migration. Private schema is not exposed by the Data API.
begin;

create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated, service_role;

drop function if exists public.is_workspace_member(uuid, uuid);
drop function if exists public.has_workspace_role(uuid, text[], uuid);

create or replace function private.is_workspace_member(target_workspace uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.workspace_members wm
    where wm.workspace_id = target_workspace
      and wm.user_id = (select auth.uid())
  );
$$;

create or replace function private.has_workspace_role(target_workspace uuid, allowed_roles text[])
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.workspace_members wm
    where wm.workspace_id = target_workspace
      and wm.user_id = (select auth.uid())
      and wm.role = any(allowed_roles)
  );
$$;

revoke all on function private.is_workspace_member(uuid) from public, anon;
revoke all on function private.has_workspace_role(uuid, text[]) from public, anon;
grant execute on function private.is_workspace_member(uuid) to authenticated, service_role;
grant execute on function private.has_workspace_role(uuid, text[]) to authenticated, service_role;

drop policy if exists workspace_members_can_read_workspaces on public.workspaces;
create policy workspace_members_can_read_workspaces
  on public.workspaces for select to authenticated
  using ((select private.is_workspace_member(id)));

drop policy if exists workspace_members_can_read_members on public.workspace_members;
create policy workspace_members_can_read_members
  on public.workspace_members for select to authenticated
  using ((select private.is_workspace_member(workspace_id)));

drop policy if exists workspace_admins_can_read_invitations on public.workspace_invitations;
create policy workspace_admins_can_read_invitations
  on public.workspace_invitations for select to authenticated
  using (
    invited_by = (select auth.uid())
    or (select private.has_workspace_role(workspace_id, array['Owner', 'Admin']))
  );

drop policy if exists workspace_members_can_access_posts on public.scheduled_posts;
create policy workspace_members_can_access_posts
  on public.scheduled_posts for all to authenticated
  using ((select private.is_workspace_member(workspace_id)))
  with check ((select private.is_workspace_member(workspace_id)));

drop policy if exists workspace_members_manage_tags on public.tags;
create policy workspace_members_manage_tags
  on public.tags for all to authenticated
  using ((select private.is_workspace_member(workspace_id)))
  with check ((select private.is_workspace_member(workspace_id)));

drop policy if exists workspace_members_manage_groups on public.groups;
create policy workspace_members_manage_groups
  on public.groups for all to authenticated
  using ((select private.is_workspace_member(workspace_id)))
  with check ((select private.is_workspace_member(workspace_id)));

drop policy if exists workspace_members_manage_saved_replies on public.saved_replies;
create policy workspace_members_manage_saved_replies
  on public.saved_replies for all to authenticated
  using ((select private.is_workspace_member(workspace_id)))
  with check ((select private.is_workspace_member(workspace_id)));

drop policy if exists workspace_members_manage_ideas on public.workspace_ideas;
create policy workspace_members_manage_ideas
  on public.workspace_ideas for all to authenticated
  using ((select private.is_workspace_member(workspace_id)))
  with check ((select private.is_workspace_member(workspace_id)));

commit;
