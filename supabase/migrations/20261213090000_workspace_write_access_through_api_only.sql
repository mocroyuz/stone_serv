-- Les rôles (Owner/Admin/Editor/Viewer) et la validation des posts sont
-- appliqués par l'API Stone (service_role). Les politiques "for all" ne
-- vérifiaient que l'appartenance : via la Data API, un Viewer pouvait écrire,
-- et un Editor pouvait approuver son propre post.
-- La Data API devient en lecture seule, pour les membres uniquement.
begin;

revoke insert, update, delete, truncate on
  public.scheduled_posts, public.tags, public.groups,
  public.saved_replies, public.workspace_ideas
from anon, authenticated;

drop policy if exists workspace_members_can_access_posts on public.scheduled_posts;
drop policy if exists workspace_members_manage_tags on public.tags;
drop policy if exists workspace_members_manage_groups on public.groups;
drop policy if exists workspace_members_manage_saved_replies on public.saved_replies;
drop policy if exists workspace_members_manage_ideas on public.workspace_ideas;

-- Anciennes politiques "par auteur" : elles laissaient un membre retiré lire
-- les éléments qu'il avait créés dans l'équipe.
drop policy if exists groups_owner_all on public.groups;
drop policy if exists saved_replies_owner_all on public.saved_replies;
drop policy if exists "Users can view own tags" on public.tags;
drop policy if exists "Users can insert own tags" on public.tags;
drop policy if exists "Users can update own tags" on public.tags;
drop policy if exists "Users can delete own tags" on public.tags;
drop policy if exists "own posts" on public.scheduled_posts;

drop policy if exists workspace_members_can_read_posts on public.scheduled_posts;
create policy workspace_members_can_read_posts on public.scheduled_posts
  for select to authenticated using ((select private.is_workspace_member(workspace_id)));
drop policy if exists workspace_members_can_read_tags on public.tags;
create policy workspace_members_can_read_tags on public.tags
  for select to authenticated using ((select private.is_workspace_member(workspace_id)));
drop policy if exists workspace_members_can_read_groups on public.groups;
create policy workspace_members_can_read_groups on public.groups
  for select to authenticated using ((select private.is_workspace_member(workspace_id)));
drop policy if exists workspace_members_can_read_saved_replies on public.saved_replies;
create policy workspace_members_can_read_saved_replies on public.saved_replies
  for select to authenticated using ((select private.is_workspace_member(workspace_id)));
drop policy if exists workspace_members_can_read_ideas on public.workspace_ideas;
create policy workspace_members_can_read_ideas on public.workspace_ideas
  for select to authenticated using ((select private.is_workspace_member(workspace_id)));

grant select, insert, update, delete on
  public.scheduled_posts, public.tags, public.groups,
  public.saved_replies, public.workspace_ideas
to service_role;

notify pgrst, 'reload schema';
commit;
