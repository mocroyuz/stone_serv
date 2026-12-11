begin;

create index if not exists social_oauth_states_user_id_idx
  on public.social_oauth_states (user_id);

create index if not exists workspace_ideas_created_by_idx
  on public.workspace_ideas (created_by);

create index if not exists workspace_invitations_invited_by_idx
  on public.workspace_invitations (invited_by);

create index if not exists workspace_members_invited_by_idx
  on public.workspace_members (invited_by);

commit;
