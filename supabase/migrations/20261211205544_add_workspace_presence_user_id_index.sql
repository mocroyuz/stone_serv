begin;

create index if not exists workspace_presence_user_id_idx
  on public.workspace_presence (user_id);

commit;
