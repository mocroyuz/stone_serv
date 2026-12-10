-- Ensure accounts created after deployment receive a personal workspace.
begin;

create unique index if not exists workspaces_one_shared_per_owner_idx
  on public.workspaces(owner_id) where kind = 'shared';

create or replace function public.create_personal_workspace_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  workspace_id uuid;
  workspace_name text;
begin
  workspace_name := coalesce(
    nullif(btrim(concat_ws(' ', new.raw_user_meta_data->>'first_name', new.raw_user_meta_data->>'last_name')), ''),
    nullif(split_part(new.email, '@', 1), ''),
    'Personal workspace'
  );

  insert into public.workspaces (name, kind, owner_id)
  values (workspace_name, 'personal', new.id)
  on conflict (owner_id) where kind = 'personal' do nothing;

  select id into workspace_id
  from public.workspaces
  where owner_id = new.id and kind = 'personal'
  limit 1;

  insert into public.workspace_members (workspace_id, user_id, role)
  values (workspace_id, new.id, 'Owner')
  on conflict (workspace_id, user_id) do nothing;

  return new;
end;
$$;

revoke all on function public.create_personal_workspace_for_new_user() from public, anon, authenticated, service_role;

drop trigger if exists stone_create_personal_workspace on auth.users;
create trigger stone_create_personal_workspace
  after insert on auth.users
  for each row execute function public.create_personal_workspace_for_new_user();

commit;
