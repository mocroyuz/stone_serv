-- Signup must never fail with "Database error saving new user".
-- Harden the personal-workspace trigger: clamp the name to the 80-char check,
-- and never abort the auth.users insert (the backend self-heals a missing workspace).
begin;

create or replace function public.create_personal_workspace_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_workspace_id uuid;
  v_name text;
begin
  begin
    v_name := left(coalesce(
      nullif(btrim(concat_ws(' ', new.raw_user_meta_data->>'first_name', new.raw_user_meta_data->>'last_name')), ''),
      nullif(split_part(coalesce(new.email, ''), '@', 1), ''),
      'Personal workspace'
    ), 80);

    insert into public.workspaces (name, kind, owner_id)
    values (v_name, 'personal', new.id)
    on conflict (owner_id) where kind = 'personal' do nothing;

    select id into v_workspace_id
    from public.workspaces
    where owner_id = new.id and kind = 'personal'
    limit 1;

    if v_workspace_id is not null then
      insert into public.workspace_members (workspace_id, user_id, role)
      values (v_workspace_id, new.id, 'Owner')
      on conflict (workspace_id, user_id) do nothing;
    end if;
  exception when others then
    raise warning 'create_personal_workspace_for_new_user failed for %: % (%)', new.id, sqlerrm, sqlstate;
  end;
  return new;
end;
$$;

revoke all on function public.create_personal_workspace_for_new_user() from public, anon, authenticated;

commit;
