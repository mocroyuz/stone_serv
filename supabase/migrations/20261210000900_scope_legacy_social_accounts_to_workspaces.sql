-- Every legacy provider credential table becomes workspace-owned.
-- Existing credentials are assigned to their owner's personal workspace.
begin;

do $$
declare
  table_name text;
  policy_row record;
  account_tables text[] := array[
    'tiktok_accounts',
    'pinterest_accounts',
    'youtube_accounts',
    'google_drive_accounts',
    'google_photos_accounts',
    'canva_accounts',
    'dropbox_accounts',
    'instagram_accounts',
    'threads_accounts'
  ];
begin
  foreach table_name in array account_tables loop
    execute format(
      'alter table public.%I add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade',
      table_name
    );
    execute format(
      'update public.%I account set workspace_id = workspace.id from public.workspaces workspace where workspace.owner_id = account.user_id and workspace.kind = ''personal'' and account.workspace_id is null',
      table_name
    );
    execute format('alter table public.%I alter column workspace_id set not null', table_name);
    execute format('alter table public.%I drop constraint if exists %I', table_name, table_name || '_pkey');
    execute format(
      'alter table public.%I add constraint %I primary key (workspace_id)',
      table_name,
      table_name || '_pkey'
    );
    execute format(
      'create index if not exists %I on public.%I (user_id)',
      table_name || '_user_id_idx',
      table_name
    );

    for policy_row in
      select policyname
      from pg_policies
      where schemaname = 'public' and tablename = table_name
    loop
      execute format('drop policy %I on public.%I', policy_row.policyname, table_name);
    end loop;

    execute format(
      'create policy %I on public.%I for all to authenticated using ((select private.is_workspace_member(workspace_id))) with check ((select private.is_workspace_member(workspace_id)))',
      table_name || '_workspace_members_all',
      table_name
    );
  end loop;
end;
$$;

notify pgrst, 'reload schema';
commit;
