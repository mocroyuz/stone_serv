-- Stone multi-workspace foundation.
-- Existing users and social credentials are kept in their personal workspace.
begin;

create table if not exists public.workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  kind text not null check (kind in ('personal', 'shared')),
  owner_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint workspaces_name_length check (char_length(btrim(name)) between 1 and 80)
);

create unique index if not exists workspaces_one_personal_per_owner_idx
  on public.workspaces(owner_id) where kind = 'personal';
create index if not exists workspaces_owner_id_idx
  on public.workspaces(owner_id);

create table if not exists public.workspace_members (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('Owner', 'Admin', 'Editor', 'Viewer')),
  invited_by uuid references auth.users(id) on delete set null,
  joined_at timestamptz not null default now(),
  primary key (workspace_id, user_id)
);
create index if not exists workspace_members_user_id_idx
  on public.workspace_members(user_id, workspace_id);

create table if not exists public.workspace_invitations (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  email text,
  role text not null default 'Editor' check (role in ('Admin', 'Editor', 'Viewer')),
  token_hash text not null unique,
  invited_by uuid not null references auth.users(id) on delete cascade,
  expires_at timestamptz not null,
  accepted_at timestamptz,
  created_at timestamptz not null default now(),
  constraint workspace_invitation_email_normalized
    check (email is null or email = lower(btrim(email)))
);
create index if not exists workspace_invitations_workspace_idx
  on public.workspace_invitations(workspace_id, created_at desc);
create index if not exists workspace_invitations_expiry_idx
  on public.workspace_invitations(expires_at)
  where accepted_at is null;

-- Create a personal workspace for every existing account before changing
-- ownership of any existing social credential.
insert into public.workspaces (name, kind, owner_id)
select
  coalesce(
    nullif(btrim(concat_ws(' ', u.raw_user_meta_data->>'first_name', u.raw_user_meta_data->>'last_name')), ''),
    nullif(split_part(u.email, '@', 1), ''),
    'Personal workspace'
  ),
  'personal',
  u.id
from auth.users u
on conflict (owner_id) where kind = 'personal' do nothing;

insert into public.workspace_members (workspace_id, user_id, role)
select w.id, w.owner_id, 'Owner'
from public.workspaces w
where w.kind = 'personal'
on conflict (workspace_id, user_id) do nothing;

-- Social credentials already connected by a user remain in that user's
-- personal workspace. New connections must explicitly carry a workspace_id.
alter table public.social_accounts
  add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade;

update public.social_accounts sa
set workspace_id = w.id
from public.workspaces w
where w.owner_id = sa.user_id
  and w.kind = 'personal'
  and sa.workspace_id is null;

alter table public.social_accounts
  alter column workspace_id set not null;

alter table public.social_accounts
  drop constraint if exists social_accounts_pkey;
alter table public.social_accounts
  add constraint social_accounts_pkey primary key (workspace_id, provider);
create index if not exists social_accounts_user_id_idx
  on public.social_accounts(user_id);

alter table public.social_oauth_states
  add column if not exists workspace_id uuid references public.workspaces(id) on delete cascade;

update public.social_oauth_states s
set workspace_id = w.id
from public.workspaces w
where w.owner_id = s.user_id
  and w.kind = 'personal'
  and s.workspace_id is null;

alter table public.social_oauth_states
  alter column workspace_id set not null;

create index if not exists social_oauth_states_workspace_idx
  on public.social_oauth_states(workspace_id);

-- Workspace records are accessed through the authenticated backend. The
-- service role performs writes after checking membership and role server-side.
alter table public.workspaces enable row level security;
alter table public.workspace_members enable row level security;
alter table public.workspace_invitations enable row level security;

drop policy if exists workspace_members_can_read_workspaces on public.workspaces;
create policy workspace_members_can_read_workspaces
  on public.workspaces for select to authenticated
  using (
    exists (
      select 1 from public.workspace_members wm
      where wm.workspace_id = workspaces.id
        and wm.user_id = (select auth.uid())
    )
  );

drop policy if exists workspace_members_can_read_members on public.workspace_members;
create policy workspace_members_can_read_members
  on public.workspace_members for select to authenticated
  using (
    exists (
      select 1 from public.workspace_members own
      where own.workspace_id = workspace_members.workspace_id
        and own.user_id = (select auth.uid())
    )
  );

drop policy if exists workspace_admins_can_read_invitations on public.workspace_invitations;
create policy workspace_admins_can_read_invitations
  on public.workspace_invitations for select to authenticated
  using (
    invited_by = (select auth.uid())
    or exists (
      select 1 from public.workspace_members wm
      where wm.workspace_id = workspace_invitations.workspace_id
        and wm.user_id = (select auth.uid())
        and wm.role in ('Owner', 'Admin')
    )
  );

revoke all on public.workspaces, public.workspace_members, public.workspace_invitations
  from anon, authenticated;
grant select on public.workspaces, public.workspace_members, public.workspace_invitations
  to authenticated;
grant all on public.workspaces, public.workspace_members, public.workspace_invitations
  to service_role;

grant all on public.social_accounts, public.social_oauth_states to service_role;
notify pgrst, 'reload schema';
commit;
