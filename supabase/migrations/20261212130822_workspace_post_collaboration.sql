begin;

alter table public.workspaces
  add column if not exists require_post_approval boolean not null default false;

alter table public.scheduled_posts
  add column if not exists created_by uuid references auth.users(id) on delete set null,
  add column if not exists assigned_to uuid references auth.users(id) on delete set null,
  add column if not exists approval_status text not null default 'not_required',
  add column if not exists approval_requested_at timestamptz,
  add column if not exists approved_by uuid references auth.users(id) on delete set null,
  add column if not exists approved_at timestamptz;

update public.scheduled_posts
set created_by = user_id
where created_by is null;

alter table public.scheduled_posts
  drop constraint if exists scheduled_posts_approval_status_check;
alter table public.scheduled_posts
  add constraint scheduled_posts_approval_status_check
  check (approval_status in ('not_required', 'pending', 'approved', 'changes_requested'));

create index if not exists scheduled_posts_workspace_assignment_idx
  on public.scheduled_posts(workspace_id, assigned_to, scheduled_at);
create index if not exists scheduled_posts_workspace_approval_idx
  on public.scheduled_posts(workspace_id, approval_status, scheduled_at);

create table if not exists public.workspace_post_comments (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  post_id uuid not null references public.scheduled_posts(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete cascade,
  content text not null check (char_length(btrim(content)) between 1 and 2000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists workspace_post_comments_post_idx
  on public.workspace_post_comments(workspace_id, post_id, created_at);

create table if not exists public.workspace_activity (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  actor_id uuid references auth.users(id) on delete set null,
  action text not null,
  entity_type text not null,
  entity_id uuid,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists workspace_activity_recent_idx
  on public.workspace_activity(workspace_id, created_at desc);

create table if not exists public.workspace_notifications (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  recipient_id uuid not null references auth.users(id) on delete cascade,
  actor_id uuid references auth.users(id) on delete set null,
  notification_type text not null,
  entity_type text not null,
  entity_id uuid,
  message text not null,
  read_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists workspace_notifications_inbox_idx
  on public.workspace_notifications(workspace_id, recipient_id, created_at desc);
create index if not exists workspace_notifications_unread_idx
  on public.workspace_notifications(recipient_id, created_at desc)
  where read_at is null;

alter table public.workspace_post_comments enable row level security;
alter table public.workspace_activity enable row level security;
alter table public.workspace_notifications enable row level security;

drop policy if exists workspace_members_can_read_post_comments on public.workspace_post_comments;
create policy workspace_members_can_read_post_comments
  on public.workspace_post_comments for select to authenticated
  using ((select private.is_workspace_member(workspace_id)));

drop policy if exists workspace_members_can_read_activity on public.workspace_activity;
create policy workspace_members_can_read_activity
  on public.workspace_activity for select to authenticated
  using ((select private.is_workspace_member(workspace_id)));

drop policy if exists users_can_read_own_workspace_notifications on public.workspace_notifications;
create policy users_can_read_own_workspace_notifications
  on public.workspace_notifications for select to authenticated
  using (recipient_id = (select auth.uid()) and (select private.is_workspace_member(workspace_id)));

drop policy if exists users_can_mark_own_workspace_notifications_read on public.workspace_notifications;
create policy users_can_mark_own_workspace_notifications_read
  on public.workspace_notifications for update to authenticated
  using (recipient_id = (select auth.uid()) and (select private.is_workspace_member(workspace_id)))
  with check (recipient_id = (select auth.uid()) and (select private.is_workspace_member(workspace_id)));

revoke all on public.workspace_post_comments, public.workspace_activity, public.workspace_notifications from anon, authenticated;
grant select on public.workspace_post_comments, public.workspace_activity, public.workspace_notifications to authenticated;
grant all on public.workspace_post_comments, public.workspace_activity, public.workspace_notifications to service_role;
grant all on public.workspaces, public.scheduled_posts to service_role;

notify pgrst, 'reload schema';
commit;
