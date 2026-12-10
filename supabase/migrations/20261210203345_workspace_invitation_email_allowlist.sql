-- Store the email allow-list on a single invitation token so the modal can
-- expose one shareable URL without silently dropping all but the first invite.
begin;
alter table public.workspace_invitations
  add column if not exists allowed_emails text[] not null default '{}';
commit;
