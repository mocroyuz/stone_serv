-- Preserve the invited email list for pending-member placeholders independently
-- from the access policy (public link vs email-restricted link).
begin;
alter table public.workspace_invitations
  add column if not exists invitee_emails text[] not null default '{}';
commit;
