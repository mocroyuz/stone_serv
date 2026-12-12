-- Allow each account to own more than one shared workspace.
begin;

drop index if exists public.workspaces_one_shared_per_owner_idx;

commit;
