begin;

-- Approval is mandatory for every collaborative workspace and is no longer
-- a workspace-level option.
alter table public.workspaces
  alter column require_post_approval set default true;

update public.workspaces
set require_post_approval = true
where kind = 'shared'
  and require_post_approval is distinct from true;

alter table public.workspaces
  drop constraint if exists workspaces_shared_post_approval_required;

alter table public.workspaces
  add constraint workspaces_shared_post_approval_required
  check (kind <> 'shared' or require_post_approval is true);

-- Queue existing, not-yet-published Editor posts so they cannot bypass the
-- now-mandatory approval rule after deployment.
update public.scheduled_posts p
set approval_status = 'pending',
    approval_requested_at = coalesce(p.approval_requested_at, now()),
    approved_by = null,
    approved_at = null
where p.approval_status = 'not_required'
  and p.status in ('scheduled', 'external', 'publishing')
  and exists (
    select 1
    from public.workspace_members m
    where m.workspace_id = p.workspace_id
      and m.user_id = coalesce(p.created_by, p.user_id)
      and m.role = 'Editor'
  );

commit;
