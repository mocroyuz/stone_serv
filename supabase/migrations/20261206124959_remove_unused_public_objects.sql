-- Remove objects that were confirmed empty and unused by Stone's current application.
-- Notifications are currently held in the client state; follower snapshots have no
-- read/write pipeline; email MFA is not implemented (Stone uses Supabase Auth MFA).
begin;

drop function if exists public.unread_counts(uuid);

drop table if exists public.notifications;
drop table if exists public.follower_snapshots;
drop table if exists public.mfa_email_codes;
drop table if exists public.mfa_email_settings;

-- These single-column indexes are covered by existing indexes beginning with user_id.
drop index if exists public.groups_user_id_idx;
drop index if exists public.tags_user_id_idx;

-- OAuth state rows are fetched by state_hash (primary key) and expiry is checked
-- after retrieval, so no current query uses this standalone expiry index.
drop index if exists public.social_oauth_states_expiry_idx;

commit;
