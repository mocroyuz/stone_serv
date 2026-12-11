-- Store an image independently for each shared workspace.
alter table public.workspaces
  add column if not exists avatar_url text;
