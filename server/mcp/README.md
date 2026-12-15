# Stone MCP

Stone exposes a remote Model Context Protocol (MCP) server so compatible AI clients can securely read and manage workspace content.

## Production endpoint

- MCP URL: `https://stone-mcp.onrender.com/mcp`
- Health: `https://stone-mcp.onrender.com/health`
- Transport: Streamable HTTP
- Authentication: Supabase user access token in the `Authorization: Bearer <token>` header
- Backend: `https://stone-serv.onrender.com`

The MCP service is separate from the main Stone API service. It must not replace or share the API service's start command.

## Available tools

### Workspaces and connected accounts

- `stone_list_workspaces` — list workspaces visible to the authenticated user, including their role.
- `stone_connected_channels` — list connected social profiles in one explicitly selected workspace. Returns public profile metadata only.
- `stone_list_workspace_members` — list member IDs and roles without exposing private contact details.
- `stone_list_tags` — list tags in one workspace.
- `stone_list_groups` — list content-board groups in one workspace.

### Posts and calendar

- `stone_list_posts` — list posts in one explicitly selected workspace, optionally filtered by status.
- `stone_get_calendar` — retrieve scheduled posts between two ISO 8601 dates.
- `stone_create_post` — create a draft or schedule a post for later. It never publishes immediately.
- `stone_edit_post` — edit the title or text of an unpublished post.
- `stone_reschedule_post` — move a post to a future date.
- `stone_delete_post` — permanently delete a post.
- `stone_workspace_summary` — summarize recent post statuses, upcoming work and pending approvals. This is not engagement analytics.

### Collaboration and approvals

- `stone_get_post_collaboration` — read a post's approval state, assignment, comments and activity.
- `stone_request_post_approval` — submit a post for team approval.
- `stone_approve_post` — cast the authenticated member's approval vote.
- `stone_request_post_changes` — request changes (Owner/Admin only).
- `stone_assign_post` — assign a post to a workspace member.
- `stone_add_post_comment` — comment on a post.
- `stone_get_unread_post_badges` — list unread channel activity.
- `stone_mark_post_badges_read` — mark activity as read.

### Content ideas

- `stone_list_ideas` — list ideas in one workspace.
- `stone_create_idea` — create an idea.
- `stone_edit_idea` — update an idea.
- `stone_delete_idea` — delete an idea.

## Workspace scoping and permissions

Every workspace tool requires the explicit `workspace_id` returned by `stone_list_workspaces`. There is no implicit fallback to the Personal Workspace. The MCP server forwards the authenticated user's token and workspace selection to Stone's API; Stone's backend remains authoritative for membership, roles, approval rules and write permissions.

- Read operations are limited to data the authenticated user can access.
- Content creation, editing, scheduling, assignments and comments require the backend's workspace role checks.
- Approval actions use Stone's existing team approval workflow.
- Published or currently publishing posts cannot be edited or rescheduled.
- Immediate publishing is deliberately not exposed as an MCP tool. Creating a post through MCP can only save a draft or schedule it for later.
- Permanent deletion and approval-related actions should only be called after the user clearly requests that action.

## Not exposed yet

The current backend does not provide a complete engagement analytics API for MCP. Tools must not invent reach, impressions, clicks or follower-growth metrics. AI clients can still generate captions, hashtags, rewrites and strategy suggestions natively using the content and context returned by Stone.

## Connect an AI client

Configure a remote MCP server using:

- URL: `https://stone-mcp.onrender.com/mcp`
- Transport: Streamable HTTP
- Authentication: OAuth through the Stone Supabase Auth authorization server

Supabase Auth handles OAuth discovery, dynamic client registration (when enabled in the Supabase OAuth Server settings), and the authorization-code flow with PKCE. The MCP service validates the resulting Supabase user access token on every request. The MCP service does not run a separate OAuth authorization server or maintain its own client registrations.

For ChatGPT, add the remote MCP server using the URL above and complete the Stone authorization flow when prompted. Keep dynamic client registration enabled in Supabase if the client uses it. Do not substitute the Supabase service-role key for a user token.

Never paste access tokens into public prompts, source code, Git commits, or shared documents. OAuth credentials and tokens should remain in the AI client's secure connection flow.

## Deploy on Render

The production service is already configured as a separate Render Web Service:

- Repository: `https://github.com/mocroyuz/stone_serv`
- Branch: `main`
- Root directory: repository root
- Build command: `npm install`
- Start command: `node mcp/server.js`
- Region: Frankfurt
- Required environment variables: `SUPABASE_URL`, `SUPABASE_ANON_KEY`
- Optional: `MCP_BASE_URL`, `STONE_API_URL`, `MCP_PORT`

The repository-root `mcp/server.js` entrypoint imports the maintained implementation from `server/mcp/server.js`. Render assigns `PORT` automatically.

## Security

- Every MCP request requires a valid Supabase user access token.
- Read queries run with the user's JWT and rely on Supabase RLS.
- Mutations go through authenticated Stone API endpoints and preserve backend role checks, approval rules, activity logs and notifications.
- Channel metadata is fetched through Stone's authenticated workspace endpoint and returns no OAuth credentials.
- Responses remove fields whose names indicate tokens, secrets, passwords, credentials, API keys, authorization headers, cookies, or sessions.
- The HTTP endpoint enforces a request body limit and a basic per-IP rate limit.
