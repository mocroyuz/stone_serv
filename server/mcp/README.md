# Stone MCP

Stone exposes a remote Model Context Protocol (MCP) server so compatible AI clients can securely read workspace data.

## Production endpoint

- MCP URL: `https://stone-mcp.onrender.com/mcp`
- Health: `https://stone-mcp.onrender.com/health`
- Transport: Streamable HTTP
- Authentication: Supabase user access token in the `Authorization: Bearer <token>` header
- Backend: `https://stone-serv.onrender.com`

The MCP service is separate from the main Stone API service. It must not replace or share the API service's start command.

## Available tools

1. `stone_list_workspaces` — list workspaces visible to the authenticated user.
2. `stone_list_posts` — list posts in one explicitly selected workspace, optionally filtered by status.
3. `stone_connected_channels` — list connected social profiles in one explicitly selected workspace. Uses Stone's authenticated workspace API and returns public profile metadata only.
4. `stone_list_ideas` — list content ideas in one workspace.
5. `stone_list_tags` — list tags in one workspace.

Workspace-scoped tools require the `workspace_id` returned by `stone_list_workspaces`. There is no fallback to the user's Personal Workspace. Supabase RLS and Stone's backend membership checks enforce workspace access.

## Connect an AI client

Configure a remote MCP server using:

- URL: `https://stone-mcp.onrender.com/mcp`
- Transport: Streamable HTTP
- Authorization: Bearer token using the signed-in Stone user's Supabase access token

Never use the Supabase service-role key as an AI client credential. Do not paste access tokens into public prompts, source code, Git commits, or shared documents. Use the AI client's secure credential/header configuration.

Some AI clients require OAuth authorization rather than a manually supplied Bearer token. Those clients need a dedicated OAuth authorization flow before they can connect; the current service accepts user Bearer tokens and does not implement dynamic OAuth client registration.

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
- Post, idea, tag, and workspace queries run with the user's JWT and rely on Supabase RLS.
- Channel metadata is fetched through Stone's authenticated workspace endpoint, which validates membership and returns no OAuth credentials.
- Responses remove fields whose names indicate tokens, secrets, passwords, credentials, API keys, authorization headers, cookies, or sessions.
- The HTTP endpoint enforces a request body limit and a basic per-IP rate limit.
- The current MCP surface is read-only. It cannot create, edit, schedule, delete, or publish posts.
