# Stone MCP (read-only service)

This MCP service is an independently deployable read-only companion service. It authenticates each request with a Supabase user access token and scopes data to the validated user ID.

## Start
- Install dependencies from this directory's parent: `npm install`
- Set `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `STONE_API_URL` (public URL of the Stone API) and `MCP_PORT` (optional; default 3001)
- Start: `node mcp/server.js`
- Test: `npm test`

## Endpoints
- `GET /health`
- `GET /.well-known/oauth-protected-resource` (and `/mcp` suffix)
- `POST /mcp` (Streamable HTTP, bearer token required)

## Tools (all read-only)
- `stone_list_workspaces`: personal and shared workspaces, with the user's role
- `stone_list_posts`: posts of a workspace (status and date filters)
- `stone_connected_channels`: connected social accounts (needs `STONE_API_URL`)
- `stone_list_ideas`: content ideas (needs `STONE_API_URL`)

Scheduling, edits, deletion and publishing are intentionally not exposed yet.

## Connecting from Claude (OAuth)
Claude custom connectors sign in with OAuth. This server already publishes the resource metadata; two things are still needed:
1. Enable the OAuth 2.1 server (and dynamic client registration) in the Supabase dashboard, under Authentication > OAuth Server.
2. Add a consent page to the Stone web app and set its path in the same Supabase settings.

Guide: https://supabase.com/docs/guides/auth/oauth-server/mcp-authentication

## Render deployment (separate service)
Do not change the existing `stone_serv` service: it runs the Stone API on the same root directory and cannot run both processes as one service.

Create a **new Render Web Service** from this repository:
- Branch: `main`
- Root directory: `server`
- Runtime: Node
- Build command: `npm install`
- Start command: `node mcp/server.js`
- Region: Frankfurt (recommended for the existing backend)

Required environment variables (copy from the existing Stone backend environment in Render; never paste secrets into GitHub):
- `SUPABASE_URL`
- `SUPABASE_ANON_KEY`
- `STONE_API_URL`

Render assigns the port; this service reads `MCP_PORT` if set, otherwise 3001. Configure the service's start command as above. After deployment, check `/health` and configure the MCP client to use `/mcp`.

## Security notes
- Requests need a valid Supabase access token; database reads run with that token, so Row Level Security applies.
- Channels and ideas go through the Stone API, which enforces workspace roles and two-factor verification.
- Channel tools return account names only, never credentials.
- Before public release: add rate limiting and audit logging.
