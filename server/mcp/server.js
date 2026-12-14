import http from "node:http";
import { createClient } from "@supabase/supabase-js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const PORT = Number(process.env.PORT || process.env.MCP_PORT || 3001);
const SUPABASE_URL = process.env.SUPABASE_URL?.replace(/\/$/, "");
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const STONE_API_URL = (process.env.STONE_API_URL || process.env.PUBLIC_API_URL || "").replace(/\/$/, "");
const MCP_BASE_URL = (process.env.MCP_BASE_URL || process.env.RENDER_EXTERNAL_URL || "https://stone-mcp.onrender.com").replace(/\/$/, "");
const AUTH_ISSUER = `${SUPABASE_URL}/auth/v1`;
const RESOURCE_METADATA_PATHS = ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"];
const RESOURCE_METADATA_URL = `${MCP_BASE_URL}${RESOURCE_METADATA_PATHS[1]}`;
const MAX_BODY_BYTES = 1_000_000;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  throw new Error("MCP requires SUPABASE_URL and SUPABASE_ANON_KEY");
}

const AUTH_OPTIONS = { auth: { persistSession: false, autoRefreshToken: false } };
const authClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, AUTH_OPTIONS);
const supabaseForToken = (token) =>
  createClient(SUPABASE_URL, SUPABASE_ANON_KEY, { ...AUTH_OPTIONS, global: { headers: { Authorization: `Bearer ${token}` } } });

function json(res, status, data, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
  res.end(JSON.stringify(data));
}

async function authenticate(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ") || header.length > 8192) return null;
  const token = header.slice(7).trim();
  if (!token) return null;
  const { data, error } = await authClient.auth.getUser(token);
  if (error || !data?.user?.id) return null;
  return { userId: data.user.id, token };
}

const SECRET_FIELD = /token|secret|password|credential|key|authorization|cookie|session/i;
function sanitize(value) {
  if (Array.isArray(value)) return value.map(sanitize);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).filter(([key]) => !SECRET_FIELD.test(key)).map(([key, item]) => [key, sanitize(item)])
  );
}

// Message destiné à l'assistant ; les autres erreurs restent dans les logs.
class ToolError extends Error {}

const result = (data) => ({ structuredContent: data, content: [{ type: "text", text: JSON.stringify(data) }] });

const safely = (handler) => async (args) => {
  try {
    return result(await handler(args));
  } catch (error) {
    if (!(error instanceof ToolError)) console.error("MCP tool failed:", error?.message || error);
    const text = error instanceof ToolError ? error.message : "Stone could not complete this request. Please try again.";
    return { isError: true, content: [{ type: "text", text }] };
  }
};

/** Appelle l'API Stone avec le jeton de l'utilisateur : elle applique rôles et 2FA. */
async function stoneApi(path, token, workspaceId) {
  if (!STONE_API_URL) throw new ToolError("This tool is not configured yet: STONE_API_URL is missing on the MCP server.");
  const response = await fetch(`${STONE_API_URL}${path}`, {
    headers: { Authorization: `Bearer ${token}`, "x-stone-workspace-id": workspaceId },
    signal: AbortSignal.timeout(20_000),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status < 500 && body.error) throw new ToolError(body.error);
    throw new Error(`Stone API ${path} returned ${response.status}`);
  }
  return body;
}

const workspaceIdInput = z.string().uuid().optional()
  .describe("Workspace id from stone_list_workspaces. Defaults to the personal workspace.");

function createMcp({ userId, token }) {
  const db = supabaseForToken(token);
  const server = new McpServer({ name: "Stone", version: "0.2.0" });
  const readOnly = { readOnlyHint: true, destructiveHint: false, openWorldHint: false };

  async function listWorkspaces() {
    const { data: memberships, error } = await db.from("workspace_members").select("workspace_id,role").eq("user_id", userId);
    if (error) throw error;
    if (!memberships.length) return [];
    const { data: workspaces, error: workspaceError } = await db.from("workspaces")
      .select("id,name,kind,owner_id").in("id", memberships.map((item) => item.workspace_id));
    if (workspaceError) throw workspaceError;
    const roles = new Map(memberships.map((item) => [item.workspace_id, item.role]));
    return workspaces.map((item) => ({ ...item, role: roles.get(item.id) }));
  }

  async function resolveWorkspace(requestedId) {
    const workspaces = await listWorkspaces();
    const found = workspaces.find((item) =>
      requestedId ? item.id === requestedId : item.kind === "personal" && item.owner_id === userId);
    if (!found) throw new ToolError(requestedId ? "You are not a member of this workspace." : "No personal workspace was found.");
    return found.id;
  }

  server.registerTool("stone_list_workspaces", {
    title: "List workspaces",
    description: "List the Stone workspaces (personal and shared) the user belongs to, with their role in each.",
    inputSchema: {},
    annotations: readOnly,
  }, safely(async () => ({
    workspaces: (await listWorkspaces()).map(({ id, name, kind, role }) => ({ id, name, kind, role })),
  })));

  server.registerTool("stone_list_posts", {
    title: "List posts",
    description: "List the posts of a Stone workspace, newest first. Can filter by status and by scheduled date.",
    inputSchema: {
      workspace_id: workspaceIdInput,
      status: z.enum(["draft", "scheduled", "external", "publishing", "published", "failed"]).optional(),
      from: z.string().datetime({ offset: true }).optional().describe("Only posts scheduled at or after this ISO date."),
      to: z.string().datetime({ offset: true }).optional().describe("Only posts scheduled before this ISO date."),
      limit: z.number().int().min(1).max(100).default(25),
    },
    annotations: readOnly,
  }, safely(async ({ workspace_id, status, from, to, limit }) => {
    const workspaceId = await resolveWorkspace(workspace_id);
    let query = db.from("scheduled_posts").select("*").eq("workspace_id", workspaceId);
    if (status) query = query.eq("status", status);
    if (from) query = query.gte("scheduled_at", from);
    if (to) query = query.lt("scheduled_at", to);
    const { data, error } = await query.order("created_at", { ascending: false }).limit(limit);
    if (error) throw error;
    return { workspace_id: workspaceId, posts: sanitize(data || []) };
  }));

  server.registerTool("stone_connected_channels", {
    title: "List connected channels",
    description: "List the social channels connected to a Stone workspace. Never returns access tokens.",
    inputSchema: { workspace_id: workspaceIdInput },
    annotations: readOnly,
  }, safely(async ({ workspace_id }) => {
    const workspaceId = await resolveWorkspace(workspace_id);
    const body = await stoneApi(`/api/workspaces/channels?workspace_id=${encodeURIComponent(workspaceId)}`, token, workspaceId);
    return {
      workspace_id: workspaceId,
      channels: (body.channels || []).map(({ key, handle }) => ({ platform: key, account_name: handle })),
    };
  }));

  server.registerTool("stone_list_ideas", {
    title: "List ideas",
    description: "List the content ideas saved in a Stone workspace.",
    inputSchema: { workspace_id: workspaceIdInput, limit: z.number().int().min(1).max(100).default(25) },
    annotations: readOnly,
  }, safely(async ({ workspace_id, limit }) => {
    const workspaceId = await resolveWorkspace(workspace_id);
    const body = await stoneApi("/api/ideas", token, workspaceId);
    return { workspace_id: workspaceId, ideas: sanitize((body.ideas || []).slice(0, limit)) };
  }));

  return server;
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function handle(req, res) {
  const { pathname } = new URL(req.url, "http://localhost");
  if (req.method === "GET" && pathname === "/health") return json(res, 200, { status: "ok", service: "stone-mcp" });
  if (req.method === "GET" && RESOURCE_METADATA_PATHS.includes(pathname)) {
    return json(res, 200, {
      resource: `${MCP_BASE_URL}/mcp`,
      authorization_servers: [AUTH_ISSUER],
      scopes_supported: ["openid", "email"],
      resource_documentation: "https://stone-prod.vercel.app",
    });
  }
  if (pathname !== "/mcp") return json(res, 404, { error: "Not found" });

  const auth = await authenticate(req);
  if (!auth) {
    return json(res, 401, { error: "Bearer token required or invalid" },
      { "WWW-Authenticate": `Bearer resource_metadata="${RESOURCE_METADATA_URL}"` });
  }
  if (req.method !== "POST") return json(res, 405, { error: "Method not allowed" }, { Allow: "POST" });

  const body = await readBody(req);
  if (body === null) return json(res, 413, { error: "Request too large" });
  let parsed;
  try {
    parsed = JSON.parse(body);
  } catch {
    return json(res, 400, { error: "Invalid JSON" });
  }
  // Sans état : un serveur et un transport par requête.
  const server = createMcp(auth);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => { void transport.close(); void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, parsed);
}

http.createServer((req, res) => {
  handle(req, res).catch((error) => {
    console.error("MCP request failed:", error?.message || error);
    if (!res.headersSent) json(res, 500, { error: "MCP request failed" });
  });
}).listen(PORT, "0.0.0.0", () => {
  console.log("Stone MCP server listening on", PORT);
  if (!STONE_API_URL) console.warn("STONE_API_URL is not set: channel and idea tools are unavailable.");
});
