import http from "node:http";
import { createClient } from "@supabase/supabase-js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const PORT = Number(process.env.PORT || process.env.MCP_PORT || 3001);
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const MCP_BASE_URL = (process.env.MCP_BASE_URL || "https://stone-mcp.onrender.com").replace(/\/$/, "");
const STONE_API_URL = (process.env.STONE_API_URL || "https://stone-serv.onrender.com").replace(/\/$/, "");
const AUTH_ISSUER = `${SUPABASE_URL?.replace(/\/$/, "")}/auth/v1`;
const RESOURCE_METADATA_URL = `${MCP_BASE_URL}/.well-known/oauth-protected-resource`;
const MAX_BODY_BYTES = 1_000_000;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 120;
const requestCounts = new Map();

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  throw new Error("MCP requires SUPABASE_URL and SUPABASE_ANON_KEY");
}

function supabaseForToken(token) {
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { headers: { Authorization: `Bearer ${token}` } },
  });
}

const authClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

const ACCOUNT_TABLES = [
  "instagram_accounts",
  "tiktok_accounts",
  "youtube_accounts",
  "pinterest_accounts",
  "threads_accounts",
  "canva_accounts",
  "dropbox_accounts",
  "google_drive_accounts",
  "google_photos_accounts",
];

function json(res, status, data, headers = {}) {
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...headers,
  });
  res.end(JSON.stringify(data));
}

function rateLimit(req, res) {
  const now = Date.now();
  const ip = req.socket.remoteAddress || "unknown";
  const current = requestCounts.get(ip);
  if (!current || now - current.startedAt >= RATE_WINDOW_MS) {
    requestCounts.set(ip, { startedAt: now, count: 1 });
    return false;
  }
  current.count += 1;
  if (current.count <= RATE_MAX_REQUESTS) return false;
  json(res, 429, { error: "Too many requests. Please retry shortly." }, {
    "retry-after": String(Math.max(1, Math.ceil((RATE_WINDOW_MS - (now - current.startedAt)) / 1000))),
  });
  return true;
}

async function authenticate(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ") || header.length > 8192) return null;
  const token = header.slice(7).trim();
  if (!token) return null;
  const { data, error } = await authClient.auth.getUser(token);
  if (error || !data?.user?.id) return null;
  return { user: data.user, token };
}

const SECRET_FIELD = /token|secret|password|credential|api.?key|authorization|cookie|session/i;
function sanitize(value) {
  if (Array.isArray(value)) return value.map(sanitize);
  if (!value || typeof value !== "object") return value;
  const out = {};
  for (const [key, val] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) continue;
    out[key] = sanitize(val);
  }
  return out;
}

function toolError(message) {
  return { isError: true, content: [{ type: "text", text: message }] };
}

function createMcp(userId, token) {
  const db = supabaseForToken(token);
  const server = new McpServer({ name: "Stone", version: "1.0.0" });

  // Workspace discovery is always scoped by the caller's authenticated JWT.
  server.registerTool("stone_list_workspaces", {
    description: "List only Stone workspaces the authenticated user belongs to. Returns IDs needed by other workspace-scoped tools.",
    inputSchema: {},
  }, async () => {
    const { data, error } = await db
      .from("workspaces")
      .select("id,name,kind,owner_id,created_at")
      .order("created_at", { ascending: true })
      .limit(100);
    if (error) return toolError("Stone could not retrieve your workspaces. Check your account permissions and try again.");
    return {
      structuredContent: { workspaces: sanitize(data || []) },
      content: [{ type: "text", text: `Found ${(data || []).length} accessible workspace(s).` }],
    };
  });

  server.registerTool("stone_list_posts", {
    description: "List posts belonging to one explicitly selected Stone workspace. Workspace membership is enforced by Supabase RLS.",
    inputSchema: {
      workspace_id: z.string().uuid().describe("ID returned by stone_list_workspaces"),
      status: z.enum(["draft", "scheduled", "published", "failed"]).optional(),
      limit: z.number().int().min(1).max(100).default(25),
    },
  }, async ({ workspace_id, status, limit }) => {
    let query = db
      .from("scheduled_posts")
      .select("*")
      .eq("workspace_id", workspace_id)
      .order("created_at", { ascending: false })
      .limit(limit);
    if (status) query = query.eq("status", status);
    const { data, error } = await query;
    if (error) return toolError("Stone could not retrieve posts from that workspace. Verify workspace access and try again.");
    return {
      structuredContent: { workspace_id, posts: sanitize(data || []) },
      content: [{ type: "text", text: `Retrieved ${(data || []).length} post(s) from the selected workspace.` }],
    };
  });

  server.registerTool("stone_connected_channels", {
    description: "List social accounts connected to one explicitly selected Stone workspace, including supported legacy and social_accounts providers. Never returns access tokens or credentials.",
    inputSchema: {
      workspace_id: z.string().uuid().describe("ID returned by stone_list_workspaces"),
    },
  }, async ({ workspace_id }) => {
    // Use Stone's authenticated workspace endpoint. It checks membership and
    // returns only public profile metadata, including providers stored in
    // social_accounts, without exposing encrypted OAuth credentials.
    let response;
    try {
      response = await fetch(
        `${STONE_API_URL}/api/workspaces/channels?workspace_id=${encodeURIComponent(workspace_id)}`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: "application/json",
          },
          signal: AbortSignal.timeout(15_000),
        }
      );
    } catch {
      return toolError("Stone's API could not be reached. Please retry in a moment.");
    }
    const payload = await response.json().catch(() => null);
    if (!response.ok || !payload?.success || payload.workspace_id !== workspace_id) {
      return toolError(
        response.status === 403 || response.status === 404
          ? "You do not have access to that Stone workspace."
          : "Stone could not retrieve channels for that workspace. Verify access and try again."
      );
    }
    const channels = Array.isArray(payload.channels) ? payload.channels : [];
    return {
      structuredContent: { workspace_id, channels: sanitize(channels) },
      content: [{ type: "text", text: `Found ${channels.length} connected channel(s) in the selected workspace.` }],
    };
  });

  server.registerTool("stone_list_ideas", {
    description: "List content ideas saved in one Stone workspace.",
    inputSchema: {
      workspace_id: z.string().uuid().describe("ID returned by stone_list_workspaces"),
      limit: z.number().int().min(1).max(100).default(25),
    },
  }, async ({ workspace_id, limit }) => {
    const { data, error } = await db
      .from("workspace_ideas")
      .select("id,title,description,image_url,group_id,tag_ids,created_by,created_at,updated_at")
      .eq("workspace_id", workspace_id)
      .order("created_at", { ascending: false })
      .limit(limit);
    if (error) return toolError("Stone could not retrieve ideas from that workspace. Verify workspace access and try again.");
    return {
      structuredContent: { workspace_id, ideas: sanitize(data || []) },
      content: [{ type: "text", text: `Retrieved ${(data || []).length} content idea(s).` }],
    };
  });

  server.registerTool("stone_list_tags", {
    description: "List tags available in one Stone workspace.",
    inputSchema: {
      workspace_id: z.string().uuid().describe("ID returned by stone_list_workspaces"),
    },
  }, async ({ workspace_id }) => {
    const { data, error } = await db
      .from("tags")
      .select("id,name,color,created_at")
      .eq("workspace_id", workspace_id)
      .order("name", { ascending: true })
      .limit(200);
    if (error) return toolError("Stone could not retrieve tags from that workspace. Verify workspace access and try again.");
    return {
      structuredContent: { workspace_id, tags: sanitize(data || []) },
      content: [{ type: "text", text: `Retrieved ${(data || []).length} tag(s) from the selected workspace.` }],
    };
  });

  return server;
}

const httpServer = http.createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") {
    return json(res, 200, { status: "ok", service: "stone-mcp", version: "1.0.0" });
  }
  if (req.method === "GET" && req.url === "/.well-known/oauth-protected-resource") {
    return json(res, 200, {
      resource: `${MCP_BASE_URL}/mcp`,
      authorization_servers: [AUTH_ISSUER],
      scopes_supported: ["openid", "email"],
      resource_documentation: "https://stone-prod.vercel.app",
    });
  }
  if (req.method !== "POST" || req.url !== "/mcp") {
    return json(res, 404, { error: "Not found" });
  }
  if (rateLimit(req, res)) return;

  const auth = await authenticate(req);
  if (!auth) {
    return json(res, 401, { error: "Bearer token required or invalid" }, {
      "www-authenticate": `Bearer resource_metadata="${RESOURCE_METADATA_URL}"`,
    });
  }

  let body = "";
  let tooLarge = false;
  req.on("data", (chunk) => {
    body += chunk;
    if (Buffer.byteLength(body) > MAX_BODY_BYTES) {
      tooLarge = true;
      json(res, 413, { error: "Request body is too large." });
      req.destroy();
    }
  });
  req.on("end", async () => {
    if (tooLarge || res.writableEnded) return;
    try {
      const parsed = JSON.parse(body || "{}");
      const server = createMcp(auth.user.id, auth.token);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsed);
    } catch (error) {
      console.error("MCP request failed:", error?.message || error);
      if (!res.headersSent) json(res, 500, { error: "MCP request failed" });
    }
  });
});

httpServer.listen(PORT, "0.0.0.0", () => {
  console.log("Stone MCP server listening on", PORT);
});
