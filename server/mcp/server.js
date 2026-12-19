import http from "node:http";
import { createClient } from "@supabase/supabase-js";
import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { z } from "zod";

const PORT = Number(process.env.PORT || process.env.MCP_PORT || 3001);
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const MCP_BASE_URL = (process.env.MCP_BASE_URL || "https://stone-mcp.onrender.com").replace(/\/$/, "");
const STONE_API_URL = (process.env.STONE_API_URL || "https://stone-serv.onrender.com").replace(/\/$/, "");
const AUTH_ISSUER = `${SUPABASE_URL?.replace(/\/$/, "")}/auth/v1`;
// RFC 9728 path-aware discovery: the metadata URL includes the protected resource path.
const RESOURCE_METADATA_URL = `${MCP_BASE_URL}/.well-known/oauth-protected-resource/mcp`;
const MAX_BODY_BYTES = 1_000_000;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 120;
const requestCounts = new Map();
const OAUTH_SCOPES = ["openid", "email", "profile"];
const TOOL_SECURITY_SCHEMES = [{ type: "oauth2", scopes: OAUTH_SCOPES }];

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

function requestPath(req) {
  try {
    let pathname = new URL(req.url || "/", MCP_BASE_URL).pathname;
    while (pathname.length > 1 && pathname.endsWith("/")) {
      pathname = pathname.slice(0, -1);
    }
    return pathname;
  } catch {
    return "/";
  }
}

function logMcp(event, details = {}) {
  console.info("[MCP]", event, JSON.stringify(details));
}

function safeError(error) {
  const message = String(error?.message || error || "Unknown error");
  const marker = message.toLowerCase().indexOf("bearer ");
  if (marker === -1) return message.slice(0, 240);
  const end = message.indexOf(" ", marker + 7);
  const redacted = message.slice(0, marker) + "Bearer [redacted]" + (end === -1 ? "" : message.slice(end));
  return redacted.slice(0, 240);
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
  // The auth scheme is case-insensitive (RFC 9110). Supabase returns
  // token_type "bearer" in lowercase and some clients echo it back as is.
  const match = header.length <= 8192 ? /^bearer\s+(\S+)\s*$/i.exec(header) : null;
  if (!match) {
    logMcp("authentication_rejected", {
      reason: "missing_or_invalid_bearer_header",
      scheme: header ? header.split(" ", 1)[0].slice(0, 20) : null,
    });
    return null;
  }
  const token = match[1];
  const { data, error } = await authClient.auth.getUser(token);
  if (error || !data?.user?.id) {
    logMcp("authentication_rejected", {
      reason: "supabase_token_validation_failed",
      status: error?.status || null,
      code: error?.code || null,
    });
    return null;
  }
  logMcp("authentication_succeeded");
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
  const db = userId && token ? supabaseForToken(token) : authClient;
  const server = new McpServer({ name: "Stone", version: "2.0.0" });

  // ChatGPT must be able to initialize the MCP connection and discover tool
  // schemas before it has completed OAuth. Actual tool execution remains
  // protected: unauthenticated callers receive an explicit auth error.
  const registerTool = server.registerTool.bind(server);
  server.registerTool = (name, config, handler) => registerTool(
    name,
    // ChatGPT reads each tool's auth policy from its descriptor to offer OAuth.
    { ...config, _meta: { ...config._meta, securitySchemes: TOOL_SECURITY_SCHEMES } },
    async (...args) => {
      if (!userId || !token) {
        return toolError("Connect your Stone account before using this action.");
      }
      return handler(...args);
    }
  );

  async function hasWorkspaceAccess(workspaceId) {
    const { data: membership, error: membershipError } = await db
      .from("workspace_members")
      .select("workspace_id")
      .eq("workspace_id", workspaceId)
      .eq("user_id", userId)
      .maybeSingle();
    if (!membershipError && membership) return true;
    const { data: owned, error: ownerError } = await db
      .from("workspaces")
      .select("id")
      .eq("id", workspaceId)
      .eq("owner_id", userId)
      .maybeSingle();
    return !ownerError && Boolean(owned);
  }

  async function stoneApi(workspaceId, path, options = {}) {
    if (!(await hasWorkspaceAccess(workspaceId))) {
      return { error: "You do not have access to that Stone workspace.", status: 403, code: "WORKSPACE_FORBIDDEN" };
    }
    const headers = {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      "X-Stone-Workspace-Id": workspaceId,
      ...(options.headers || {}),
    };
    let body;
    if (options.form) body = options.form;
    else if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    let response;
    try {
      response = await fetch(`${STONE_API_URL}${path}`, {
        method: options.method || "GET", headers, body,
        signal: AbortSignal.timeout(20_000),
      });
    } catch {
      return { error: "Stone's API could not be reached. Please retry in a moment." };
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data?.success === false) {
      const message = typeof data?.error === "string" ? data.error
        : typeof data?.message === "string" ? data.message
        : "Stone rejected the request. Check workspace access and your role.";
      return { error: message, status: response.status, code: data?.code || null };
    }
    return { data };
  }

  function apiToolResult(workspaceId, result, summary) {
    if (result.error) {
      const suffix = result.code ? ` (${result.code})` : "";
      return toolError(`${result.error}${suffix}`);
    }
    return {
      structuredContent: { workspace_id: workspaceId, ...sanitize(result.data || {}) },
      content: [{ type: "text", text: summary }],
    };
  }

  // Workspace discovery is always scoped by the caller's authenticated JWT.
  server.registerTool("stone_list_workspaces", {
    description: "List only Stone workspaces the authenticated user belongs to. Returns IDs needed by other workspace-scoped tools.",
    inputSchema: {},
  }, async () => {
    const [{ data, error }, { data: memberships, error: membershipError }] = await Promise.all([
      db.from("workspaces")
        .select("id,name,kind,owner_id,created_at")
        .order("created_at", { ascending: true })
        .limit(100),
      db.from("workspace_members")
        .select("workspace_id,role")
        .eq("user_id", userId)
        .limit(200),
    ]);
    if (error || membershipError) return toolError("Stone could not retrieve your workspaces and roles. Check your account permissions and try again.");
    const roleByWorkspace = new Map((memberships || []).map((item) => [item.workspace_id, item.role]));
    const workspaces = (data || []).map((item) => ({ ...item, role: roleByWorkspace.get(item.id) || (item.owner_id === userId ? "Owner" : null) }));
    return {
      structuredContent: { workspaces: sanitize(workspaces) },
      content: [{ type: "text", text: `Found ${workspaces.length} accessible workspace(s).` }],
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
    if (!(await hasWorkspaceAccess(workspace_id))) return toolError("You do not have access to that Stone workspace.");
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
    if (!(await hasWorkspaceAccess(workspace_id))) return toolError("You do not have access to that Stone workspace.");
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
            "X-Stone-Workspace-Id": workspace_id,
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
    const result = await stoneApi(workspace_id, `/api/ideas?limit=${limit}`);
    if (result.error) return apiToolResult(workspace_id, result, "");
    const ideas = Array.isArray(result.data.ideas) ? result.data.ideas : [];
    return {
      structuredContent: { workspace_id, ideas: sanitize(ideas) },
      content: [{ type: "text", text: `Retrieved ${ideas.length} content idea(s).` }],
    };
  });

  server.registerTool("stone_list_tags", {
    description: "List tags available in one Stone workspace.",
    inputSchema: {
      workspace_id: z.string().uuid().describe("ID returned by stone_list_workspaces"),
    },
  }, async ({ workspace_id }) => {
    const result = await stoneApi(workspace_id, "/api/tags");
    if (result.error) return apiToolResult(workspace_id, result, "");
    const tags = Array.isArray(result.data.tags) ? result.data.tags : [];
    return {
      structuredContent: { workspace_id, tags: sanitize(tags.slice(0, 200)) },
      content: [{ type: "text", text: `Retrieved ${tags.length} tag(s) from the selected workspace.` }],
    };
  });


  // Workspace-scoped actions use Stone's API so server-side role and approval
  // checks, audit events and notifications remain authoritative.
  server.registerTool("stone_get_calendar", {
    description: "Get scheduled posts for a date range in one selected workspace.",
    inputSchema: { workspace_id: z.string().uuid(), from: z.string().datetime(), to: z.string().datetime() },
  }, async ({ workspace_id, from, to }) => {
    if (new Date(to) <= new Date(from)) return toolError("The calendar end date must be after its start date.");
    const params = new URLSearchParams({ from, to });
    const result = await stoneApi(workspace_id, `/api/posts?${params}`);
    const posts = Array.isArray(result.data?.posts) ? result.data.posts : [];
    return apiToolResult(workspace_id, result, `Retrieved ${posts.length} calendar post(s).`);
  });

  server.registerTool("stone_create_post", {
    description: "Create a draft or schedule a post in a workspace. Does not publish immediately. Requires Owner, Admin or Editor permissions.",
    inputSchema: {
      workspace_id: z.string().uuid(), title: z.string().max(500).default(""),
      networks: z.array(z.string().min(1).max(40)).min(1).max(10),
      contents: z.record(z.string()), schedule_mode: z.enum(["draft", "later"]),
      scheduled_at: z.string().datetime().optional(), channel_keys: z.record(z.string()).optional(),
      tag_ids: z.array(z.string()).max(100).optional(),
    },
  }, async ({ workspace_id, title, networks, contents, schedule_mode, scheduled_at, channel_keys, tag_ids }) => {
    if (schedule_mode === "later" && (!scheduled_at || new Date(scheduled_at).getTime() <= Date.now())) {
      return toolError("A future scheduled_at ISO date is required when schedule_mode is later.");
    }
    const form = new FormData();
    form.append("data", JSON.stringify({
      title, networks, contents,
      scheduleMode: schedule_mode === "draft" ? "save_in_folder" : "later",
      ...(schedule_mode === "later" ? { scheduledAt: scheduled_at } : {}),
      channelKeys: channel_keys || {}, tagIds: tag_ids || [],
    }));
    const result = await stoneApi(workspace_id, "/api/posts", { method: "POST", form });
    const posts = Array.isArray(result.data?.posts) ? result.data.posts : [];
    return apiToolResult(workspace_id, result, `Created ${posts.length} post item(s) in Stone.`);
  });

  server.registerTool("stone_edit_post", {
    description: "Edit the title or text of an unpublished post in a workspace. Published or currently publishing posts cannot be edited.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid(), title: z.string().max(500).optional(), content: z.string().max(100000).optional() },
  }, async ({ workspace_id, post_id, title, content }) => {
    if (title === undefined && content === undefined) return toolError("Provide a title or content to update.");
    const result = await stoneApi(workspace_id, "/api/posts", {
      method: "PATCH", body: { id: post_id, ...(title !== undefined ? { title } : {}), ...(content !== undefined ? { content } : {}) },
    });
    return apiToolResult(workspace_id, result, "Updated the selected post.");
  });

  server.registerTool("stone_reschedule_post", {
    description: "Move an existing unpublished post to a future date. Requires Owner, Admin or Editor permissions.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid(), scheduled_at: z.string().datetime() },
  }, async ({ workspace_id, post_id, scheduled_at }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, "/api/posts/schedule", { method: "PUT", body: { id: post_id, scheduledAt: scheduled_at } }),
    "Rescheduled the selected post."
  ));

  server.registerTool("stone_delete_post", {
    description: "Permanently delete a post from the selected workspace. Requires an explicit user request.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid() },
  }, async ({ workspace_id, post_id }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, `/api/posts?id=${encodeURIComponent(post_id)}`, { method: "DELETE" }),
    "Deleted the selected post."
  ));

  server.registerTool("stone_get_post_collaboration", {
    description: "Get approval state, assignments, comments and activity for one post in a workspace.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid() },
  }, async ({ workspace_id, post_id }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, `/api/posts/collaboration?post_id=${encodeURIComponent(post_id)}`),
    "Retrieved post collaboration details."
  ));

  async function collaborationAction(workspace_id, post_id, action, extra = {}) {
    return stoneApi(workspace_id, "/api/posts/collaboration", { method: "PATCH", body: { post_id, action, ...extra } });
  }

  server.registerTool("stone_request_post_approval", {
    description: "Submit a post for team approval in the selected workspace.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid() },
  }, async ({ workspace_id, post_id }) => apiToolResult(workspace_id, await collaborationAction(workspace_id, post_id, "request_approval"), "Requested team approval for the post."));

  server.registerTool("stone_approve_post", {
    description: "Cast the authenticated member's approval vote on a post awaiting team approval.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid() },
  }, async ({ workspace_id, post_id }) => apiToolResult(workspace_id, await collaborationAction(workspace_id, post_id, "approve"), "Recorded your approval vote."));

  server.registerTool("stone_request_post_changes", {
    description: "Request changes on a post awaiting approval. Stone restricts this action to Owner and Admin roles.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid() },
  }, async ({ workspace_id, post_id }) => apiToolResult(workspace_id, await collaborationAction(workspace_id, post_id, "request_changes"), "Requested changes on the post."));

  server.registerTool("stone_assign_post", {
    description: "Assign a post to a current member of the selected workspace, or clear its assignment.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid(), member_id: z.string().uuid().nullable() },
  }, async ({ workspace_id, post_id, member_id }) => apiToolResult(workspace_id, await collaborationAction(workspace_id, post_id, "assign", { assigned_to: member_id }), "Updated the post assignment."));

  server.registerTool("stone_add_post_comment", {
    description: "Add a comment to a post in the selected workspace.",
    inputSchema: { workspace_id: z.string().uuid(), post_id: z.string().uuid(), content: z.string().min(1).max(2000), mention_ids: z.array(z.string().uuid()).max(20).optional() },
  }, async ({ workspace_id, post_id, content, mention_ids }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, "/api/posts/comments", { method: "POST", body: { post_id, content, mention_ids: mention_ids || [] } }),
    "Added a comment to the post."
  ));

  server.registerTool("stone_list_workspace_members", {
    description: "List member IDs and roles for one workspace. Does not expose private profile or contact details.",
    inputSchema: { workspace_id: z.string().uuid() },
  }, async ({ workspace_id }) => {
    if (!(await hasWorkspaceAccess(workspace_id))) return toolError("You do not have access to that Stone workspace.");
    const { data, error } = await db.from("workspace_members").select("user_id,role,joined_at")
      .eq("workspace_id", workspace_id).order("joined_at", { ascending: true }).limit(200);
    if (error) {
      logMcp("workspace_members_query_failed", { code: error.code || null, message: safeError(error) });
      return toolError("Stone could not retrieve workspace members. Verify workspace access and try again.");
    }
    return { structuredContent: { workspace_id, members: sanitize(data || []) }, content: [{ type: "text", text: `Retrieved ${(data || []).length} workspace member(s).` }] };
  });

  server.registerTool("stone_list_groups", {
    description: "List content-board groups in one workspace.",
    inputSchema: { workspace_id: z.string().uuid() },
  }, async ({ workspace_id }) => {
    const result = await stoneApi(workspace_id, "/api/groups");
    const groups = Array.isArray(result.data?.groups) ? result.data.groups : [];
    return apiToolResult(workspace_id, result, `Retrieved ${groups.length} workspace group(s).`);
  });

  server.registerTool("stone_create_idea", {
    description: "Create a content idea in one workspace. Requires Owner, Admin or Editor permissions.",
    inputSchema: { workspace_id: z.string().uuid(), title: z.string().min(1).max(500), description: z.string().max(10000).optional(), group_id: z.string().optional(), tag_ids: z.array(z.string()).max(100).optional() },
  }, async ({ workspace_id, title, description, group_id, tag_ids }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, "/api/ideas", { method: "POST", body: { title, description: description || "", groupId: group_id || "unassigned", tagIds: tag_ids || [] } }),
    "Created the content idea."
  ));

  server.registerTool("stone_edit_idea", {
    description: "Update a content idea in one workspace. Requires Owner, Admin or Editor permissions.",
    inputSchema: { workspace_id: z.string().uuid(), idea_id: z.string().uuid(), title: z.string().min(1).max(500), description: z.string().max(10000).optional(), group_id: z.string().optional(), tag_ids: z.array(z.string()).max(100).optional() },
  }, async ({ workspace_id, idea_id, title, description, group_id, tag_ids }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, "/api/ideas", { method: "PUT", body: { id: idea_id, title, description: description || "", groupId: group_id || "unassigned", tagIds: tag_ids || [] } }),
    "Updated the content idea."
  ));

  server.registerTool("stone_delete_idea", {
    description: "Delete a content idea from one workspace. Requires Owner, Admin or Editor permissions.",
    inputSchema: { workspace_id: z.string().uuid(), idea_id: z.string().uuid() },
  }, async ({ workspace_id, idea_id }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, `/api/ideas?id=${encodeURIComponent(idea_id)}`, { method: "DELETE" }),
    "Deleted the content idea."
  ));

  server.registerTool("stone_get_unread_post_badges", {
    description: "List channels with unread post activity for the authenticated member in one workspace.",
    inputSchema: { workspace_id: z.string().uuid() },
  }, async ({ workspace_id }) => {
    const result = await stoneApi(workspace_id, `/api/workspaces/post-badges?workspace_id=${encodeURIComponent(workspace_id)}`);
    const badges = Array.isArray(result.data?.badges) ? result.data.badges : [];
    return apiToolResult(workspace_id, result, `Found ${badges.length} unread channel badge(s).`);
  });

  server.registerTool("stone_mark_post_badges_read", {
    description: "Mark post activity as read in one workspace, optionally limited to selected channels.",
    inputSchema: { workspace_id: z.string().uuid(), channels: z.array(z.object({ network: z.string(), channel_key: z.string().nullable().optional() })).optional() },
  }, async ({ workspace_id, channels }) => apiToolResult(
    workspace_id, await stoneApi(workspace_id, "/api/workspaces/post-badges/read", { method: "PATCH", body: { workspace_id, ...(channels ? { channels } : {}) } }),
    "Updated unread post activity."
  ));

  server.registerTool("stone_workspace_summary", {
    description: "Summarize post statuses and upcoming scheduled work in one workspace. This is a publishing overview, not engagement analytics.",
    inputSchema: { workspace_id: z.string().uuid() },
  }, async ({ workspace_id }) => {
    if (!(await hasWorkspaceAccess(workspace_id))) return toolError("You do not have access to that Stone workspace.");
    const { data, error } = await db.from("scheduled_posts")
      .select("id,network,title,status,scheduled_at,approval_status")
      .eq("workspace_id", workspace_id).order("created_at", { ascending: false }).limit(200);
    if (error) return toolError("Stone could not build a summary for that workspace. Verify access and try again.");
    const posts = data || [];
    const counts = posts.reduce((out, post) => { const key = String(post.status || "unknown"); out[key] = (out[key] || 0) + 1; return out; }, {});
    const next = posts.filter((post) => post.scheduled_at && new Date(post.scheduled_at).getTime() > Date.now())
      .sort((a, b) => new Date(a.scheduled_at) - new Date(b.scheduled_at)).slice(0, 10);
    const awaiting = posts.filter((post) => post.approval_status === "pending").length;
    return {
      structuredContent: { workspace_id, total_posts: posts.length, status_counts: counts, awaiting_approval: awaiting, upcoming_posts: sanitize(next) },
      content: [{ type: "text", text: `Summary covers ${posts.length} recent posts; ${next.length} upcoming post(s) and ${awaiting} awaiting approval.` }],
    };
  });

  return server;
}

// The v2 HTTP entry serves both the 2026-07-28 per-request protocol and
// stateless 2025-era clients. Each request gets a fresh server instance;
// validated Supabase identity is passed through the SDK's AuthInfo seam.
function tokenExpiry(token) {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    return typeof payload.exp === "number" && Number.isFinite(payload.exp) ? payload.exp : undefined;
  } catch {
    return undefined;
  }
}

const mcpHandler = createMcpHandler(({ authInfo }) => {
  const userId = typeof authInfo?.extra?.userId === "string" ? authInfo.extra.userId : null;
  const token = typeof authInfo?.token === "string" ? authInfo.token : null;
  return createMcp(userId, token);
}, {
  legacy: "stateless",
  responseMode: "auto",
  onerror: (error) => logMcp("transport_error", { message: safeError(error) }),
});

// Preserve Stone's public CORS policy while using the official Node adapter,
// which correctly forwards streamed responses and backpressure.
const corsAwareHandler = {
  fetch: async (request, options) => {
    const response = await mcpHandler.fetch(request, options);
    const headers = new Headers(response.headers);
    headers.set("access-control-allow-origin", "*");
    headers.set("access-control-expose-headers", "WWW-Authenticate, MCP-Protocol-Version, MCP-Session-Id, Retry-After");
    headers.set("vary", "Origin");
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  },
};
const nodeMcpHandler = toNodeHandler(corsAwareHandler, {
  onerror: (error) => logMcp("node_adapter_error", { message: safeError(error) }),
});

const httpServer = http.createServer(async (req, res) => {
  const pathname = requestPath(req);

  if (req.method === "GET" && pathname === "/health") {
    return json(res, 200, { status: "ok", service: "stone-mcp", version: "2.0.0" });
  }
  const isResourceMetadataPath = pathname === "/.well-known/oauth-protected-resource/mcp"
    || pathname === "/.well-known/oauth-protected-resource";
  if (isResourceMetadataPath && req.method === "OPTIONS") {
    res.writeHead(204, {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, accept, mcp-protocol-version, mcp-method, mcp-session-id, last-event-id",
      "access-control-max-age": "86400",
      "vary": "Origin",
    });
    return res.end();
  }
  if (isResourceMetadataPath && req.method === "GET") {
    return json(res, 200, {
      resource: `${MCP_BASE_URL}/mcp`,
      authorization_servers: [AUTH_ISSUER],
      scopes_supported: OAUTH_SCOPES,
      bearer_methods_supported: ["header"],
      resource_documentation: "https://stone-prod.vercel.app",
    }, {
      "access-control-allow-origin": "*",
      "vary": "Origin",
    });
  }
  if (pathname === "/mcp" && req.method === "OPTIONS") {
    res.writeHead(204, {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, accept, mcp-protocol-version, mcp-method, mcp-session-id, last-event-id",
      "access-control-max-age": "86400",
      "vary": "Origin",
    });
    return res.end();
  }
  if (pathname !== "/mcp") {
    return json(res, 404, { error: "Not found" });
  }
  // Allow browser-based MCP clients to read the response after preflight.
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("vary", "Origin");
  if (req.method !== "POST") {
    return json(res, 405, { error: "Method not allowed" }, { allow: "POST" });
  }
  if (rateLimit(req, res)) return;

  logMcp("request_received", {
    method: req.method,
    path: pathname,
    hasAuthorization: Boolean(req.headers.authorization),
    contentType: req.headers["content-type"] || null,
  });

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
    let parsed;
    try {
      parsed = JSON.parse(body || "{}");
    } catch {
      logMcp("invalid_json_body", { path: pathname });
      return json(res, 400, { error: "Invalid JSON request body." });
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      logMcp("invalid_json_rpc_body", { path: pathname });
      return json(res, 400, { error: "A JSON-RPC request object is required." });
    }

    const method = typeof parsed.method === "string" ? parsed.method : "";
    logMcp("json_rpc_received", {
      method: method || "unknown",
      hasId: Object.prototype.hasOwnProperty.call(parsed, "id"),
    });

    // MCP discovery methods are public so ChatGPT can obtain the tool schemas
    // before OAuth is completed. All actual tool calls still require a valid
    // Supabase access token.
    const discoveryMethods = new Set(["initialize", "server/discover", "tools/list", "ping", "notifications/initialized"]);
    let auth = null;
    if (!discoveryMethods.has(method)) {
      auth = await authenticate(req);
      if (!auth) {
        return json(res, 401, { error: "Bearer token required or invalid" }, {
          "www-authenticate": `Bearer resource_metadata="${RESOURCE_METADATA_URL}"`,
        });
      }
    }

    try {
      if (auth) {
        req.auth = {
          token: auth.token,
          clientId: "stone",
          scopes: OAUTH_SCOPES,
          ...(tokenExpiry(auth.token) ? { expiresAt: tokenExpiry(auth.token) } : {}),
          extra: { userId: auth.user.id },
        };
      }
      await nodeMcpHandler(req, res, parsed);
      logMcp("request_handled", { status: res.statusCode });
    } catch (error) {
      logMcp("request_failed", { message: safeError(error) });
      if (!res.headersSent) json(res, 500, { error: "MCP request failed" });
    }
  });
});

httpServer.listen(PORT, "0.0.0.0", () => {
  console.log("Stone MCP server listening on", PORT);
});
