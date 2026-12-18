// Serveur MCP : vrai processus + faux Supabase et fausse API Stone.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  Client as ModernClient,
  StreamableHTTPClientTransport as ModernTransport,
} from "@modelcontextprotocol/client";

const MCP_JS = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "mcp", "server.js");
const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const USER = id(1);
const PERSONAL = id(100);
const TEAM = id(101);
const OTHER = id(999);

const db = {
  workspace_members: [
    { workspace_id: PERSONAL, user_id: USER, role: "Owner" },
    { workspace_id: TEAM, user_id: USER, role: "Editor" },
  ],
  workspaces: [
    { id: PERSONAL, name: "Perso", kind: "personal", owner_id: USER },
    { id: TEAM, name: "Team", kind: "shared", owner_id: id(2) },
  ],
  scheduled_posts: [
    { id: "a", workspace_id: PERSONAL, user_id: USER, status: "draft", content: "mine" },
    { id: "b", workspace_id: TEAM, user_id: id(2), status: "scheduled", content: "teammate", access_token: "secret" },
  ],
};

let fake, proc, base;
const apiCalls = [];

const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));

before(async () => {
  fake = createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    const send = (status, value) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(value));
    };
    if (url.pathname === "/auth/v1/user") {
      return req.headers.authorization === "Bearer good" ? send(200, { id: USER }) : send(401, { msg: "invalid" });
    }
    if (url.pathname.startsWith("/api/")) {
      apiCalls.push({ path: url.pathname, workspace: req.headers["x-stone-workspace-id"], method: req.method });
      if (url.pathname === "/api/workspaces/channels") {
        return send(200, { success: true, workspace_id: url.searchParams.get("workspace_id"), channels: [{ platform: "x", account_name: "stone" }] });
      }
      if (url.pathname === "/api/posts" && req.method === "POST") return send(200, { success: true, posts: [{ id: "created-post" }] });
      if (url.pathname === "/api/posts" && req.method === "PATCH") return send(200, { success: true, post: { id: "edited-post" } });
      if (url.pathname === "/api/posts/schedule" && req.method === "PUT") return send(200, { success: true, post: { id: "scheduled-post" } });
      if (url.pathname === "/api/posts/collaboration" && req.method === "PATCH") return send(200, { success: true, post: { id: "collaboration-post" } });
      return send(403, { error: "Two-factor verification required." });
    }
    const rows = (db[url.pathname.replace("/rest/v1/", "")] || []).filter((row) =>
      [...url.searchParams].every(([key, raw]) => {
        if (["select", "order", "limit"].includes(key)) return true;
        if (raw.startsWith("eq.")) return String(row[key]) === raw.slice(3);
        if (raw.startsWith("in.")) return raw.slice(4, -1).replace(/"/g, "").split(",").includes(String(row[key]));
        return true;
      }));
    send(200, rows);
  });
  const fakeUrl = `http://127.0.0.1:${await listen(fake)}`;
  const probe = createServer();
  const port = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  base = `http://127.0.0.1:${port}`;
  proc = spawn(process.execPath, [MCP_JS], {
    env: { PATH: process.env.PATH, PORT: String(port), SUPABASE_URL: fakeUrl, SUPABASE_ANON_KEY: "anon", STONE_API_URL: fakeUrl, MCP_BASE_URL: base },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((resolve, reject) => {
    proc.stdout.once("data", resolve);
    proc.once("exit", (code) => reject(new Error(`MCP server exited with ${code}`)));
  });
});

after(() => {
  proc?.kill();
  fake?.close();
});

async function call(name, args = {}) {
  const client = new Client({ name: "test", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { Authorization: "Bearer good" } } }));
  try {
    return await client.callTool({ name, arguments: args });
  } finally {
    await client.close();
  }
}

test("refuses requests without a valid token and points to the metadata", async () => {
  for (const headers of [{}, { Authorization: "Bearer bad" }]) {
    const res = await fetch(`${base}/mcp`, { method: "POST", headers, body: "{}" });
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate"), /\.well-known\/oauth-protected-resource/);
  }
  const metadata = await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json();
  assert.equal(metadata.resource, `${base}/mcp`);
});

test("publishes path-aware RFC 9728 metadata and supports browser preflight", async () => {
  const metadataUrl = `${base}/.well-known/oauth-protected-resource/mcp`;
  const response = await fetch(metadataUrl);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("access-control-allow-origin"), "*");
  const metadata = await response.json();
  assert.equal(metadata.resource, `${base}/mcp`);
  assert.equal(metadata.authorization_servers.length, 1);
  assert.match(metadata.authorization_servers[0], /\/auth\/v1$/);
  const preflight = await fetch(metadataUrl, { method: "OPTIONS" });
  assert.equal(preflight.status, 204);
  assert.match(preflight.headers.get("access-control-allow-methods"), /GET/);
  const legacy = await fetch(`${base}/.well-known/oauth-protected-resource`);
  assert.equal(legacy.status, 200);
});

test("MCP endpoint supports browser preflight and CORS on unauthorized responses", async () => {
  const preflight = await fetch(`${base}/mcp`, { method: "OPTIONS" });
  assert.equal(preflight.status, 204);
  assert.match(preflight.headers.get("access-control-allow-methods"), /POST/);
  const response = await fetch(`${base}/mcp`, { method: "POST", body: "{}" });
  assert.equal(response.status, 401);
  assert.equal(response.headers.get("access-control-allow-origin"), "*");
  assert.equal(response.headers.get("www-authenticate"), `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"`);
});
test("lists workspaces with the user's role", async () => {
  const { structuredContent } = await call("stone_list_workspaces");
  assert.deepEqual(structuredContent.workspaces.map((w) => [w.name, w.role]), [["Perso", "Owner"], ["Team", "Editor"]]);
});

test("lists posts of one workspace, including teammates', without secrets", async () => {
  const personal = await call("stone_list_posts", { workspace_id: PERSONAL });
  assert.deepEqual(personal.structuredContent.posts.map((p) => p.id), ["a"]);
  const team = await call("stone_list_posts", { workspace_id: TEAM });
  assert.deepEqual(team.structuredContent.posts.map((p) => p.id), ["b"]);
  assert.equal(team.structuredContent.posts[0].access_token, undefined);
});

test("rejects a workspace the user does not belong to", async () => {
  const before = apiCalls.length;
  for (const name of ["stone_list_posts", "stone_connected_channels", "stone_list_ideas"]) {
    assert.equal((await call(name, { workspace_id: OTHER })).isError, true);
  }
  assert.equal(apiCalls.length, before);
});

test("registers the workspace publishing and collaboration toolset", async () => {
  const client = new Client({ name: "test", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { Authorization: "Bearer good" } } }));
  try {
    const { tools } = await client.listTools();
    const names = new Set(tools.map((tool) => tool.name));
    for (const name of [
      "stone_get_calendar", "stone_create_post", "stone_edit_post", "stone_reschedule_post",
      "stone_delete_post", "stone_get_post_collaboration", "stone_request_post_approval",
      "stone_approve_post", "stone_request_post_changes", "stone_assign_post",
      "stone_add_post_comment", "stone_list_workspace_members", "stone_list_groups",
      "stone_create_idea", "stone_edit_idea", "stone_delete_idea",
      "stone_get_unread_post_badges", "stone_mark_post_badges_read", "stone_workspace_summary",
    ]) assert.ok(names.has(name), `missing MCP tool: ${name}`);
    assert.equal(names.has("stone_publish_post"), false, "immediate publishing is intentionally not exposed");
  } finally {
    await client.close();
  }
});

test("creates drafts through Stone's authenticated workspace API", async () => {
  const result = await call("stone_create_post", {
    workspace_id: TEAM,
    title: "Test draft",
    networks: ["x"],
    contents: { x: "Hello from MCP" },
    schedule_mode: "draft",
  });
  assert.equal(result.isError, undefined);
  assert.deepEqual(result.structuredContent.posts, [{ id: "created-post" }]);
  assert.equal(apiCalls.at(-1).path, "/api/posts");
  assert.equal(apiCalls.at(-1).workspace, TEAM);
});

test("reads channels through the Stone API and relays its refusals", async () => {
  const channels = await call("stone_connected_channels", { workspace_id: TEAM });
  assert.deepEqual(channels.structuredContent.channels, [{ platform: "x", account_name: "stone" }]);
  assert.equal(apiCalls.at(-1).workspace, TEAM);
  const ideas = await call("stone_list_ideas", { workspace_id: TEAM });
  assert.equal(ideas.isError, true);
  assert.match(ideas.content[0].text, /Two-factor/);
});


test("supports the 2026-07-28 discovery flow and authenticated tool calls", async () => {
  const client = new ModernClient(
    { name: "stone-modern-test", version: "1.0.0" },
    { versionNegotiation: { mode: "auto" } },
  );
  await client.connect(new ModernTransport(new URL(`${base}/mcp`), {
    requestInit: { headers: { Authorization: "Bearer good" } },
  }));
  try {
    assert.equal(client.getProtocolEra(), "modern");
    const { tools } = await client.listTools();
    assert.ok(tools.some((tool) => tool.name === "stone_list_workspaces"));
    for (const tool of tools) {
      assert.deepEqual(tool._meta?.securitySchemes, [{ type: "oauth2", scopes: ["openid", "email", "profile"] }], tool.name);
    }
    const result = await client.callTool({ name: "stone_list_workspaces", arguments: {} });
    assert.deepEqual(result.structuredContent.workspaces.map((w) => [w.name, w.role]), [["Perso", "Owner"], ["Team", "Editor"]]);
  } finally {
    await client.close();
  }
});

test("supports modern public discovery but rejects unauthenticated tool execution", async () => {
  const client = new ModernClient(
    { name: "stone-modern-unauthenticated-test", version: "1.0.0" },
    { versionNegotiation: { mode: "auto" } },
  );
  await client.connect(new ModernTransport(new URL(`${base}/mcp`)));
  try {
    const { tools } = await client.listTools();
    assert.ok(tools.some((tool) => tool.name === "stone_list_workspaces"));
    await assert.rejects(() => client.callTool({ name: "stone_list_workspaces", arguments: {} }));
  } finally {
    await client.close();
  }
});

test("allows MCP discovery before OAuth and keeps tool execution protected", async () => {
  const client = new Client({ name: "test-discovery", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)));
  try {
    const { tools } = await client.listTools();
    assert.ok(tools.some((tool) => tool.name === "stone_list_workspaces"));
    for (const tool of tools) {
      assert.deepEqual(tool._meta?.securitySchemes, [{ type: "oauth2", scopes: ["openid", "email", "profile"] }], tool.name);
    }
    // Newer clients probe with server/discover: it must not be answered with 401.
    const probe = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover" }),
    });
    assert.notEqual(probe.status, 401);
    await assert.rejects(() => client.callTool({
      name: "stone_list_workspaces",
      arguments: {},
    }));
  } finally {
    await client.close();
  }
});

test("accepts a lowercase bearer scheme, as echoed from Supabase's token_type", async () => {
  const response = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: "bearer good" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "stone_list_workspaces", arguments: {} } }),
  });
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Found 2 accessible workspace/);
});
