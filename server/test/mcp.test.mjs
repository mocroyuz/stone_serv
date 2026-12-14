// Serveur MCP : vrai processus + faux Supabase et fausse API Stone.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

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
      apiCalls.push({ path: url.pathname, workspace: req.headers["x-stone-workspace-id"] });
      if (url.pathname === "/api/workspaces/channels") return send(200, { channels: [{ key: "x", handle: "stone", avatarUrl: null }] });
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
    assert.match(res.headers.get("www-authenticate"), /oauth-protected-resource\/mcp/);
  }
  const metadata = await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.equal(metadata.resource, `${base}/mcp`);
});

test("lists workspaces with the user's role", async () => {
  const { structuredContent } = await call("stone_list_workspaces");
  assert.deepEqual(structuredContent.workspaces.map((w) => [w.name, w.role]), [["Perso", "Owner"], ["Team", "Editor"]]);
});

test("lists posts of one workspace, including teammates', without secrets", async () => {
  const personal = await call("stone_list_posts");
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

test("reads channels through the Stone API and relays its refusals", async () => {
  const channels = await call("stone_connected_channels", { workspace_id: TEAM });
  assert.deepEqual(channels.structuredContent.channels, [{ platform: "x", account_name: "stone" }]);
  assert.equal(apiCalls.at(-1).workspace, TEAM);
  const ideas = await call("stone_list_ideas");
  assert.equal(ideas.isError, true);
  assert.match(ideas.content[0].text, /Two-factor/);
});
