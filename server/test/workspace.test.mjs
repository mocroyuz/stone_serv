// Droits des collaborateurs : vrai serveur + faux Supabase en mémoire.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const SERVER_JS = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "server.js");
const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const WS = id(100);
const USERS = Object.fromEntries(
  ["Owner", "Admin", "Editor", "Viewer", "Guest"].map((name, i) => [
    name, { id: id(i + 1), email: `${name.toLowerCase()}@example.com` },
  ])
);
const token = (user) => {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b({ alg: "none" })}.${b({ sub: user.id, session_id: user.id, aal: "aal1" })}.sig`;
};

let db, fake, proc, base, logs = "";
const oauthRequests = [];

function reset() {
  oauthRequests.length = 0;
  db = {
    workspaces: [{ id: WS, name: "Team", kind: "shared", owner_id: USERS.Owner.id, require_post_approval: false }],
    workspace_members: ["Owner", "Admin", "Editor", "Viewer"].map((role) => ({
      workspace_id: WS, user_id: USERS[role].id, role,
    })),
    workspace_invitations: [],
    workspace_activity: [],
    scheduled_posts: [],
    workspace_notifications: [],
    workspace_team_seen: [],
  };
}

const matches = (row, params) => [...params].every(([key, raw]) => {
  if (["select", "order", "limit", "offset", "on_conflict", "columns", "token_hash"].includes(key)) return true;
  const [op, ...rest] = raw.split(".");
  const value = rest.join(".");
  if (op === "eq") return String(row[key]) === value;
  if (op === "gt") return String(row[key]) > value;
  if (op === "lte") return row[key] != null && String(row[key]) <= value;
  if (op === "in") return value.slice(1, -1).replace(/"/g, "").split(",").includes(String(row[key]));
  if (op === "not" && value.startsWith("eq.")) return String(row[key]) !== value.slice(3);
  if (op === "not") return !value.slice(4, -1).replace(/"/g, "").split(",").includes(String(row[key]));
  if (op === "is") return row[key] == null;
  if (op === "cs") return value.replace(/[{}"]/g, "").split(",").every((v) => (row[key] || []).includes(v));
  return true;
});

before(async () => {
  reset();
  fake = createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      const json = (status, value) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(value === undefined ? "" : JSON.stringify(value));
      };
      const asUser = (u) => ({ ...u, aud: "authenticated", app_metadata: {}, user_metadata: {}, factors: [] });
      if (url.pathname.startsWith("/auth/v1/oauth/authorizations/")) {
        const parts = url.pathname.split("/");
        const authorizationId = parts[5];
        const decision = parts[6] === "consent" ? JSON.parse(body || "{}").action : null;
        oauthRequests.push({
          method: req.method,
          authorizationId,
          authorization: req.headers.authorization,
          apikey: req.headers.apikey,
          decision,
        });
        if (req.method === "GET") {
          return json(200, {
            authorization_id: authorizationId,
            client: { name: "Stone AI test client", uri: "https://ai.example" },
            scope: "openid email profile",
          });
        }
        if (req.method === "POST" && ["approve", "deny"].includes(decision)) {
          return json(200, { redirect_url: `https://ai.example/callback?decision=${decision}` });
        }
        return json(400, { message: "Invalid consent action" });
      }
      if (url.pathname === "/auth/v1/user") {
        let sub = null;
        try {
          sub = JSON.parse(Buffer.from(req.headers.authorization.split(".")[1], "base64url").toString()).sub;
        } catch { /* jeton invalide */ }
        const user = Object.values(USERS).find((u) => u.id === sub);
        return user ? json(200, asUser(user)) : json(401, { msg: "invalid" });
      }
      if (url.pathname.startsWith("/auth/v1/admin/users/")) {
        const user = Object.values(USERS).find((u) => url.pathname.endsWith(u.id));
        return user ? json(200, asUser(user)) : json(404, { msg: "not found" });
      }
      const table = url.pathname.replace("/rest/v1/", "");
      const rows = db[table] || [];
      const found = rows.filter((row) => matches(row, url.searchParams));
      if (req.method === "DELETE") db[table] = rows.filter((row) => !found.includes(row));
      if (req.method === "PATCH") found.forEach((row) => Object.assign(row, JSON.parse(body)));
      const conflict = url.searchParams.get("on_conflict")?.split(",");
      if (req.method === "POST" && conflict) {
        for (const row of [JSON.parse(body)].flat()) {
          const current = (db[table] ||= []).find((item) => conflict.every((key) => item[key] === row[key]));
          if (current) Object.assign(current, row);
          else db[table].push({ ...row });
        }
        return json(201, []);
      }
      if (req.method === "POST") {
        const added = [JSON.parse(body || "[]")].flat().map((row) => ({
          id: id(5000 + rows.length + Math.floor(Math.random() * 1e6)), read_at: null, ...row,
        }));
        db[table] = [...rows, ...added];
        return json(201, []);
      }
      const single = String(req.headers.accept || "").includes("vnd.pgrst.object");
      if (!single) return json(200, found);
      return found.length === 1
        ? json(200, found[0])
        : json(406, { code: "PGRST116", details: "The result contains 0 rows", message: "no rows" });
    });
  });
  await new Promise((r) => fake.listen(0, "127.0.0.1", r));
  const port = 39500 + Math.floor(Math.random() * 500);
  base = `http://127.0.0.1:${port}`;
  const providers = {};
  for (const name of ["TIKTOK", "YOUTUBE", "GOOGLE_DRIVE", "DROPBOX"]) {
    providers[`${name}_CLIENT_ID`] = providers[`${name}_CLIENT_KEY`] = "id";
    providers[`${name}_CLIENT_SECRET`] = "secret";
    providers[`${name}_REDIRECT_URI`] = "https://app.example/callback";
  }
  proc = spawn(process.execPath, [SERVER_JS], {
    env: {
      PATH: process.env.PATH,
      PORT: String(port),
      SUPABASE_URL: `http://127.0.0.1:${fake.address().port}`,
      SUPABASE_ANON_KEY: "anon",
      SUPABASE_SERVICE_ROLE_KEY: "service-role-key-for-tests-0123456789",
      DROPBOX_APP_KEY: "id",
      DROPBOX_APP_SECRET: "secret",
      ...providers,
    },
  });
  proc.stdout.on("data", (d) => (logs += d));
  proc.stderr.on("data", (d) => (logs += d));
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${base}/api/health`)).ok) return;
    } catch { /* pas encore prêt */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server did not start:\n" + logs);
});

beforeEach(reset);
after(() => {
  if (process.env.DEBUG_LOGS) console.log(logs.slice(-4000));
  proc?.kill();
  fake?.close();
});

async function call(role, method, pathname, body) {
  const res = await fetch(base + pathname, {
    method,
    headers: {
      Authorization: `Bearer ${token(USERS[role])}`,
      "X-Stone-Workspace-Id": WS,
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, code: data.code, data };
}

test("MCP OAuth consent details use the authenticated user JWT directly", async () => {
  const authorizationId = "test-authorization-123";
  const result = await call("Owner", "GET", `/api/mcp/oauth/authorization-details?authorization_id=${authorizationId}`);
  assert.equal(result.status, 200);
  assert.equal(result.data.authorization.authorization_id, authorizationId);
  assert.deepEqual(oauthRequests.at(-1), {
    method: "GET",
    authorizationId,
    authorization: `Bearer ${token(USERS.Owner)}`,
    apikey: "anon",
    decision: null,
  });
});

test("MCP OAuth consent decisions return the provider redirect URL", async () => {
  const authorizationId = "test-authorization-456";
  for (const decision of ["approve", "deny"]) {
    const result = await call("Owner", "POST", "/api/mcp/oauth/decision", {
      authorization_id: authorizationId,
      decision,
    });
    assert.equal(result.status, 200);
    assert.equal(result.data.redirect_url, `https://ai.example/callback?decision=${decision}`);
    assert.equal(oauthRequests.at(-1).method, "POST");
    assert.equal(oauthRequests.at(-1).authorization, `Bearer ${token(USERS.Owner)}`);
    assert.equal(oauthRequests.at(-1).decision, decision);
  }
});

test("a Viewer cannot publish, reply or use the team's storage", async () => {
  for (const pathname of ["/api/tiktok/publish", "/api/youtube/publish", "/api/youtube/comments/reply", "/api/dropbox/upload"]) {
    const r = await call("Viewer", "POST", pathname, {});
    assert.deepEqual([r.status, r.code], [403, "WORKSPACE_ROLE_FORBIDDEN"], pathname);
  }
});

test("only Owner and Admin can connect or disconnect team channels", async () => {
  for (const role of ["Viewer", "Editor"]) {
    for (const [method, pathname] of [
      ["DELETE", "/api/facebook/disconnect"],
      ["DELETE", "/api/bluesky/disconnect"],
      ["POST", "/api/googledrive/auth/url"],
      ["POST", "/api/dropbox/auth/url"],
    ]) {
      const r = await call(role, method, pathname);
      assert.equal(r.code, "WORKSPACE_ROLE_FORBIDDEN", `${role} ${pathname}`);
    }
  }
  assert.equal((await call("Admin", "DELETE", "/api/facebook/disconnect")).status, 200);
});

test("Editor publishing always requires approval even if the legacy flag is false", async () => {
  db.workspaces[0].require_post_approval = false;
  for (const pathname of ["/api/tiktok/publish", "/api/youtube/publish"]) {
    assert.equal((await call("Editor", "POST", pathname, {})).code, "WORKSPACE_APPROVAL_REQUIRED");
    assert.notEqual((await call("Admin", "POST", pathname, {})).status, 403);
  }
});

test("workspace post approval cannot be enabled or disabled through the API", async () => {
  db.workspaces[0].require_post_approval = true;
  for (const enabled of [false, true]) {
    const result = await call("Owner", "PATCH", "/api/workspaces/settings", {
      workspace_id: WS,
      require_post_approval: enabled,
    });
    assert.deepEqual([result.status, result.code], [409, "WORKSPACE_APPROVAL_FIXED"]);
    assert.equal(db.workspaces[0].require_post_approval, true);
  }
});

test("only an Owner or Admin can approve a pending Editor post", async () => {
  db.scheduled_posts = [post({
    approval_status: "pending",
    approval_requested_at: new Date().toISOString(),
  })];

  const editorResult = await call("Editor", "PATCH", "/api/posts/collaboration", {
    post_id: POST,
    action: "approve",
  });
  assert.deepEqual([editorResult.status, editorResult.code], [403, "WORKSPACE_APPROVAL_FORBIDDEN"]);
  assert.equal(db.scheduled_posts[0].approval_status, "pending");

  const ownerResult = await call("Owner", "PATCH", "/api/posts/collaboration", {
    post_id: POST,
    action: "approve",
  });
  assert.equal(ownerResult.status, 200);
  assert.equal(db.scheduled_posts[0].approval_status, "approved");
});

test("a non-member cannot target the workspace", async () => {
  assert.equal((await call("Guest", "GET", "/api/tags")).code, "WORKSPACE_FORBIDDEN");
});

const invite = (allowed, invitees = allowed) => ({
  id: id(900), workspace_id: WS, email: null, role: "Editor", allowed_emails: allowed,
  invitee_emails: invitees, expires_at: "2999-01-01T00:00:00Z", accepted_at: null,
});

test("declining the only private invitation does not open the link to anyone", async () => {
  db.workspace_invitations = [invite([USERS.Guest.email])];
  const r = await call("Guest", "POST", "/api/workspaces/invitations/decline", { invitation_id: id(900) });
  assert.equal(r.status, 200);
  assert.equal(db.workspace_invitations.length, 0);
});

test("declining keeps the invitation for the other recipients", async () => {
  db.workspace_invitations = [invite([USERS.Guest.email, "other@example.com"])];
  await call("Guest", "POST", "/api/workspaces/invitations/decline", { invitation_id: id(900) });
  assert.deepEqual(db.workspace_invitations[0].allowed_emails, ["other@example.com"]);
});

test("a removed member cannot come back through their old invitation", async () => {
  db.workspace_invitations = [invite([USERS.Editor.email])];
  const r = await call("Owner", "DELETE", "/api/workspaces/members", { workspace_id: WS, member_id: USERS.Editor.id });
  assert.equal(r.status, 200);
  assert.equal(db.workspace_invitations.length, 0);
});

test("leaving also withdraws the invitation, and keeps open links open", async () => {
  db.workspace_invitations = [invite([], [USERS.Editor.email])];
  const r = await call("Editor", "POST", "/api/workspaces/leave", { workspace_id: WS });
  assert.equal(r.status, 200);
  assert.deepEqual(db.workspace_invitations[0].invitee_emails, []);
});

const POST = id(700);
const later = () => new Date(Date.now() + 86400000).toISOString();
const post = (patch) => ({
  id: POST, workspace_id: WS, network: "facebook", status: "external",
  scheduled_at: later(), title: "t", ...patch,
});

test("an Editor can move a scheduled post, a Viewer cannot", async () => {
  db.scheduled_posts = [post()];
  const next = new Date(Date.now() + 2 * 86400000).toISOString();
  const body = { id: POST, scheduledAt: next };
  assert.equal((await call("Viewer", "PUT", "/api/posts/schedule", body)).code, "WORKSPACE_ROLE_FORBIDDEN");
  assert.equal((await call("Editor", "PUT", "/api/posts/schedule", body)).status, 200);
  assert.equal(db.scheduled_posts[0].scheduled_at, next);

  const notifications = db.workspace_notifications.filter((item) => item.notification_type === "post_rescheduled");
  assert.equal(notifications.length, 3);
  assert.deepEqual(
    notifications.map((item) => item.recipient_id).sort(),
    [USERS.Owner.id, USERS.Admin.id, USERS.Viewer.id].sort()
  );
  assert.ok(notifications.every((item) => item.actor_id === USERS.Editor.id && item.entity_id === POST));
  assert.ok(notifications.every((item) => item.message === "t"));

  const inbox = await call("Owner", "GET", `/api/workspaces/notifications?workspace_id=${WS}`);
  assert.equal(inbox.status, 200);
  assert.equal(inbox.data.notifications[0].notification_type, "post_rescheduled");
  assert.equal(inbox.data.notifications[0].actor_name, "editor");
});

test("an Editor can edit an unpublished post, while a Viewer cannot", async () => {
  const postId = id(702);
  db.scheduled_posts = [{
    id: postId, workspace_id: WS, user_id: USERS.Editor.id, created_by: USERS.Editor.id,
    status: "draft", network: "x", title: "Before", content: "Old text", approval_status: "not_required",
  }];
  const payload = { id: postId, title: "After", content: "Updated text" };
  assert.equal((await call("Viewer", "PATCH", "/api/posts", payload)).code, "WORKSPACE_ROLE_FORBIDDEN");
  const edited = await call("Editor", "PATCH", "/api/posts", payload);
  assert.equal(edited.status, 200);
  assert.equal(db.scheduled_posts[0].title, "After");
  assert.equal(db.scheduled_posts[0].content, "Updated text");
});

test("editing an approval-required post as an Editor resets the team approval", async () => {
  const postId = id(703);
  db.workspaces[0].require_post_approval = true;
  db.scheduled_posts = [{
    id: postId, workspace_id: WS, user_id: USERS.Editor.id, created_by: USERS.Editor.id,
    status: "draft", network: "x", title: "Before", content: "Old text",
    approval_status: "approved", approval_requested_at: "2026-01-01T00:00:00.000Z",
  }];
  const edited = await call("Editor", "PATCH", "/api/posts", { id: postId, content: "Changed after approval" });
  assert.equal(edited.status, 200);
  assert.equal(db.scheduled_posts[0].approval_status, "pending");
  assert.notEqual(db.scheduled_posts[0].approval_requested_at, "2026-01-01T00:00:00.000Z");
  assert.ok(db.workspace_notifications.some((item) => item.notification_type === "post_approval_requested"));
});

test("sent posts and platform-scheduled posts cannot be moved", async () => {
  const body = { id: POST, scheduledAt: later() };
  db.scheduled_posts = [post({ status: "published" })];
  assert.equal((await call("Owner", "PUT", "/api/posts/schedule", body)).code, "POST_ALREADY_SENT");
  db.scheduled_posts = [post({ network: "youtube" })];
  assert.equal((await call("Owner", "PUT", "/api/posts/schedule", body)).code, "POST_SCHEDULED_EXTERNALLY");
});

const groupInvite = () => invite([USERS.Guest.email, "other@example.com"]);
const revoke = (email) => call("Owner", "DELETE", "/api/workspaces/invitations", {
  workspace_id: WS, invitation_id: id(900), email,
});

test("revoking one person keeps the others invited", async () => {
  db.workspace_invitations = [groupInvite()];
  assert.equal((await revoke(USERS.Guest.email)).status, 200);
  assert.deepEqual(db.workspace_invitations[0].allowed_emails, ["other@example.com"]);
});

test("revoking from an open link removes the link", async () => {
  db.workspace_invitations = [invite([], [USERS.Guest.email, "other@example.com"])];
  assert.equal((await revoke(USERS.Guest.email)).status, 200);
  assert.equal(db.workspace_invitations.length, 0);
});

test("a link created before a removal no longer works for the removed person", async () => {
  db.workspace_invitations = [{ ...invite([], []), created_at: "2026-01-01T00:00:00Z" }];
  db.workspace_activity = [{
    id: id(800), workspace_id: WS, action: "workspace_member_removed",
    entity_id: USERS.Guest.id, created_at: "2026-02-01T00:00:00Z",
  }];
  const accept = () => call("Guest", "POST", "/api/workspaces/invitations/accept", { token: "open-link" });
  assert.equal((await accept()).code, "WORKSPACE_INVITATION_REVOKED");
  db.workspace_invitations[0].created_at = "2026-03-01T00:00:00Z";
  assert.equal((await accept()).status, 200);
});

test("new team post notifications are visible in the BottomBar inbox", async () => {
  db.workspace_notifications = [{
    id: id(701),
    workspace_id: WS,
    recipient_id: USERS.Owner.id,
    actor_id: USERS.Editor.id,
    notification_type: "post_created",
    entity_type: "channel:facebook:main",
    entity_id: POST,
    message: "Campaign launch",
    read_at: null,
    created_at: new Date().toISOString(),
  }];

  const inbox = await call("Owner", "GET", `/api/workspaces/notifications?workspace_id=${WS}`);
  assert.equal(inbox.status, 200);
  assert.equal(inbox.data.notifications.length, 1);
  assert.equal(inbox.data.notifications[0].notification_type, "post_created");
  assert.equal(inbox.data.notifications[0].message, "Campaign launch");
  assert.equal(inbox.data.notifications[0].actor_name, "editor");
});

const badges = async (role) =>
  (await call(role, "GET", `/api/workspaces/post-badges?workspace_id=${WS}`)).data.badges;
const announce = (role, channels) =>
  call(role, "POST", "/api/workspaces/post-badges/announce", { workspace_id: WS, channels });

test("a new post badges the channel for teammates, not for its author", async () => {
  const channel = { network: "youtube", channel_key: "youtube:main" };
  assert.equal((await announce("Editor", [channel])).status, 200);
  assert.deepEqual(await badges("Owner"), [channel]);
  assert.deepEqual(await badges("Viewer"), [channel]);
  assert.deepEqual(await badges("Editor"), []);
});

test("opening one channel only clears that channel, for that member", async () => {
  const youtube = { network: "youtube", channel_key: "youtube:main" };
  const tiktok = { network: "tiktok", channel_key: "tiktok" };
  await announce("Editor", [youtube, tiktok]);
  await call("Owner", "PATCH", "/api/workspaces/post-badges/read", { workspace_id: WS, channels: [youtube] });
  assert.deepEqual(await badges("Owner"), [tiktok]);
  assert.equal((await badges("Admin")).length, 2);
});

test("a Viewer cannot announce posts, and outsiders see no badge", async () => {
  assert.equal((await announce("Viewer", [{ network: "tiktok" }])).status, 403);
  assert.equal((await call("Guest", "GET", `/api/workspaces/post-badges?workspace_id=${WS}`)).status, 403);
});

test("the team 'seen' state follows a member across devices and never goes back", async () => {
  const put = async (role, body) =>
    (await call(role, "PUT", "/api/workspaces/team-seen", { workspace_id: WS, ...body })).data.state;

  // Premier appareil, puis une publication ouverte.
  assert.deepEqual(await put("Editor", { since: 1000, ids: [], first_visit: true }), { since: 1000, ids: [] });
  await put("Editor", { since: 1000, ids: ["a"] });
  // Un nouvel appareil récupère ce « vu » au lieu d'imposer sa valeur par défaut.
  assert.deepEqual(await put("Editor", { since: 9000, ids: [], first_visit: true }), { since: 1000, ids: ["a"] });
  // « Tout marquer comme vu » avance la date ; un appareil en retard ne la recule pas.
  assert.deepEqual(await put("Editor", { since: 5000, ids: [] }), { since: 5000, ids: [] });
  assert.deepEqual(await put("Editor", { since: 1000, ids: ["b"] }), { since: 5000, ids: ["b"] });
  // Chacun a le sien.
  assert.deepEqual(await put("Viewer", { since: 2000, ids: [] }), { since: 2000, ids: [] });
  assert.equal(db.workspace_team_seen.length, 2);
  assert.equal((await call("Guest", "PUT", "/api/workspaces/team-seen", { workspace_id: WS, since: 1, ids: [] })).status, 403);
});
