import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { digest } from "../tokens.mjs";

test("admin OAuth scopes, row changes, read-only queries and live revocation", {
  skip: !process.env.TEST_POSTGRES_URL, timeout: 180000,
}, async t => {
  const fixture = new pg.Client({ connectionString: process.env.TEST_POSTGRES_URL });
  await fixture.connect();
  const database = "mcp_test_" + randomBytes(8).toString("hex");
  await fixture.query("CREATE DATABASE " + database);
  const fixtureUrl = new URL(process.env.TEST_POSTGRES_URL);
  fixtureUrl.pathname = "/" + database;
  const owner = new pg.Client({ connectionString: fixtureUrl.href });
  await owner.connect();
  const directory = await mkdtemp(join(tmpdir(), "starschool-mcp-"));
  let child;
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) {
      const stopped = once(child, "exit");
      child.kill();
      await stopped;
    }
    await owner.end();
    await fixture.query("DROP DATABASE " + database + " WITH (FORCE)");
    await fixture.end();
    await rm(directory, { recursive: true, force: true });
  });
  await owner.query(`CREATE TABLE "Users" ("Id" int, "UserType" int, "Disabled" boolean, "EmailVerified" boolean);
    INSERT INTO "Users" VALUES (1,99,false,true),(2,1,false,true);
    CREATE SCHEMA lessons; CREATE TABLE lessons.sample (id int);
    INSERT INTO lessons.sample VALUES (1),(2)`);
  const listener = createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  const origin = "http://127.0.0.1:" + port;
  const callback = origin + "/callback";
  const resource = origin + "/mcp";
  const secret = "ssmcp_" + randomBytes(32).toString("base64url");
  const member = "ssmcp_" + randomBytes(32).toString("base64url");
  const clientSecret = randomBytes(32).toString("base64url");
  child = spawn(process.execPath, ["server.mjs"], {
    cwd: new URL("../", import.meta.url), stdio: ["ignore", "inherit", "inherit"],
    env: { ...process.env, PORT: String(port), MCP_PUBLIC_ORIGIN: origin, MCP_CHATGPT_CALLBACK: callback,
      MCP_CLIENT_SECRET: clientSecret, MCP_DATABASE_URL: fixtureUrl.href, MCP_STATE_DIR: directory,
      MCP_ADMIN_TOKENS: JSON.stringify({ 1: digest(secret), 2: digest(member) }) },
  });
  let metadata;
  const startupDeadline = Date.now() + 90000;
  while (Date.now() < startupDeadline) {
    try { metadata = await (await fetch(origin + "/.well-known/oauth-authorization-server")).json(); break; }
    catch { if (child.exitCode !== null) throw new Error("Service exited"); await delay(80); }
  }
  assert.ok(metadata, "OAuth discovery did not become available within 90 seconds");
  assert.equal(metadata.issuer, origin);
  const call = bearer => fetch(resource, { headers: bearer ? { Authorization: "Bearer " + bearer } : {} });
  assert.equal((await call()).status, 401);
  assert.equal((await call(member)).status, 403);
  assert.equal((await call(secret)).status, 405); // Authenticated GET on a POST-only endpoint
  const cookies = new Map();
  async function browser(url, data) {
    const headers = { cookie: [...cookies].map(([k,v]) => k + "=" + v).join("; "), origin };
    const response = await fetch(url, { headers, redirect: "manual",
      method: data ? "POST" : "GET", body: data && new URLSearchParams(data) });
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0];
      const eq = pair.indexOf("=");
      cookies.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
    return response;
  }
  async function exchange(params) {
    const response = await fetch(metadata.token_endpoint, { method: "POST", body: new URLSearchParams({
      client_id: "starschool-chatgpt", client_secret: clientSecret, resource, ...params,
    }) });
    const result = await response.json();
    assert.equal(response.status, 200, result.error_description);
    return result;
  }
  async function link(requestedScope) {
    const verifier = randomBytes(32).toString("base64url");
    const auth = new URL(metadata.authorization_endpoint);
    auth.search = new URLSearchParams({ client_id: "starschool-chatgpt", response_type: "code",
      redirect_uri: callback, resource, scope: "openid offline_access " + requestedScope, prompt: "consent",
      code_challenge_method: "S256", code_challenge: createHash("sha256").update(verifier).digest("base64url") });
    let url = auth;
    for (let step = 0; step < 12 && url.pathname !== "/callback"; step++) {
      let response = await browser(url);
      if (response.status === 200) {
        assert.match(url.pathname, /^\/connect\//);
        // Browsers need this policy to include Origin on the same-origin HTML form POST.
        assert.equal(response.headers.get("referrer-policy"), "same-origin");
        const html = await response.text();
        const login = html.includes('name="token"');
        if (!login) assert.ok(html.includes(requestedScope.includes("database.write") ? "Allow read and write access" : "Allow read access"));
        if (login) assert.equal((await browser(url, { token: member })).status, 403);
        response = await browser(url, login ? { token: secret } : {});
      }
      assert.ok([302,303].includes(response.status), await response.text());
      url = new URL(response.headers.get("location"), origin);
    }
    assert.ok(url.searchParams.get("code"), url.searchParams.get("error_description") ?? "missing code");
    return exchange({ grant_type: "authorization_code", code: url.searchParams.get("code"),
      redirect_uri: callback, code_verifier: verifier });
  }
  const linked = await link("database.read");
  const renewed = await exchange({ grant_type: "refresh_token", refresh_token: linked.refresh_token });
  const client = new Client({ name: "fixture", version: "1" });
  await client.connect(new StreamableHTTPClientTransport(new URL(resource), {
    requestInit: { headers: { Authorization: "Bearer " + renewed.access_token } },
  }));
  try {
    const tools = (await client.listTools()).tools;
    assert.ok(tools.some(tool => tool.name === "list_schemas"));
    assert.equal(tools.find(tool => tool.name === "execute_sql")?.annotations?.readOnlyHint, true);
    const upstreamQuery = sql => client.callTool({ name: "execute_sql", arguments: { sql } });
    const result = await upstreamQuery("SELECT count(*) AS total FROM lessons.sample");
    assert.ok(!result.isError);
    assert.match(result.content[0].text, /total.*2/);
    assert.equal((await upstreamQuery("DELETE FROM lessons.sample")).isError, true);
    const schema = await client.callTool({ name: "list_columns", arguments: {} });
    assert.ok(schema.structuredContent.rows.some(row => row[0] === "lessons" && row[1] === "sample"));
    const query = sql => client.callTool({ name: "query_postgres", arguments: { sql, maxRows: 1 } });
    const joined = await query('WITH counts AS (SELECT count(*) FROM lessons.sample JOIN "Users" ON "Id" = id) SELECT * FROM counts');
    assert.deepEqual(joined.structuredContent.rows, [["2"]]);
    assert.equal((await query("SELECT * FROM lessons.sample")).structuredContent.truncated, true);
    for (const sql of ["DELETE FROM lessons.sample", "SELECT 1; SELECT 2", "WITH changed AS (DELETE FROM lessons.sample RETURNING id) SELECT * FROM changed"]) {
      assert.equal((await query(sql)).isError, true);
    }
    const target = { schema: "lessons", table: "sample" };
    const change = (connection, name, args) => connection.callTool({ name, arguments: { ...target, ...args } });
    const denied = await change(client, "insert_row", { values: { id: 3 } });
    assert.ok(denied.isError);
    assert.match(denied._meta["mcp/www_authenticate"][0], /database.write/);
    const writeToken = await link("database.read database.write");
    const writer = new Client({ name: "write-fixture", version: "1" });
    await writer.connect(new StreamableHTTPClientTransport(new URL(resource), {
      requestInit: { headers: { Authorization: "Bearer " + writeToken.access_token } },
    }));
    t.after(() => writer.close());
    assert.equal(tools.find(tool => tool.name === "delete_rows").annotations.destructiveHint, true);
    assert.deepEqual((await change(writer, "insert_row", { values: { id: 2 } })).structuredContent, { affectedRows: 1 });
    assert.ok((await change(writer, "delete_rows", { where: { id: 2 } })).isError);
    assert.ok((await change(writer, "delete_rows", { where: {} })).isError);
    assert.deepEqual((await change(writer, "update_rows", { where: { id: 2 }, values: { id: 3 }, expectedRows: 2 })).structuredContent,
      { affectedRows: 2 });
    assert.deepEqual((await change(writer, "delete_rows", { where: { id: 3 }, expectedRows: 2 })).structuredContent, { affectedRows: 2 });
    assert.deepEqual((await owner.query("SELECT id FROM lessons.sample")).rows, [{ id: 1 }]);
    assert.ok((await change(client, "delete_rows", { where: { id: 1 } })).isError);
    await owner.query('UPDATE "Users" SET "Disabled" = true WHERE "Id" = 1');
    assert.equal((await call(writeToken.access_token)).status, 403);
    assert.equal((await call(renewed.access_token)).status, 403);
    await owner.query('UPDATE "Users" SET "Disabled" = false, "UserType" = 1 WHERE "Id" = 1');
    assert.equal((await call(secret)).status, 403);
    assert.equal((await call(renewed.access_token)).status, 403);
  } finally { await client.close(); }
});
