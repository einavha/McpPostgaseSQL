import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { configureAuth, scope } from "./auth.mjs";
import { openDatabase, readRows, schemaQuery } from "./database.mjs";
import { adminTokens } from "./tokens.mjs";
import { connectUpstream } from "./upstream.mjs";
import { registerWriteTools } from "./write-tools.mjs";

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error("Missing " + name);
  return value;
}

const publicUrl = new URL(required("MCP_PUBLIC_ORIGIN"));
const local = publicUrl.protocol === "http:" && ["localhost", "127.0.0.1"].includes(publicUrl.hostname);
if (publicUrl.href !== publicUrl.origin + "/" || !(local || publicUrl.protocol === "https:")) {
  throw new Error("MCP_PUBLIC_ORIGIN must be an HTTPS origin (HTTP loopback for local testing).");
}
const callback = new URL(required("MCP_CHATGPT_CALLBACK"));
if (callback.protocol !== "https:" && !(local && callback.origin === publicUrl.origin)) {
  throw new Error("Set MCP_CHATGPT_CALLBACK to the HTTPS redirect URL shown by ChatGPT.");
}
const clientSecret = required("MCP_CLIENT_SECRET");
if (clientSecret.length < 32) throw new Error("Use a random MCP_CLIENT_SECRET of at least 32 characters.");
const databaseUrl = required("MCP_DATABASE_URL");
const db = openDatabase(databaseUrl);
db.on("error", () => console.error("PostgreSQL idle connection closed unexpectedly."));
const app = express();
app.disable("x-powered-by");
if (!local) app.set("trust proxy", 1);
const { authorize, oauthRoutes } = configureAuth(app, {
  origin: publicUrl.origin, callback: callback.href, clientSecret, db,
  stateDirectory: required("MCP_STATE_DIR"), tokens: adminTokens(required("MCP_ADMIN_TOKENS")),
});
const upstream = await connectUpstream(databaseUrl);
// A fresh deployment or a worker failure must restart the pair together.
upstream.onclose = () => process.exit(1);
const { tools: upstreamTools } = await upstream.listTools();
const toolDefinitions = upstreamTools.map(tool => ({
  tool,
  inputSchema: z.fromJSONSchema(tool.inputSchema),
}));
app.use("/mcp", (req, res, next) => {
  if (req.headers.origin && ![publicUrl.origin, "https://chatgpt.com"].includes(req.headers.origin)) {
    return res.sendStatus(403);
  }
  next();
}, authorize);
app.post("/mcp", express.json({ limit: "96kb" }), async (req, res) => {
  const method = req.body?.method;
  if (method === "initialize" || method === "tools/list") {
    res.on("finish", () => console.info("MCP", method, res.statusCode));
  }
  const server = new McpServer({ name: "starschool-postgresql", version: "1.0.0" });
  registerWriteTools(server, db, res.locals, publicUrl.origin + "/.well-known/oauth-protected-resource/mcp");
  const policy = {
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    _meta: { securitySchemes: [{ type: "oauth2", scopes: [scope] }] },
  };
  for (const { tool, inputSchema } of toolDefinitions) {
    server.registerTool(tool.name, {
      title: tool.title, description: tool.description, inputSchema,
      annotations: tool.annotations, _meta: { ...tool._meta, ...policy._meta },
    }, (args, context) => upstream.callTool({ name: tool.name, arguments: args }, undefined, { signal: context.signal }));
  }
  async function query(sql, limit, values) {
    try {
      const result = await readRows(db, res.locals.accountId, sql, limit, values);
      return { content: [{ type: "text", text: JSON.stringify(result) }], structuredContent: result };
    } catch (error) {
      const message = /^([24][0-9A-Z]|55|57)[0-9A-Z]{3}$/.test(error.code ?? "")
        ? error.message : "Query unavailable. Check admin access and database connectivity.";
      return { isError: true, content: [{ type: "text", text: message }] };
    }
  }
  server.registerTool("list_columns", {
    ...policy, description: "List database schemas, tables and columns in order. Page with offset.",
    inputSchema: { offset: z.number().int().min(0).default(0) },
  }, ({ offset }) => query(schemaQuery + " OFFSET $1", 250, [offset]));
  server.registerTool("query_postgres", {
    ...policy, description: "Run a single read-only PostgreSQL SELECT, including joins, aggregates and CTEs. Use double quotes for mixed-case identifiers. Results include columns, positional rows and a truncation flag.",
    inputSchema: { sql: z.string().trim().min(1).max(32000), maxRows: z.number().int().min(1).max(250).default(100) },
  }, ({ sql, maxRows }) => query(sql, maxRows));
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => { void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.all("/mcp", (_req, res) => res.set("Allow", "POST").sendStatus(405));
app.use(oauthRoutes);
app.use((error, _req, res, next) => {
  if (res.headersSent) return next(error);
  res.sendStatus(error.status >= 400 && error.status <= 599 ? error.status : 500);
});
app.listen(Number(process.env.PORT ?? 8080), local ? "127.0.0.1" : "0.0.0.0");
