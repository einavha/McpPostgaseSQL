import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";

// Only the authenticated gateway listens on the network. The Python tools share
// its database reader but communicate exclusively over the child's standard I/O.
export async function connectUpstream(databaseUrl) {
  const executable = process.platform === "win32" ? "Scripts/postgres-mcp.exe" : "bin/postgres-mcp";
  const command = fileURLToPath(new URL("./.venv/" + executable, import.meta.url));
  const transport = new StdioClientTransport({
    command, args: ["--transport=stdio", "--access-mode=restricted"],
    env: { DATABASE_URI: databaseUrl, PGOPTIONS: "-c default_transaction_read_only=on", PYTHONUTF8: "1" },
  });
  const client = new Client({ name: "starschool-gateway", version: "1.0.0" });
  await client.connect(transport);
  return client;
}
