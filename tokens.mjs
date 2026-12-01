import { createHash, randomBytes } from "node:crypto";

export function digest(secret) {
  return createHash("sha256").update(secret).digest("hex");
}

export function adminTokens(json) {
  const entries = Object.entries(JSON.parse(json));
  const ids = new Map();
  for (const [id, hash] of entries) {
    if (!/^[1-9]\d*$/.test(id) || Number(id) > 2147483647 ||
        typeof hash !== "string" || !/^[a-f0-9]{64}$/.test(hash) || ids.has(hash)) {
      throw new Error("MCP_ADMIN_TOKENS must map unique admin IDs to distinct SHA-256 hex digests.");
    }
    ids.set(hash, Number(id));
  }
  return ids;
}

if (import.meta.main) {
  const token = "ssmcp_" + randomBytes(32).toString("base64url");
  console.log("Private admin token:", token);
  console.log("MCP_ADMIN_TOKENS digest:", digest(token));
}
