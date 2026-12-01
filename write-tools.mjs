import pg from "pg";
import { z } from "zod";
import { scope, writeScope } from "./auth.mjs";
import { isAdmin } from "./database.mjs";

const identifier = z.string().min(1).refine(
  name => !name.includes("\0") && Buffer.byteLength(name) <= 63,
  "Use a PostgreSQL identifier of at most 63 bytes.",
);
const columns = z.record(identifier, z.union([z.string(), z.number(), z.boolean(), z.null()]))
  .refine(fields => Object.keys(fields).length > 0, "Specify at least one column.");
const target = {
  schema: identifier.default("public"),
  table: identifier,
};
const filter = {
  where: columns.describe("Match all supplied column values exactly. Use a primary key to select one row."),
  expectedRows: z.number().int().positive().default(1)
    .describe("Expected number of directly affected rows. A mismatch rolls back the operation."),
};

class RowChangeError extends Error {}

async function changeRows(pool, accountId, operation, { schema, table, values, where, expectedRows = 1 }) {
  if (schema.startsWith("pg_") || schema === "information_schema") throw new RowChangeError("Choose an application schema.");
  const relation = pg.escapeIdentifier(schema) + "." + pg.escapeIdentifier(table);
  const params = [];
  function parameter(value) {
    params.push(value);
    return "$" + params.length;
  }
  let sql;
  if (operation === "insert") {
    const names = Object.keys(values).map(pg.escapeIdentifier);
    const placeholders = Object.values(values).map(parameter);
    sql = `INSERT INTO ${relation} (${names.join(", ")}) VALUES (${placeholders.join(", ")})`;
  } else {
    if (operation === "update") {
      const setters = Object.entries(values).map(([name, value]) => pg.escapeIdentifier(name) + " = " + parameter(value));
      sql = `UPDATE ${relation} SET ${setters.join(", ")}`;
    } else {
      sql = `DELETE FROM ${relation}`;
    }
    const predicates = Object.entries(where).map(([name, value]) => pg.escapeIdentifier(name) + " IS NOT DISTINCT FROM " + parameter(value));
    sql += " WHERE " + predicates.join(" AND ");
  }
  const db = await pool.connect();
  try {
    await db.query("BEGIN READ WRITE");
    if (!await isAdmin(db, accountId)) throw new RowChangeError("Active StarSchool admin access required.");
    const result = await db.query({ text: sql, values: params, queryMode: "extended" });
    if (result.rowCount !== expectedRows) {
      throw new RowChangeError(`Expected ${expectedRows} affected rows, got ${result.rowCount}. The operation was rolled back.`);
    }
    await db.query("COMMIT");
    return { affectedRows: result.rowCount };
  } finally {
    // Closing the connection also rolls back any transaction that did not commit.
    db.release(true);
  }
}

export function registerWriteTools(server, pool, { accountId, canWrite }, discovery) {
  const scopes = [scope, writeScope];
  function register(operation, name, description, inputSchema) {
    server.registerTool(name, {
      description, inputSchema,
      annotations: { readOnlyHint: false, destructiveHint: operation !== "insert", idempotentHint: false, openWorldHint: false },
      _meta: { securitySchemes: [{ type: "oauth2", scopes }] },
    }, async args => {
      if (!canWrite) return {
        isError: true, content: [{ type: "text", text: "Reconnect as an admin and allow read and write access." }],
        _meta: { "mcp/www_authenticate": [`Bearer error="insufficient_scope", resource_metadata="${discovery}", scope="${scopes.join(" ")}"`] },
      };
      try {
        const result = await changeRows(pool, accountId, operation, args);
        return { content: [{ type: "text", text: JSON.stringify(result) }], structuredContent: result };
      } catch (error) {
        const message = error instanceof RowChangeError || /^(22|23|40|42|55)[0-9A-Z]{3}$/.test(error.code ?? "")
          ? error.message : "Could not confirm the change. Check the target rows before retrying.";
        return { isError: true, content: [{ type: "text", text: message }] };
      }
    });
  }
  register("insert", "insert_row", "Insert one row with the supplied column values. Omitted columns use their database defaults.",
    { ...target, values: columns });
  register("update", "update_rows", "Update matching rows. Set expectedRows explicitly for a multi-row change.",
    { ...target, values: columns, ...filter });
  register("delete", "delete_rows", "Delete matching rows. Database cascades and triggers apply. Set expectedRows explicitly for a multi-row delete.",
    { ...target, ...filter });
}
