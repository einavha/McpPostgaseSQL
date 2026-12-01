import pg from "pg";

export function openDatabase(connectionString) {
  return new pg.Pool({
    connectionString,
    application_name: "starschool-chatgpt",
    max: 4,
    connectionTimeoutMillis: 5000,
    statement_timeout: 10000,
    idle_in_transaction_session_timeout: 15000,
    options: "-c default_transaction_read_only=on",
  });
}

export async function isAdmin(connection, accountId) {
  const result = await connection.query(
    'SELECT 1 FROM public."Users" WHERE "Id" = $1 AND "UserType" = 99 AND NOT "Disabled" AND "EmailVerified"',
    [accountId],
  );
  return result.rowCount === 1;
}

export const schemaQuery = `
  SELECT table_schema, table_name, column_name, data_type
  FROM information_schema.columns
  WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
    AND table_schema !~ '^pg_(temp|toast)'
  ORDER BY table_schema, table_name, ordinal_position`;

export async function readRows(pool, accountId, sql, maxRows, values = []) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN READ ONLY");
    if (!await isAdmin(db, accountId)) throw new Error("Active StarSchool admin access required.");

    // PostgreSQL parses a single cursor query. Extended protocol rejects stacked statements.
    await db.query({ text: "DECLARE report NO SCROLL CURSOR FOR " + sql, values, queryMode: "extended" });
    const rows = [];
    let bytes = 0;
    let columns = [];
    for (;;) {
      const batch = Math.min(16, maxRows + 1 - rows.length);
      const result = await db.query({ text: `FETCH FORWARD ${batch} FROM report`, rowMode: "array" });
      columns = result.fields.map(field => field.name);
      for (const row of result.rows) {
        bytes += Buffer.byteLength(JSON.stringify(row));
        if (bytes > 256_000 || rows.length === maxRows) return { columns, rows, truncated: true };
        rows.push(row);
      }
      if (result.rowCount < batch) return { columns, rows, truncated: false };
    }
  } finally {
    // Closing rolls back the transaction and discards any session-local state.
    db.release(true);
  }
}
