import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function openOAuthStore(directory) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(join(directory, "oauth.sqlite"));
  db.exec(`
    CREATE TABLE IF NOT EXISTS records (
      model TEXT, id TEXT, payload TEXT NOT NULL, expires INTEGER,
      PRIMARY KEY (model, id)
    );
    CREATE INDEX IF NOT EXISTS grants ON records(json_extract(payload, '$.grantId'));
    CREATE INDEX IF NOT EXISTS uids ON records(model, json_extract(payload, '$.uid'));
    CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL);
  `);
  function secret(name, create) {
    const existing = db.prepare("SELECT value FROM secrets WHERE name=?").get(name);
    if (existing) return JSON.parse(existing.value);
    const value = create();
    db.prepare("INSERT INTO secrets VALUES (?, ?)").run(name, JSON.stringify(value));
    return value;
  }
  const cleanup = setInterval(() => db.exec("DELETE FROM records WHERE expires <= unixepoch()"), 60_000);
  cleanup.unref();

  class Adapter {
    constructor(model) { this.model = model; }
    async upsert(id, payload, expiresIn) {
      db.prepare("INSERT OR REPLACE INTO records VALUES (?, ?, ?, unixepoch() + ?)").run(
        this.model, id, JSON.stringify(payload), expiresIn ?? null,
      );
    }
    lookup(key, value) {
      const row = db.prepare(`SELECT payload FROM records WHERE model=? AND ${key} = ?
        AND (expires IS NULL OR expires > unixepoch())`).get(this.model, value);
      return row && JSON.parse(row.payload);
    }
    async find(id) { return this.lookup("id", id); }
    async findByUid(uid) { return this.lookup("json_extract(payload, '$.uid')", uid); }
    async findByUserCode(code) { return this.lookup("json_extract(payload, '$.userCode')", code); }
    async consume(id) {
      db.prepare("UPDATE records SET payload=json_set(payload, '$.consumed', unixepoch()) WHERE model=? AND id=?")
        .run(this.model, id);
    }
    async destroy(id) { db.prepare("DELETE FROM records WHERE model=? AND id=?").run(this.model, id); }
    async revokeByGrantId(id) { db.prepare("DELETE FROM records WHERE json_extract(payload, '$.grantId')=?").run(id); }
  }
  return {
    adapter: Adapter,
    cookies: { keys: [secret("cookie", () => randomBytes(48).toString("base64url"))] },
    jwks: { keys: [secret("signing", () => ({
      ...generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" }),
      use: "sig", alg: "RS256", kid: "starschool-1",
    }))] },
  };
}
