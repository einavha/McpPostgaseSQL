# StarSchool PostgreSQL for ChatGPT

This remote MCP service lets a StarSchool admin ask ChatGPT questions across the database. `list_columns` discovers tables and views. `query_postgres` runs one read-only SQL query and supports joins, aggregates and CTEs. Both tools check the current `public."Users"` row for `"UserType" = 99`, verified email and an enabled account.

## Prepare the database reader

Create a dedicated login in the target StarSchool database. Use a fresh role with no memberships, ownership or write grants. For the standard StarSchool schema, run the following as the owner in `psql`.

```sql
CREATE ROLE starschool_mcp_reader LOGIN;
\password starschool_mcp_reader
GRANT CONNECT ON DATABASE starschool TO starschool_mcp_reader;
GRANT USAGE ON SCHEMA public TO starschool_mcp_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO starschool_mcp_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO starschool_mcp_reader;
```

Substitute your database name if it differs. Repeat the schema grants for each additional application schema and set default privileges for each role that creates tables. The login's SELECT grants determine the data visible to ChatGPT, including personal data and authentication fields in readable tables. Use a reader without privileged function grants or elevated privileges inherited from `PUBLIC`.

## Issue an admin token

1. Look up the teammate's numeric ID in StarSchool's `Users` table.
2. Run `node tokens.mjs` in a private terminal. It prints a new secret token and its SHA-256 digest.
3. Put the digest under that admin's ID in `MCP_ADMIN_TOKENS`. Give the original secret token to that admin through your normal secret-sharing channel.

Each admin gets a separate token. To rotate or revoke one, replace or remove that admin's digest and restart the service. This also invalidates OAuth credentials linked to that digest. Disabling or demoting an admin in StarSchool takes effect on the next request.

## Deploy

Use a Node 24 LTS web service with this directory as its root, one instance, a persistent private disk, and an HTTPS hostname. On Render, use `npm ci --omit=dev` as the build command and `npm start` as the start command. The service reads the hosting platform's `PORT` (default 8080). Route traffic through a single trusted TLS reverse proxy that sets the forwarded protocol and client IP. Restrict access to the backend port to that proxy.

| Environment variable | Value |
| --- | --- |
| `MCP_PUBLIC_ORIGIN` | External HTTPS origin, e.g. `https://mcp.example.org` |
| `MCP_DATABASE_URL` | Secret PostgreSQL URI for the reader in the target database. Use TLS with certificate verification for network connections, e.g. `postgresql://starschool_mcp_reader:ENCODED_PASSWORD@db.example.org:5432/starschool?sslmode=verify-full`. |
| `MCP_ADMIN_TOKENS` | JSON object mapping admin IDs to token digests, e.g. `{"42":"<64 lowercase hex digits>"}` |
| `MCP_STATE_DIR` | Private persistent directory outside web content, e.g. `/var/data/starschool-mcp`. It stores OAuth signing keys, grants and sessions. |
| `MCP_CHATGPT_CALLBACK` | Exact OAuth redirect URL shown in the ChatGPT connection setup. |
| `MCP_CLIENT_SECRET` | A separate random OAuth client secret. Generate with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"` and enter the same value in ChatGPT. |

## Connect the teammate's ChatGPT

1. In ChatGPT on the web, open the workspace's custom MCP app/plugin setup. Enter the deployed URL ending in `/mcp`, select **OAuth**, and select predefined client credentials. Use client ID `starschool-chatgpt` and the configured `MCP_CLIENT_SECRET`. Set the displayed callback URL on the service before scanning tools.
2. Scan the tools and complete the StarSchool sign-in prompt with a provisioned admin token. Publish the app to the intended workspace members. Select individual user authorization if the workspace offers a choice.
3. The teammate opens the app, connects with their own admin token, and can ask, for example, “Which five games recorded the most events last week?” The token belongs in the StarSchool sign-in form. Query results appear in the conversation.

Other MCP clients can send the admin token directly in the `Authorization: Bearer <token>` header over HTTPS. ChatGPT uses OAuth authorization code with PKCE and exchanges its code for a scoped access token. [ChatGPT connection and workspace instructions](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) · [OpenAI authentication guide](https://developers.openai.com/plugins/build/auth)

## Verify

An anonymous request to `/mcp` returns HTTP 401 with a protected-resource discovery link. For a connected smoke test, run `SELECT current_database(), current_user, current_setting('transaction_read_only')`; expect the target database, the reader role and `on`. Query output defaults to 100 rows, caps at 250 rows and about 256 KB of row data, and sets `truncated` when additional data exists. Use a narrower projection or an ordered page for larger results.

For the integration test, set `TEST_POSTGRES_URL` to a disposable local PostgreSQL instance with database-creation privileges, run `npm ci`, then `node --test`. The test creates and removes a uniquely named fixture database and exercises OAuth, direct token access, cross-schema reads, write rejection and admin revocation.
