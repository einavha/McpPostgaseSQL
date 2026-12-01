import express from "express";
import { rateLimit } from "express-rate-limit";
import { Provider, errors } from "oidc-provider";
import { digest } from "./tokens.mjs";
import { isAdmin } from "./database.mjs";
import { openOAuthStore } from "./store.mjs";

export const scope = "database.read";
const clientId = "starschool-chatgpt";

export function configureAuth(app, { origin, callback, clientSecret, stateDirectory, db, tokens }) {
  const resource = origin + "/mcp";
  const discovery = origin + "/.well-known/oauth-protected-resource/mcp";
  const provider = new Provider(origin, {
    ...openOAuthStore(stateDirectory),
    clients: [{
      client_id: clientId, client_secret: clientSecret, redirect_uris: [callback],
      response_types: ["code"], grant_types: ["authorization_code", "refresh_token"],
      token_endpoint_auth_method: "client_secret_post",
    }],
    responseTypes: ["code"],
    clientAuthMethods: ["client_secret_post"],
    scopes: ["openid", "offline_access"],
    pkce: { required: () => true },
    features: {
      devInteractions: { enabled: false },
      resourceIndicators: {
        enabled: true,
        defaultResource: () => resource,
        useGrantedResource: () => true,
        getResourceServerInfo(_ctx, requested) {
          if (requested !== resource) throw new errors.InvalidTarget();
          return { scope, audience: resource, accessTokenTTL: 900 };
        },
      },
    },
    interactions: { url: (_ctx, interaction) => "/connect/" + interaction.uid },
    async findAccount(_ctx, key) {
      const id = tokens.get(key);
      if (id && await isAdmin(db, id)) return { accountId: key, claims: () => ({ sub: key }) };
    },
  });
  provider.proxy = origin.startsWith("https:");

  app.get(["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"], (_req, res) => {
    res.json({ resource, authorization_servers: [origin], scopes_supported: [scope],
      bearer_methods_supported: ["header"], resource_name: "StarSchool PostgreSQL" });
  });
  const connect = "/connect/:uid";
  app.use(connect, (_req, res, next) => {
    res.set({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": `default-src 'none'; form-action 'self' ${new URL(callback).origin}; frame-ancestors 'none'; base-uri 'none'` });
    next();
  });
  function page(res, login, denied = false) {
    res.status(denied ? 403 : 200).type("html").send(`<!doctype html><html lang="en">
      <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <title>Connect ChatGPT to StarSchool</title><main><h1>Connect ChatGPT to StarSchool</h1>
      <p>Allow ChatGPT to read the StarSchool PostgreSQL database with your admin access.</p>
      ${denied ? "<p>The token is invalid or this account lacks admin access.</p>" : ""}
      <form method="post">${login ? '<label>Admin secret token <input type="password" name="token" autocomplete="off" required autofocus></label>' : ""}
      <button type="submit">${login ? "Continue" : "Allow read access"}</button></form></main></html>`);
  }
  app.get(connect, async (req, res) => {
    const { prompt } = await provider.interactionDetails(req, res);
    page(res, prompt.name === "login");
  });
  const limiter = rateLimit({ windowMs: 60_000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false });
  app.post(connect, limiter, express.urlencoded({ extended: false, limit: "2kb" }), async (req, res) => {
    if (req.headers.origin !== origin) return res.sendStatus(403);
    const details = await provider.interactionDetails(req, res);
    if (details.prompt.name === "login") {
      const key = digest(typeof req.body?.token === "string" ? req.body.token : "");
      const id = tokens.get(key);
      if (!id || !await isAdmin(db, id)) return page(res, true, true);
      return provider.interactionFinished(req, res, { login: { accountId: key } }, { mergeWithLastSubmission: false });
    }
    if (details.prompt.name !== "consent") return res.sendStatus(400);
    const grant = details.grantId ? await provider.Grant.find(details.grantId)
      : new provider.Grant({ accountId: details.session.accountId, clientId });
    const { missingOIDCScope, missingResourceScopes } = details.prompt.details;
    if (missingOIDCScope) grant.addOIDCScope(missingOIDCScope.join(" "));
    if (missingResourceScopes?.[resource]) grant.addResourceScope(resource, missingResourceScopes[resource].join(" "));
    await provider.interactionFinished(req, res, { consent: { grantId: await grant.save() } });
  });

  async function authorize(req, res, next) {
    const bearer = /^Bearer ([^\s]+)$/i.exec(req.headers.authorization ?? "")?.[1];
    let key;
    if (bearer?.startsWith("ssmcp_")) {
      key = digest(bearer);
    } else if (bearer) {
      const token = await provider.AccessToken.find(bearer);
      if (token?.aud === resource && token.clientId === clientId && token.scopes.has(scope)
          && await provider.Grant.find(token.grantId)) key = token.accountId;
    }
    const id = tokens.get(key);
    if (!id) {
      res.set("WWW-Authenticate", `Bearer resource_metadata="${discovery}", scope="${scope}"`);
      return res.sendStatus(401);
    }
    if (!await isAdmin(db, id)) return res.sendStatus(403);
    res.locals.accountId = id;
    next();
  }
  return { authorize, oauthRoutes: provider.callback() };
}
