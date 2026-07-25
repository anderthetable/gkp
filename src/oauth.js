import { Router } from "express";
import { randomBytes, createHash } from "node:crypto";

/**
 * Mini servidor OAuth 2.1 "de un solo usuario" para proteger el MCP.
 *
 * - Un único usuario: tú. Login con usuario/contraseña definidos en .env.
 * - Soporta Dynamic Client Registration (Claude se auto-registra al conectar).
 * - Soporta PKCE (obligatorio en el spec de MCP).
 * - Todo en memoria: si reinicias el servidor, las sesiones OAuth activas
 *   se pierden y Claude te pedirá reconectar el conector (normal en un
 *   proyecto personal, no supone ningún problema).
 */

const clients = new Map(); // client_id -> { redirect_uris }
const authCodes = new Map(); // code -> { client_id, redirect_uri, code_challenge, expires }
const accessTokens = new Map(); // token -> { expires }
const refreshTokens = new Map(); // token -> valid

const ADMIN_USER = process.env.MCP_ADMIN_USER;
const ADMIN_PASS = process.env.MCP_ADMIN_PASSWORD;

function randomToken() {
  return randomBytes(32).toString("hex");
}

function base64url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function createOAuthRouter(baseUrl) {
  const router = Router();

  // --- Metadata que Claude usa para descubrir los endpoints ---
  router.get("/.well-known/oauth-authorization-server", (req, res) => {
    res.json({
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/authorize`,
      token_endpoint: `${baseUrl}/token`,
      registration_endpoint: `${baseUrl}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
    });
  });

  // --- Dynamic Client Registration: Claude se registra solo la 1ª vez ---
  router.post("/register", (req, res) => {
    const { redirect_uris, client_name } = req.body;
    const client_id = randomToken();
    clients.set(client_id, { redirect_uris, client_name });
    res.status(201).json({
      client_id,
      redirect_uris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    });
  });

  // --- Pantalla de login (formulario simple con usuario/contraseña) ---
  router.get("/authorize", (req, res) => {
    const { client_id, redirect_uri, state, code_challenge, code_challenge_method } = req.query;

    if (!clients.has(client_id)) {
      return res.status(400).send("client_id desconocido");
    }

    res.send(`
      <html>
        <body style="font-family: sans-serif; max-width: 320px; margin: 80px auto;">
          <h2>Autorizar acceso a Keyword Planner MCP</h2>
          <form method="POST" action="/authorize">
            <input type="hidden" name="client_id" value="${client_id}" />
            <input type="hidden" name="redirect_uri" value="${redirect_uri}" />
            <input type="hidden" name="state" value="${state ?? ""}" />
            <input type="hidden" name="code_challenge" value="${code_challenge}" />
            <input type="hidden" name="code_challenge_method" value="${code_challenge_method}" />
            <p><input name="user" placeholder="Usuario" style="width:100%;padding:8px" /></p>
            <p><input name="pass" type="password" placeholder="Contraseña" style="width:100%;padding:8px" /></p>
            <button type="submit" style="width:100%;padding:10px">Entrar</button>
          </form>
        </body>
      </html>
    `);
  });

  // --- Procesa el login y devuelve el código de autorización ---
  router.post("/authorize", (req, res) => {
    const { user, pass, client_id, redirect_uri, state, code_challenge, code_challenge_method } = req.body;

    if (user !== ADMIN_USER || pass !== ADMIN_PASS) {
      return res.status(401).send("Usuario o contraseña incorrectos. <a href='javascript:history.back()'>Volver</a>");
    }

    const code = randomToken();
    authCodes.set(code, {
      client_id,
      redirect_uri,
      code_challenge,
      code_challenge_method,
      expires: Date.now() + 5 * 60 * 1000, // 5 min
    });

    const url = new URL(redirect_uri);
    url.searchParams.set("code", code);
    if (state) url.searchParams.set("state", state);
    res.redirect(url.toString());
  });

  // --- Canje de código (o refresh_token) por access_token ---
  router.post("/token", (req, res) => {
    const { grant_type } = req.body;

    if (grant_type === "authorization_code") {
      const { code, redirect_uri, code_verifier } = req.body;
      const entry = authCodes.get(code);

      if (!entry || entry.expires < Date.now() || entry.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: "invalid_grant" });
      }

      // Verificación PKCE
      const expectedChallenge = base64url(createHash("sha256").update(code_verifier).digest());
      if (expectedChallenge !== entry.code_challenge) {
        return res.status(400).json({ error: "invalid_grant", error_description: "PKCE inválido" });
      }

      authCodes.delete(code);

      const access_token = randomToken();
      const refresh_token = randomToken();
      accessTokens.set(access_token, { expires: Date.now() + 60 * 60 * 1000 });
      refreshTokens.set(refresh_token, true);

      return res.json({
        access_token,
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token,
      });
    }

    if (grant_type === "refresh_token") {
      const { refresh_token } = req.body;
      if (!refreshTokens.has(refresh_token)) {
        return res.status(400).json({ error: "invalid_grant" });
      }
      const access_token = randomToken();
      accessTokens.set(access_token, { expires: Date.now() + 60 * 60 * 1000 });
      return res.json({ access_token, token_type: "Bearer", expires_in: 3600 });
    }

    res.status(400).json({ error: "unsupported_grant_type" });
  });

  return router;
}

// --- Middleware para proteger /mcp con el access_token emitido arriba ---
export function requireOAuth(req, res, next) {
  const header = req.headers["authorization"] || "";
  const token = header.replace(/^Bearer\s+/i, "");
  const entry = accessTokens.get(token);

  if (!entry || entry.expires < Date.now()) {
    res.set("WWW-Authenticate", 'Bearer realm="mcp"');
    return res.status(401).json({ error: "invalid_token" });
  }
  next();
}
