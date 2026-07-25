import express from "express";
import { randomUUID } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { GoogleAdsApi } from "google-ads-api";
import { z } from "zod";
import { createOAuthRouter, requireOAuth } from "./oauth.js";
import "dotenv/config";

const BASE_URL = process.env.PUBLIC_URL; // ej: https://tu-proyecto.up.railway.app

// ---- Cliente de Google Ads ----
const adsClient = new GoogleAdsApi({
  client_id: process.env.GOOGLE_ADS_CLIENT_ID,
  client_secret: process.env.GOOGLE_ADS_CLIENT_SECRET,
  developer_token: process.env.GOOGLE_ADS_DEVELOPER_TOKEN,
});

const customer = adsClient.Customer({
  customer_id: process.env.GOOGLE_ADS_CUSTOMER_ID,
  login_customer_id: process.env.GOOGLE_ADS_LOGIN_CUSTOMER_ID,
  refresh_token: process.env.GOOGLE_ADS_REFRESH_TOKEN,
});

// ---- Definición del servidor MCP ----
function buildMcpServer() {
  const server = new McpServer({
    name: "keyword-planner-mcp",
    version: "1.0.0",
  });

  server.registerTool(
    "get_keyword_ideas",
    {
      title: "Obtener ideas de keywords",
      description:
        "Consulta Google Keyword Planner y devuelve volumen de búsqueda, competencia y CPC sugerido para una lista de keywords semilla.",
      inputSchema: {
        keywords: z
          .array(z.string())
          .describe("Lista de keywords semilla, ej: ['desarrollo web valencia']"),
        geoTargetId: z
          .string()
          .default("2724")
          .describe("ID de geo target (2724 = España)"),
        languageId: z
          .string()
          .default("1003")
          .describe("ID de idioma (1003 = Español)"),
      },
    },
    async ({ keywords, geoTargetId, languageId }) => {
      const ideas = await customer.keywordPlanIdeas.generateKeywordIdeas({
        keyword_seed: { keywords },
        geo_target_constants: [`geoTargetConstants/${geoTargetId}`],
        language: `languageConstants/${languageId}`,
        keyword_plan_network: "GOOGLE_SEARCH",
        include_adult_keywords: false,
      });

      const results = ideas.map((idea) => ({
        keyword: idea.text,
        avgMonthlySearches: idea.keyword_idea_metrics?.avg_monthly_searches,
        competition: idea.keyword_idea_metrics?.competition,
        competitionIndex: idea.keyword_idea_metrics?.competition_index,
        lowTopOfPageBidEur:
          (idea.keyword_idea_metrics?.low_top_of_page_bid_micros ?? 0) / 1_000_000,
        highTopOfPageBidEur:
          (idea.keyword_idea_metrics?.high_top_of_page_bid_micros ?? 0) / 1_000_000,
      }));

      return {
        content: [{ type: "text", text: JSON.stringify(results, null, 2) }],
      };
    }
  );

  return server;
}

// ---- App HTTP ----
const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true })); // para el formulario de login

// Rutas OAuth: /.well-known/oauth-authorization-server, /register, /authorize, /token
app.use(createOAuthRouter(BASE_URL));

// Sesiones MCP (una por cliente conectado)
const sessions = new Map();

app.post("/mcp", requireOAuth, async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  let transport;

  if (sessionId && sessions.has(sessionId)) {
    transport = sessions.get(sessionId);
  } else {
    transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => sessions.set(id, transport),
    });
    const server = buildMcpServer();
    await server.connect(transport);
  }

  await transport.handleRequest(req, res, req.body);
});

app.get("/mcp", requireOAuth, async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  const transport = sessions.get(sessionId);
  if (!transport) return res.status(400).send("Sesión inválida");
  await transport.handleRequest(req, res);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`MCP server escuchando en el puerto ${PORT}`);
});
