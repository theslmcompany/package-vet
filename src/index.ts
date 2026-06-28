import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import express, { Request, Response } from "express";
import { randomUUID } from "crypto";
import { AnalyzeInputSchema, TyposquatInputSchema, VetInputSchema } from "./types.js";
import { analyzePackage, vetDependencies, screenTyposquat } from "./analyze.js";

const transports: { [sessionId: string]: StreamableHTTPServerTransport | undefined } = {};

function errorResult(message: string) {
  return { content: [{ type: "text" as const, text: JSON.stringify({ error: message }) }] };
}

function okResult(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data) }] };
}

function createMcpServer(): McpServer {
  const server = new McpServer({
    name: "package-vet",
    version: "1.0.0",
  });

  // Stateless tools — analysis is derived fresh from upstream registries each call
  // (with a short-lived per-process cache). No per-session mutable state needed.

  server.registerTool(
    "analyze_package",
    {
      title: "Analyze Package",
      description:
        "Vet a single package before installing it. Returns the safest version to install plus a verdict (allow/warn/block) covering slopsquatting/typosquatting, known vulnerabilities (OSV + npm audit), package age, adoption, maintainers, install scripts, and deprecation. Call this BEFORE running an install.",
      inputSchema: AnalyzeInputSchema.shape,
    },
    async ({ name, range, ecosystem }) => {
      try {
        return okResult(await analyzePackage(ecosystem, name, range));
      } catch (err: unknown) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    }
  );

  server.registerTool(
    "vet_dependencies",
    {
      title: "Vet Dependencies",
      description:
        "Batch-vet many packages at once. Accepts a manifest dependencies map (e.g. package.json `dependencies`) or an explicit list of { name, range }. Returns a per-package risk report and a worst-wins overall verdict. Use before installing a whole dependency set.",
      inputSchema: VetInputSchema.shape,
    },
    async ({ dependencies, packages, ecosystem }) => {
      try {
        return okResult(await vetDependencies({ ecosystem, dependencies, packages }));
      } catch (err: unknown) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    }
  );

  server.registerTool(
    "check_typosquat",
    {
      title: "Check Typosquat",
      description:
        "Cheap name-only screen for slopsquatting/typosquatting. Compares the name against a bundled list of popular packages (edit distance) with a live fallback. Use to quickly sanity-check a package name an agent produced.",
      inputSchema: TyposquatInputSchema.shape,
    },
    async ({ name, ecosystem }) => {
      try {
        return okResult(await screenTyposquat(ecosystem, name));
      } catch (err: unknown) {
        return errorResult(err instanceof Error ? err.message : String(err));
      }
    }
  );

  return server;
}

async function main() {
  const app = express();
  const port = Number(process.env.PORT) || 9006;

  app.use(express.json());

  app.get("/health", (_req, res) => res.json({ status: "ok" }));

  app.post("/mcp", async (req: Request, res: Response) => {
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    let transport: StreamableHTTPServerTransport;

    if (sessionId && transports[sessionId]) {
      transport = transports[sessionId]!;
    } else if (!sessionId && isInitializeRequest(req.body)) {
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (id) => {
          transports[id] = transport;
        },
      });
      transport.onclose = () => {
        if (transport.sessionId) delete transports[transport.sessionId];
      };
      const server = createMcpServer();
      await server.connect(transport);
    } else {
      res.status(400).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Bad Request: No valid session." },
        id: null,
      });
      return;
    }

    await transport.handleRequest(req, res, req.body);
  });

  app.get("/mcp", async (req: Request, res: Response) => {
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    if (!sessionId || !transports[sessionId]) {
      res.status(400).send("Invalid or missing session ID");
      return;
    }
    await transports[sessionId]!.handleRequest(req, res);
  });

  app.delete("/mcp", async (req: Request, res: Response) => {
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    if (!sessionId || !transports[sessionId]) {
      res.status(400).send("Invalid or missing session ID");
      return;
    }
    await transports[sessionId]!.handleRequest(req, res);
  });

  app.listen(port, "0.0.0.0", () => {
    console.log(`Package Vet MCP server running on http://0.0.0.0:${port}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
