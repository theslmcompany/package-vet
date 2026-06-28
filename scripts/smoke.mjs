// Smoke test: drives the running server over MCP StreamableHTTP and prints
// each tool result. Usage: node scripts/smoke.mjs  (server must be on :9006)
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const url = new URL(process.env.MCP_URL ?? "http://localhost:9006/mcp");
const client = new Client({ name: "smoke", version: "1.0.0" });
await client.connect(new StreamableHTTPClientTransport(url));

const tools = await client.listTools();
console.log("TOOLS:", tools.tools.map((t) => t.name).join(", "), "\n");

async function call(name, args) {
  const res = await client.callTool({ name, arguments: args });
  const text = res.content?.[0]?.text ?? "";
  console.log(`# ${name}(${JSON.stringify(args)})`);
  try {
    console.log(JSON.stringify(JSON.parse(text), null, 2));
  } catch {
    console.log(text);
  }
  console.log("");
}

await call("analyze_package", { name: "express" });
await call("analyze_package", { name: "reqeust" });
await call("analyze_package", { name: "this-pkg-does-not-exist-xyz123-zzz" });
await call("check_typosquat", { name: "loadsh" });
await call("vet_dependencies", { dependencies: { express: "^4", lodash: "*" } });

await client.close();
process.exit(0);
