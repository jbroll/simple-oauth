import { createServer } from "node:http";
import { protectedResourceHandler, requireBearer, userCheckHandler } from "../kit/resource-server.js";

const issuer = process.env.ISSUER ?? "http://127.0.0.1:9000";
const resource = process.env.RESOURCE ?? "http://127.0.0.1:9100/mcp";
const port = Number(process.env.PORT ?? 9100);
const path = new URL(resource).pathname;
const allowed = new Set((process.env.ALLOWED_USERS ?? "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));

const metadata = protectedResourceHandler({ resource, issuer });
const userCheck = userCheckHandler({ resource, issuer, isAllowed: (email) => allowed.has(email) });

const whoami = {
  name: "whoami",
  description: "Returns the signed-in user and client from the access token.",
  inputSchema: { type: "object", properties: {} },
};

function reply(id: unknown, result: unknown, error?: { code: number; message: string }) {
  return JSON.stringify({ jsonrpc: "2.0", id, ...(error ? { error } : { result }) });
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  if (metadata(req, res) || userCheck(req, res)) return;
  if (url.pathname !== path) {
    res.writeHead(404).end();
    return;
  }
  if (req.method !== "POST") {
    res.writeHead(405, { Allow: "POST" }).end();
    return;
  }
  const claims = await requireBearer(req, res, { resource, issuer });
  if (!claims) return;

  let body = "";
  for await (const chunk of req) body += chunk;
  let msg: { id?: unknown; method?: string; params?: { name?: string; protocolVersion?: string } };
  try {
    msg = JSON.parse(body);
  } catch {
    res.writeHead(400, { "Content-Type": "application/json" }).end(reply(null, null, { code: -32700, message: "Parse error" }));
    return;
  }

  let out: string;
  switch (msg.method) {
    case "notifications/initialized":
      res.writeHead(202).end();
      return;
    case "initialize":
      out = reply(msg.id, {
        protocolVersion: msg.params?.protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: "stub", version: "0" },
      });
      break;
    case "tools/list":
      out = reply(msg.id, { tools: [whoami] });
      break;
    case "tools/call":
      out =
        msg.params?.name === "whoami"
          ? reply(msg.id, { content: [{ type: "text", text: `sub=${claims.sub} client_id=${claims.client_id}` }] })
          : reply(msg.id, null, { code: -32602, message: "Unknown tool" });
      break;
    default:
      out = reply(msg.id, null, { code: -32601, message: "Method not found" });
  }
  res.writeHead(200, { "Content-Type": "application/json" }).end(out);
}).listen(port, "127.0.0.1", () => console.log(`stub MCP on ${resource}`));
