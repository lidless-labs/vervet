import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createTools, type Fetcher } from "./tools.js";

export function validateVervetUrl(value: string | undefined): string {
  const input = (value ?? "http://localhost:8000").trim();
  let parsed: URL;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error("VERVET_URL must be a valid absolute HTTP or HTTPS URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("VERVET_URL must use the HTTP or HTTPS protocol");
  }
  if (parsed.username || parsed.password) {
    throw new Error("VERVET_URL must not include credentials. Use VERVET_API_KEY instead");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("VERVET_URL must not include a query string or fragment");
  }
  return parsed.toString().replace(/\/+$/, "");
}

export function createServer(url: string, apiKey: string | undefined, timeout: number, fetcher?: Fetcher): McpServer {
  const server = new McpServer({ name: "vervet", version: "0.1.0" });
  for (const tool of createTools(url, apiKey, timeout, fetcher)) {
    server.registerTool(tool.name, {
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: { readOnlyHint: true, openWorldHint: false },
    }, async (input) => {
      try {
        const result = await tool.handler(input as Record<string, unknown>);
        return { content: [{ type: "text", text: JSON.stringify(result) }] };
      } catch (error) {
        return { isError: true, content: [{ type: "text", text: error instanceof Error ? error.message : "Vervet backend request failed" }] };
      }
    });
  }
  return server;
}
