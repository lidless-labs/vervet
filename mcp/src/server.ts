import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createTools, type Fetcher } from "./tools.js";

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
