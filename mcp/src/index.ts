import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer, validateVervetUrl } from "./server.js";

const url = validateVervetUrl(process.env.VERVET_URL);
const timeout = Number(process.env.VERVET_TIMEOUT ?? "10000");
if (!Number.isFinite(timeout) || timeout < 1 || timeout > 120000) throw new Error("VERVET_TIMEOUT must be between 1 and 120000 milliseconds");
const server = createServer(url, process.env.VERVET_API_KEY, timeout);
await server.connect(new StdioServerTransport());
