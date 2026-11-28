import assert from "node:assert/strict";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import { createTools, type Fetcher } from "../src/tools.js";

const backend = "http://vervet.test";
function harness(response: unknown = {}) {
  const calls: Array<{ url: string; method: string }> = [];
  const fetcher: Fetcher = async (input, init) => {
    calls.push({ url: String(input), method: init?.method ?? "GET" });
    return new Response(JSON.stringify(response), { status: 200, headers: { "content-type": "application/json" } });
  };
  const tools = createTools(backend, undefined, 1000, fetcher);
  return { calls, run: async (name: string, input: Record<string, unknown>) => {
    const tool = tools.find((item) => item.name === name);
    assert.ok(tool, `tool ${name} exists`);
    return tool.handler(tool.inputSchema.parse(input) as Record<string, unknown>);
  } };
}

test("every tool uses its documented backend path and method", async () => {
  const cases = [
    ["vervet_list_threats", { limit: 8 }, "GET", "/api/v1/analysis/threats?limit=8&offset=0", { threats: [] }],
    ["vervet_get_host", { ip: "192.0.2.1" }, "GET", "/api/v1/analysis/threats/192.0.2.1", {}],
    ["vervet_list_beacons", { limit: 7 }, "GET", "/api/v1/hunt/beacons?limit=7&offset=0", { beacons: [] }],
    ["vervet_list_dns_threats", { limit: 6 }, "GET", "/api/v1/hunt/dns/threats", { summary: {} }],
    ["vervet_host_deep_dive", { ip: "192.0.2.2" }, "GET", "/api/v1/hosts/192.0.2.2/deep-dive", {}],
    ["vervet_list_cases", { limit: 5 }, "GET", "/api/v1/cases", []],
    ["vervet_get_case", { case_id: "case-1" }, "GET", "/api/v1/cases/case-1", { findings: [], iocs: [] }],
    ["vervet_export_case_evidence", { case_id: "case-1" }, "POST", "/api/v1/cases/case-1/export?format=evidence-record", {}],
  ] as const;
  for (const [name, input, method, path, body] of cases) {
    const h = harness(body);
    await h.run(name, input);
    assert.deepEqual(h.calls, [{ url: `${backend}${path}`, method }], name);
  }
});

test("backend authorization, missing data, and server errors preserve HTTP status", async () => {
  for (const status of [401, 404, 503]) {
    const fetcher: Fetcher = async () => new Response("backend detail", { status });
    const [tool] = createTools(backend, undefined, 1000, fetcher);
    await assert.rejects(tool.handler({ limit: 10 }), new RegExp(`HTTP ${status}`));
  }
});

test("error responses never echo the API key", async () => {
  const marker = ["credential", "marker", "never-return-this"].join("-");
  const fetcher: Fetcher = async (_input, init) => {
    assert.equal(new Headers(init?.headers).get("X-API-Key"), marker);
    return new Response(JSON.stringify({ detail: `rejected ${marker}` }), { status: 401 });
  };
  const [tool] = createTools(backend, marker, 1000, fetcher);
  await assert.rejects(tool.handler({ limit: 10 }), (error: unknown) => {
    assert.match(String(error), /HTTP 401/);
    assert.doesNotMatch(String(error), new RegExp(marker));
    return true;
  });
});

test("path identifiers are validated and list limits are bounded", async () => {
  const h = harness({ threats: [] });
  await assert.rejects(h.run("vervet_get_host", { ip: "192.0.2.1/../../x" }));
  await assert.rejects(h.run("vervet_get_case", { case_id: "../secret" }));
  await assert.rejects(h.run("vervet_list_beacons", { limit: 101 }));
  assert.equal(h.calls.length, 0);
});

test("MCP protocol lists all tools with read-only annotations", async () => {
  const server = createServer(backend, undefined, 1000);
  const client = new Client({ name: "vervet-test", version: "0.1.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((item) => item.name).sort(), [
      "vervet_export_case_evidence", "vervet_get_case", "vervet_get_host", "vervet_host_deep_dive",
      "vervet_list_beacons", "vervet_list_cases", "vervet_list_dns_threats", "vervet_list_threats",
    ]);
    assert.ok(tools.every((item) => item.annotations?.readOnlyHint === true && item.annotations?.openWorldHint === false));
  } finally {
    await client.close();
    await server.close();
  }
});

test("backend HTTP errors are returned as MCP tool errors", async () => {
  for (const status of [401, 404, 503]) {
    const fetcher: Fetcher = async () => new Response("backend detail", { status });
    const server = createServer(backend, undefined, 1000, fetcher);
    const client = new Client({ name: "vervet-test", version: "0.1.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const result = await client.callTool({ name: "vervet_list_threats", arguments: { limit: 10 } });
      assert.equal(result.isError, true);
      assert.match(JSON.stringify(result.content), new RegExp(`HTTP ${status}`));
    } finally {
      await client.close();
      await server.close();
    }
  }
});
