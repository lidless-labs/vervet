import assert from "node:assert/strict";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer, validateVervetUrl } from "../src/server.js";
import { createTools, type Fetcher, type ToolDefinition } from "../src/tools.js";

const backend = "http://vervet.test";
type Call = { url: string; method: string };
function harness(response: unknown = {}, options: { timeout?: number; fetcher?: Fetcher } = {}) {
  const calls: Call[] = [];
  const fetcher: Fetcher = options.fetcher ?? (async (input, init) => {
    calls.push({ url: String(input), method: init?.method ?? "GET" });
    return new Response(JSON.stringify(response), { status: 200, headers: { "content-type": "application/json" } });
  });
  const tools = createTools(backend, undefined, options.timeout ?? 1000, fetcher);
  return {
    calls,
    tools,
    run: async (name: string, input: Record<string, unknown>) => {
      const tool = tools.find((item) => item.name === name);
      assert.ok(tool, `tool ${name} exists`);
      return tool.handler(tool.inputSchema.parse(input) as Record<string, unknown>);
    },
  };
}

function toolFor(tools: ToolDefinition[], name: string): ToolDefinition {
  const tool = tools.find((item) => item.name === name);
  assert.ok(tool, `tool ${name} exists`);
  return tool;
}

test("each tool calls its documented path and method", async () => {
  const routes = [
    ["vervet_list_threats", { limit: 8 }, "GET", "/api/v1/analysis/threats?limit=8&offset=0", { threats: [] }],
    ["vervet_get_host", { ip: "192.0.2.1" }, "GET", "/api/v1/analysis/threats/192.0.2.1", {}],
    ["vervet_list_beacons", { limit: 7 }, "GET", "/api/v1/hunt/beacons?limit=7&offset=0", { beacons: [] }],
    ["vervet_list_dns_threats", { limit: 6 }, "GET", "/api/v1/hunt/dns/threats", { summary: {} }],
    ["vervet_host_deep_dive", { ip: "192.0.2.2" }, "GET", "/api/v1/hosts/192.0.2.2/deep-dive", {}],
    ["vervet_list_cases", { limit: 5 }, "GET", "/api/v1/cases", []],
    ["vervet_get_case", { case_id: "case-1" }, "GET", "/api/v1/cases/case-1", { findings: [], iocs: [] }],
    ["vervet_export_case_evidence", { case_id: "case-1" }, "POST", "/api/v1/cases/case-1/export?format=evidence-record", {}],
  ] as const;
  for (const [name, input, method, path, body] of routes) {
    const h = harness(body);
    await h.run(name, input);
    assert.deepEqual(h.calls, [{ url: `${backend}${path}`, method }], name);
  }
});

test("threat list projects backend fields and slices to limit", async () => {
  const h = harness({ threats: [
    { entity: "192.0.2.1", score: 0.9, level: "high", confidence: 0.8, reasons: ["beacon"], indicators_count: 2, mitre_techniques_count: 1, first_seen: 1, last_seen: 2, provider_payload: "drop" },
    { entity: "192.0.2.2", score: 0.4, level: "low", confidence: 0.6, reasons: [], indicators_count: 0, mitre_techniques_count: 0, first_seen: 3, last_seen: 4 },
  ], total: 2 });
  const result = await h.run("vervet_list_threats", { limit: 1 }) as { threats: Record<string, unknown>[]; total: number };
  assert.equal(result.threats.length, 1);
  assert.deepEqual(Object.keys(result.threats[0]).sort(), ["confidence", "entity", "first_seen", "indicators_count", "last_seen", "level", "mitre_techniques_count", "reasons", "score"]);
  assert.equal(result.total, 2);
});

test("host profile validates and encodes IPv6 and projects fields", async () => {
  const profile = { ip: "2001:db8::1", score: 0.7, threat_level: "high", confidence: 0.8, beacon_count: 1, dns_threat_count: 0, alert_count: 0, long_connection_count: 0, reasons: ["beacon"], mitre_techniques: [], mitre_mappings: ["omit"], attack_summary: "summary", related_ips: [], related_domains: [], first_seen: 1, last_seen: 2, private_payload: "drop" };
  const h = harness(profile);
  const result = await h.run("vervet_get_host", { ip: "2001:db8::1" }) as Record<string, unknown>;
  assert.deepEqual(h.calls, [{ url: `${backend}/api/v1/analysis/threats/2001%3Adb8%3A%3A1`, method: "GET" }]);
  assert.deepEqual(result.reasons, ["beacon"]);
  assert.equal("mitre_mappings" in result, false);
  assert.equal("private_payload" in result, false);
});

test("beacon list projects its documented fields", async () => {
  const h = harness({ beacons: [{ src_ip: "192.0.2.2", dst_ip: "192.0.2.9", dst_port: 443, beacon_score: 90, jitter_pct: 2, connection_count: 20, first_seen: "a", last_seen: "b", intervals: [1, 2] }], total: 1, returned: 1 });
  const result = await h.run("vervet_list_beacons", { limit: 2 }) as { beacons: Record<string, unknown>[] };
  assert.deepEqual(result.beacons[0], { src_ip: "192.0.2.2", dst_ip: "192.0.2.9", dst_port: 443, beacon_score: 90, jitter_pct: 2, connection_count: 20, first_seen: "a", last_seen: "b" });
});

test("DNS list trims every top list in the aggregate summary", async () => {
  const sample = ["a", "b", "c"];
  const h = harness({ summary: { top_tunneling: sample, top_dga: sample, top_fast_flux: sample, top_patterns: sample, tunneling_detections: 3, internal: "drop" }, parameters: { threshold: 65 }, extra: "drop" });
  const result = await h.run("vervet_list_dns_threats", { limit: 2 }) as { summary: Record<string, unknown>; parameters: unknown };
  for (const key of ["top_tunneling", "top_dga", "top_fast_flux", "top_patterns"]) assert.deepEqual(result.summary[key], ["a", "b"]);
  assert.equal(result.summary.tunneling_detections, 3);
  assert.deepEqual(result.parameters, { threshold: 65 });
  assert.deepEqual(h.calls, [{ url: `${backend}/api/v1/hunt/dns/threats`, method: "GET" }]);
});

test("deep dive maps all_reasons and projects nested payloads", async () => {
  const h = harness({ ip: "192.0.2.4", threat_profile: { ip: "192.0.2.4", score: 0.5, threat_level: "medium", confidence: 0.7, all_reasons: ["dns"], extra: "drop" }, beacons: [{ src_ip: "192.0.2.4", dst_ip: "192.0.2.8", dst_port: 53, beacon_score: 75, jitter_pct: 4, connection_count: 15, first_seen: "a", last_seen: "b", intervals: [1] }], long_connections: [{ connection: { uid: "u" }, duration_seconds: 300, threat_level: "medium", reasons: ["long"], extra: true }], risk_timeline: [{ timestamp: "now", type: "dns", description: "query", severity: "low", extra: true }], statistics: { total_bytes_sent: 5 }, sessions: ["drop"], connections: "drop" });
  const result = await h.run("vervet_host_deep_dive", { ip: "192.0.2.4" }) as Record<string, unknown>;
  assert.deepEqual((result.threat_profile as Record<string, unknown>).reasons, ["dns"]);
  assert.deepEqual(result.beacons, [{ src_ip: "192.0.2.4", dst_ip: "192.0.2.8", dst_port: 53, beacon_score: 75, jitter_pct: 4, connection_count: 15, first_seen: "a", last_seen: "b" }]);
  assert.deepEqual(result.risk_timeline, [{ timestamp: "now", type: "dns", description: "query", severity: "low" }]);
  assert.equal("connections" in result, false);
});

test("case list filters, computes evidence counts, slices results, and drops arrays", async () => {
  const cases = [
    { id: "case-1", title: "one", status: "open", severity: "high", tags: ["soc"], findings: [{ id: "f1" }, { id: "f2" }], iocs: [{ id: "i1" }], timeline: ["drop"] },
    { id: "case-2", title: "two", status: "closed", severity: "low", findings: [], iocs: [] },
  ];
  const h = harness(cases);
  const result = await h.run("vervet_list_cases", { limit: 1, status: "open", severity: "high", tags: "soc" }) as { cases: Record<string, unknown>[]; returned: number };
  assert.deepEqual(h.calls, [{ url: `${backend}/api/v1/cases?status=open&severity=high&tags=soc`, method: "GET" }]);
  assert.equal(result.returned, 1);
  assert.deepEqual(result.cases[0], { id: "case-1", title: "one", status: "open", severity: "high", tags: ["soc"], finding_count: 2, ioc_count: 1 });
});

test("case detail projects actual finding and IOC model fields", async () => {
  const h = harness({ id: "case-1", title: "Investigation", status: "open", severity: "medium", findings: [{ id: "f1", type: "manual", summary: "Finding", severity: "high", added_at: "t1", observed_at: "t0", related_connection_uid: "conn", source: "not-stored", ref: "not-stored" }], iocs: [{ id: "i1", type: "ip", value: "192.0.2.7", source: "manual", verdict: "suspicious", added_at: "t2", observed_at: "t0", ref: "opaque", extra: true }], timeline: ["drop"] });
  const result = await h.run("vervet_get_case", { case_id: "case-1" }) as Record<string, unknown>;
  assert.deepEqual(result.findings, [{ id: "f1", type: "manual", summary: "Finding", severity: "high", added_at: "t1", observed_at: "t0", related_connection_uid: "conn" }]);
  assert.deepEqual(result.iocs, [{ id: "i1", type: "ip", value: "192.0.2.7", source: "manual", verdict: "suspicious", added_at: "t2", observed_at: "t0", ref: "opaque" }]);
  assert.equal("timeline" in result, false);
});

test("export is a POST and returns the evidence record unchanged", async () => {
  const record = { format: "evidence-record", subject: { kind: "case", id: "case-1" }, records: [] };
  const h = harness(record);
  assert.deepEqual(await h.run("vervet_export_case_evidence", { case_id: "case-1" }), record);
  assert.deepEqual(h.calls, [{ url: `${backend}/api/v1/cases/case-1/export?format=evidence-record`, method: "POST" }]);
});

test("backend details preserve HTTP status and redact an echoed API key", async () => {
  const marker = ["credential", "marker", "never-return-this"].join("-");
  for (const status of [401, 404, 503]) {
    const fetcher: Fetcher = async (_input, init) => {
      assert.equal(new Headers(init?.headers).get("X-API-Key"), marker);
      return new Response(JSON.stringify({ detail: `rejected ${marker}` }), { status });
    };
    const [tool] = createTools(backend, marker, 1000, fetcher);
    await assert.rejects(tool.handler({ limit: 10 }), (error: unknown) => {
      assert.match(String(error), new RegExp(`HTTP ${status}: rejected \\[redacted\\]`));
      assert.doesNotMatch(String(error), new RegExp(marker));
      return true;
    });
  }
});

test("backend error details are truncated and transport failures are generic", async () => {
  const longDetail = "x".repeat(700);
  const fetcher: Fetcher = async () => new Response(JSON.stringify({ detail: longDetail }), { status: 422 });
  const [tool] = createTools(backend, undefined, 1000, fetcher);
  await assert.rejects(tool.handler({ limit: 10 }), (error: unknown) => {
    assert.equal((error as Error).message, `HTTP 422: ${"x".repeat(500)}`);
    return true;
  });
  const rejects = harness({}, { fetcher: async () => { throw new Error("network internals"); } });
  await assert.rejects(rejects.run("vervet_list_threats", { limit: 1 }), /request failed/);
});

test("timeout reports a clear error", async () => {
  const fetcher: Fetcher = async (_input, init) => new Promise((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => {
      const error = new Error("aborted");
      error.name = "AbortError";
      reject(error);
    }, { once: true });
  });
  const h = harness({}, { timeout: 5, fetcher });
  await assert.rejects(h.run("vervet_list_threats", { limit: 1 }), /timed out/);
});

test("filters enforce backend vocabularies and encode query parameters", async () => {
  const h = harness({ threats: [], total: 0 });
  await h.run("vervet_list_threats", { limit: 1, threat_level: "critical" });
  assert.deepEqual(h.calls[0], { url: `${backend}/api/v1/analysis/threats?limit=1&offset=0&threat_level=critical`, method: "GET" });
  await assert.rejects(h.run("vervet_list_threats", { limit: 1, threat_level: "urgent" }));
  await assert.rejects(h.run("vervet_list_cases", { limit: 1, status: "pending" }));
  await assert.rejects(h.run("vervet_list_cases", { limit: 1, severity: "urgent" }));
});

test("path identifiers and limits are validated before requests", async () => {
  const h = harness({ threats: [] });
  await assert.rejects(h.run("vervet_get_host", { ip: "192.0.2.1/../../x" }));
  await assert.rejects(h.run("vervet_get_case", { case_id: "../secret" }));
  await assert.rejects(h.run("vervet_list_beacons", { limit: 101 }));
  assert.equal(h.calls.length, 0);
});

test("VERVET_URL trims valid HTTP URLs and rejects invalid schemes", () => {
  assert.equal(validateVervetUrl("  https://vervet.example/api/  "), "https://vervet.example/api");
  assert.equal(validateVervetUrl(undefined), "http://localhost:8000");
  assert.throws(() => validateVervetUrl("ftp://vervet.example"), /HTTP or HTTPS/);
  assert.throws(() => validateVervetUrl("not a URL"), /valid absolute HTTP or HTTPS URL/);
  assert.throws(() => validateVervetUrl("https://user:pass@vervet.example"), /must not include credentials/); // content-guard: allow pii/email
  assert.throws(() => validateVervetUrl("https://vervet.example/api?x=1"), /query string or fragment/);
  assert.throws(() => validateVervetUrl("https://vervet.example/api#top"), /query string or fragment/);
});

test("a URL-encoded API key in an error detail is redacted", async () => {
  const key = ["key", "with", "reserved+chars/="].join("-");
  const fetcher: Fetcher = async () => new Response(JSON.stringify({ detail: `bad ${encodeURIComponent(key)} and ${key}` }), { status: 401 });
  const [tool] = createTools(backend, key, 1000, fetcher);
  await assert.rejects(tool.handler({ limit: 10 }), (error: unknown) => {
    assert.equal((error as Error).message, "HTTP 401: bad [redacted] and [redacted]");
    return true;
  });
});

test("an oversized or non-JSON error body falls back to the bare status", async () => {
  const huge = JSON.stringify({ detail: "y".repeat(200 * 1024) });
  for (const body of [huge, "<html>502 Bad Gateway</html>"]) {
    const [tool] = createTools(backend, undefined, 1000, async () => new Response(body, { status: 502 }));
    await assert.rejects(tool.handler({ limit: 10 }), (error: unknown) => {
      assert.equal((error as Error).message, "HTTP 502");
      return true;
    });
  }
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
    const fetcher: Fetcher = async () => new Response(JSON.stringify({ detail: "backend error" }), { status });
    const server = createServer(backend, undefined, 1000, fetcher);
    const client = new Client({ name: "vervet-test", version: "0.1.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const result = await client.callTool({ name: "vervet_list_threats", arguments: { limit: 10 } });
      assert.equal(result.isError, true);
      assert.match(JSON.stringify(result.content), new RegExp(`HTTP ${status}: backend error`));
    } finally {
      await client.close();
      await server.close();
    }
  }
});
