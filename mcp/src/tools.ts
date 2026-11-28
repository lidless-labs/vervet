import { isIP } from "node:net";
import { z } from "zod/v3";

export type ToolDefinition = {
  name: string;
  description: string;
  inputSchema: z.ZodTypeAny;
  handler: (input: Record<string, unknown>) => Promise<unknown>;
};

const MAX_LIMIT = 100;
const limitSchema = z.number().int().min(1).max(MAX_LIMIT).default(50);
const ipSchema = z.string().refine((value) => isIP(value) !== 0, "Must be an IPv4 or IPv6 address");
const caseIdSchema = z.string().min(1).max(128).regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/, "Invalid case id");
const fields = {
  threat: ["entity", "score", "level", "confidence", "reasons", "indicators_count", "mitre_techniques_count", "first_seen", "last_seen"],
  beacon: ["src_ip", "dst_ip", "dst_port", "beacon_score", "jitter_pct", "connection_count", "first_seen", "last_seen"],
  case: ["id", "title", "status", "severity", "assignee", "tags", "created_at", "updated_at", "finding_count", "ioc_count"],
  profile: ["ip", "score", "threat_level", "confidence", "beacon_count", "dns_threat_count", "alert_count", "long_connection_count", "reasons", "mitre_techniques", "attack_summary", "related_ips", "related_domains", "first_seen", "last_seen"],
  deepDive: ["ip", "threat_profile", "beacons", "long_connections", "risk_timeline", "statistics"],
  caseDetail: ["id", "title", "status", "severity", "assignee", "tags", "created_at", "updated_at", "description", "summary", "resolution", "impact", "closed_at", "findings", "iocs"],
  finding: ["id", "type", "severity", "summary", "source", "observed_at", "related_connection_uid", "related_rule_id", "ref"],
  ioc: ["id", "type", "value", "source", "verdict", "observed_at"],
  beaconDetail: ["src_ip", "dst_ip", "dst_port", "beacon_score", "jitter_pct", "connection_count", "first_seen", "last_seen"],
  longConnection: ["connection", "duration_seconds", "threat_level", "reasons"],
  timeline: ["timestamp", "type", "description", "severity"],
};

function project(value: unknown, allowed: string[]): unknown {
  if (Array.isArray(value)) return value.map((item) => project(item, allowed));
  if (!value || typeof value !== "object") return value;
  const input = value as Record<string, unknown>;
  return Object.fromEntries(allowed.filter((key) => key in input).map((key) => [key, input[key]]));
}

export type Fetcher = typeof fetch;
export function createTools(baseUrl: string, apiKey: string | undefined, timeoutMs: number, fetcher: Fetcher = fetch): ToolDefinition[] {
  const base = baseUrl.replace(/\/+$/, "");
  async function request(path: string, method: "GET" | "POST" = "GET"): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetcher(`${base}${path}`, {
        method,
        headers: { ...(apiKey ? { "X-API-Key": apiKey } : {}), ...(method === "POST" ? { "Content-Type": "application/json" } : {}) },
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`Vervet backend returned HTTP ${response.status}`);
      return await response.json();
    } catch (error) {
      if (error instanceof Error && /^Vervet backend returned HTTP \d+$/.test(error.message)) throw error;
      throw new Error(error instanceof Error && error.name === "AbortError" ? "Vervet backend request timed out" : "Vervet backend request failed");
    } finally {
      clearTimeout(timer);
    }
  }
  const tool = (name: string, description: string, inputSchema: z.ZodTypeAny, handler: ToolDefinition["handler"]): ToolDefinition => ({ name, description, inputSchema, handler });

  return [
    tool("vervet_list_threats", "List scored host threats. Returns bounded threat fields.", z.object({ limit: limitSchema, threat_level: z.string().optional() }), async (input) => {
      const q = new URLSearchParams({ limit: String(input.limit), offset: "0" });
      if (input.threat_level) q.set("threat_level", String(input.threat_level));
      const data = await request(`/api/v1/analysis/threats?${q}`) as { threats?: unknown[]; total?: number };
      return { threats: (data.threats ?? []).slice(0, Number(input.limit)).map((row) => project(row, fields.threat)), total: data.total };
    }),
    tool("vervet_get_host", "Get a host threat profile by IP address.", z.object({ ip: ipSchema }), async ({ ip }) => project(await request(`/api/v1/analysis/threats/${encodeURIComponent(String(ip))}`), fields.profile)),
    tool("vervet_list_beacons", "List detected beacons with bounded result count.", z.object({ limit: limitSchema }), async ({ limit }) => {
      const data = await request(`/api/v1/hunt/beacons?limit=${limit}&offset=0`) as { beacons?: unknown[]; total?: number; returned?: number };
      return { beacons: (data.beacons ?? []).slice(0, Number(limit)).map((row) => project(row, fields.beacon)), total: data.total, returned: Math.min(data.returned ?? 0, Number(limit)) };
    }),
    tool("vervet_list_dns_threats", "Get aggregate DNS threat analysis. The API has no limit parameter; the tool bounds any returned detection arrays.", z.object({ limit: limitSchema }), async ({ limit }) => {
      const data = await request("/api/v1/hunt/dns/threats") as Record<string, unknown>;
      const result = { summary: data.summary, parameters: data.parameters } as Record<string, unknown>;
      for (const [key, value] of Object.entries(data)) if (Array.isArray(value)) result[key] = value.slice(0, Number(limit));
      return result;
    }),
    tool("vervet_host_deep_dive", "Get bounded host deep-dive data by IP address.", z.object({ ip: ipSchema }), async ({ ip }) => {
      const data = await request(`/api/v1/hosts/${encodeURIComponent(String(ip))}/deep-dive`) as Record<string, unknown>;
      const result = project(data, fields.deepDive) as Record<string, unknown>;
      if (result.threat_profile) result.threat_profile = project(result.threat_profile, fields.profile);
      if (Array.isArray(result.beacons)) result.beacons = (result.beacons as unknown[]).slice(0, MAX_LIMIT).map((row) => project(row, fields.beaconDetail));
      if (Array.isArray(result.long_connections)) result.long_connections = (result.long_connections as unknown[]).slice(0, MAX_LIMIT).map((row) => project(row, fields.longConnection));
      if (Array.isArray(result.risk_timeline)) result.risk_timeline = (result.risk_timeline as unknown[]).slice(0, MAX_LIMIT).map((row) => project(row, fields.timeline));
      return result;
    }),
    tool("vervet_list_cases", "List cases, bounded to at most 100 results.", z.object({ limit: limitSchema, status: z.string().optional(), severity: z.string().optional(), tags: z.string().optional() }), async (input) => {
      const q = new URLSearchParams();
      for (const key of ["status", "severity", "tags"] as const) if (input[key]) q.set(key, String(input[key]));
      const data = await request(`/api/v1/cases${q.size ? `?${q}` : ""}`) as unknown[];
      const cases = data.slice(0, Number(input.limit)).map((row) => project(row, fields.case));
      return { cases, returned: cases.length };
    }),
    tool("vervet_get_case", "Get a case by id, with evidence items bounded to 100 each.", z.object({ case_id: caseIdSchema }), async ({ case_id }) => {
      const data = await request(`/api/v1/cases/${encodeURIComponent(String(case_id))}`) as Record<string, unknown>;
      const result = project(data, fields.caseDetail) as Record<string, unknown>;
      result.findings = Array.isArray(data.findings) ? data.findings.slice(0, MAX_LIMIT).map((row) => project(row, fields.finding)) : [];
      result.iocs = Array.isArray(data.iocs) ? data.iocs.slice(0, MAX_LIMIT).map((row) => project(row, fields.ioc)) : [];
      return result;
    }),
    tool("vervet_export_case_evidence", "Export the stored case as an evidence-record. This endpoint only reads stored case data.", z.object({ case_id: caseIdSchema }), async ({ case_id }) => request(`/api/v1/cases/${encodeURIComponent(String(case_id))}/export?format=evidence-record`, "POST")),
  ];
}
