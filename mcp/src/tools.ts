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
const threatLevelSchema = z.enum(["critical", "high", "medium", "low", "info"]);
const caseStatusSchema = z.enum(["open", "investigating", "escalated", "resolved", "closed"]);
const caseSeveritySchema = z.enum(["low", "medium", "high", "critical"]);
const fields = {
  threat: ["entity", "score", "level", "confidence", "reasons", "indicators_count", "mitre_techniques_count", "first_seen", "last_seen"],
  beacon: ["src_ip", "dst_ip", "dst_port", "beacon_score", "jitter_pct", "connection_count", "first_seen", "last_seen"],
  case: ["id", "title", "status", "severity", "assignee", "tags", "created_at", "updated_at"],
  profile: ["ip", "score", "threat_level", "confidence", "beacon_count", "dns_threat_count", "alert_count", "long_connection_count", "reasons", "mitre_techniques", "attack_summary", "related_ips", "related_domains", "first_seen", "last_seen"],
  deepDive: ["ip", "threat_profile", "beacons", "long_connections", "risk_timeline", "statistics"],
  caseDetail: ["id", "title", "status", "severity", "assignee", "tags", "created_at", "updated_at", "description", "summary", "resolution", "impact", "closed_at", "findings", "iocs"],
  finding: ["id", "type", "severity", "summary", "added_at", "observed_at", "related_connection_uid", "related_rule_id"],
  ioc: ["id", "type", "value", "source", "verdict", "added_at", "observed_at", "ref"],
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

function projectHostProfile(value: unknown): Record<string, unknown> {
  const source = value as Record<string, unknown>;
  const result = project(source, fields.profile.filter((key) => key !== "reasons")) as Record<string, unknown>;
  const reasons = source.reasons ?? source.all_reasons;
  if (Array.isArray(reasons)) result.reasons = reasons;
  return result;
}

export type Fetcher = typeof fetch;

const MAX_ERROR_BODY_BYTES = 64 * 1024;

// Read at most MAX_ERROR_BODY_BYTES of an error body so a large proxy page is never buffered whole.
async function readErrorBody(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < MAX_ERROR_BODY_BYTES) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
  }
  await reader.cancel().catch(() => undefined);
  if (total > MAX_ERROR_BODY_BYTES) return "";
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return new TextDecoder().decode(bytes);
}

function redactKey(text: string, apiKey: string | undefined): string {
  if (!apiKey) return text;
  let redacted = text.split(apiKey).join("[redacted]");
  const encoded = encodeURIComponent(apiKey);
  if (encoded !== apiKey) redacted = redacted.split(encoded).join("[redacted]");
  return redacted;
}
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
      if (!response.ok) {
        const body = await readErrorBody(response);
        let detail = "";
        try {
          const parsed: unknown = JSON.parse(body);
          if (parsed && typeof parsed === "object" && typeof (parsed as Record<string, unknown>).detail === "string") {
            detail = (parsed as Record<string, string>).detail;
          }
        } catch {
          // Non-JSON error bodies do not carry a FastAPI detail field.
        }
        detail = redactKey(detail, apiKey);
        detail = detail.slice(0, 500);
        throw new Error(`HTTP ${response.status}${detail ? `: ${detail}` : ""}`);
      }
      return await response.json();
    } catch (error) {
      if (error instanceof Error && /^HTTP \d+/.test(error.message)) throw error;
      throw new Error(error instanceof Error && error.name === "AbortError" ? "Vervet backend request timed out" : "Vervet backend request failed");
    } finally {
      clearTimeout(timer);
    }
  }
  const tool = (name: string, description: string, inputSchema: z.ZodTypeAny, handler: ToolDefinition["handler"]): ToolDefinition => ({ name, description, inputSchema, handler });

  return [
    tool("vervet_list_threats", "List scored host threats. Returns bounded threat fields.", z.object({ limit: limitSchema, threat_level: threatLevelSchema.optional() }), async (input) => {
      const q = new URLSearchParams({ limit: String(input.limit), offset: "0" });
      if (input.threat_level) q.set("threat_level", String(input.threat_level));
      const data = await request(`/api/v1/analysis/threats?${q}`) as { threats?: unknown[]; total?: number };
      return { threats: (data.threats ?? []).slice(0, Number(input.limit)).map((row) => project(row, fields.threat)), total: data.total };
    }),
    tool("vervet_get_host", "Get a host threat profile by IP address.", z.object({ ip: ipSchema }), async ({ ip }) => projectHostProfile(await request(`/api/v1/analysis/threats/${encodeURIComponent(String(ip))}`))),
    tool("vervet_list_beacons", "List detected beacons with bounded result count.", z.object({ limit: limitSchema }), async ({ limit }) => {
      const data = await request(`/api/v1/hunt/beacons?limit=${limit}&offset=0`) as { beacons?: unknown[]; total?: number; returned?: number };
      return { beacons: (data.beacons ?? []).slice(0, Number(limit)).map((row) => project(row, fields.beacon)), total: data.total, returned: Math.min(data.returned ?? 0, Number(limit)) };
    }),
    tool("vervet_list_dns_threats", "Get aggregate DNS threat analysis and trim its top detection lists to the requested limit.", z.object({ limit: limitSchema }), async ({ limit }) => {
      const data = await request("/api/v1/hunt/dns/threats") as Record<string, unknown>;
      const summary = data.summary && typeof data.summary === "object" ? { ...(data.summary as Record<string, unknown>) } : data.summary;
      if (summary && typeof summary === "object") {
        for (const key of ["top_tunneling", "top_dga", "top_fast_flux", "top_patterns"]) {
          if (Array.isArray((summary as Record<string, unknown>)[key])) {
            (summary as Record<string, unknown>)[key] = ((summary as Record<string, unknown>)[key] as unknown[]).slice(0, Number(limit));
          }
        }
      }
      return { summary, parameters: data.parameters };
    }),
    tool("vervet_host_deep_dive", "Get bounded host deep-dive data by IP address.", z.object({ ip: ipSchema }), async ({ ip }) => {
      const data = await request(`/api/v1/hosts/${encodeURIComponent(String(ip))}/deep-dive`) as Record<string, unknown>;
      const result = project(data, fields.deepDive) as Record<string, unknown>;
      if (result.threat_profile) result.threat_profile = projectHostProfile(result.threat_profile);
      if (Array.isArray(result.beacons)) result.beacons = (result.beacons as unknown[]).slice(0, MAX_LIMIT).map((row) => project(row, fields.beaconDetail));
      if (Array.isArray(result.long_connections)) result.long_connections = (result.long_connections as unknown[]).slice(0, MAX_LIMIT).map((row) => project(row, fields.longConnection));
      if (Array.isArray(result.risk_timeline)) result.risk_timeline = (result.risk_timeline as unknown[]).slice(0, MAX_LIMIT).map((row) => project(row, fields.timeline));
      return result;
    }),
    tool("vervet_list_cases", "List cases, bounded to at most 100 results.", z.object({ limit: limitSchema, status: caseStatusSchema.optional(), severity: caseSeveritySchema.optional(), tags: z.string().optional() }), async (input) => {
      const q = new URLSearchParams();
      for (const key of ["status", "severity", "tags"] as const) if (input[key]) q.set(key, String(input[key]));
      const data = await request(`/api/v1/cases${q.size ? `?${q}` : ""}`) as unknown[];
      const cases = data.slice(0, Number(input.limit)).map((row) => {
        const source = row as Record<string, unknown>;
        return {
          ...project(row, fields.case) as Record<string, unknown>,
          finding_count: Array.isArray(source.findings) ? source.findings.length : 0,
          ioc_count: Array.isArray(source.iocs) ? source.iocs.length : 0,
        };
      });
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
