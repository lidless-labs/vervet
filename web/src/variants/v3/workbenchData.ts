import { useEffect, useState } from 'react';
import { api, ApiError } from '../../api/client';
import type { BeaconResult, DnsThreatResult, MitreMapping, ThreatIndicator, ThreatScore } from '../../types';

// The API client already prefixes VITE_API_URL. Fall back to VITE_API_BASE
// only when that is unset, so the two prefixes never stack.
const API_PREFIX = import.meta.env.VITE_API_URL ? '' : (import.meta.env.VITE_API_BASE || '');

export function workbenchGet<T>(path: string): Promise<T> {
  return api.get<T>(`${API_PREFIX}/api/v1${path}`);
}

export function useDebouncedSearch(search: string): string {
  const [debounced, setDebounced] = useState(search);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(search.trim()), 300);
    return () => clearTimeout(timer);
  }, [search]);
  return debounced;
}

async function getDetectionData<T>(path: string, noDataMessage: string): Promise<T | null> {
  try {
    return await workbenchGet<T>(path);
  } catch (error) {
    if (error instanceof ApiError && error.status === 400 &&
        (error.body as { detail?: string } | null)?.detail === noDataMessage) return null;
    throw error;
  }
}

export type ThreatRow = Pick<ThreatScore,
  'entity' | 'score' | 'level' | 'confidence' | 'reasons' | 'first_seen' | 'last_seen' | 'mitre_techniques'> & {
  indicators_count: number;
};

export type ThreatDetail = Pick<ThreatScore, 'related_ips' | 'related_domains'> & {
  indicators: ThreatIndicator[];
};

export interface ThreatList {
  threats: ThreatRow[];
  total: number;
}

type MitreEntry = Omit<MitreMapping, 'evidence' | 'first_detected' | 'last_detected'>;

export async function getMitreCoverage(): Promise<MitreEntry[]> {
  const { mappings } = await workbenchGet<{ mappings: MitreEntry[] }>('/analysis/mitre');
  const techniques = new Map<string, MitreEntry>();
  for (const mapping of mappings) {
    const key = `${mapping.tactic_id}:${mapping.technique_id}`;
    const previous = techniques.get(key);
    techniques.set(key, previous ? {
      ...previous,
      detection_count: previous.detection_count + mapping.detection_count,
      confidence: Math.max(previous.confidence, mapping.confidence),
      affected_hosts: [...new Set([...previous.affected_hosts, ...mapping.affected_hosts])],
    } : mapping);
  }
  return [...techniques.values()].sort((a, b) =>
    Number(b.tactic_id === 'TA0043') - Number(a.tactic_id === 'TA0043'),
  );
}

export async function getBeacons(limit: number, minScore?: number, search?: string) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (minScore !== undefined) params.set('min_score', String(minScore));
  if (search) params.set('search', search);
  const response = await getDetectionData<{ beacons: Omit<BeaconResult, 'id'>[]; total: number }>(
    `/hunt/beacons?${params}`, 'No connection data loaded. Please ingest logs first.',
  );
  return {
    beacons: response?.beacons.map((beacon, index): BeaconResult => ({
      ...beacon,
      id: JSON.stringify([beacon.src_ip, beacon.dst_ip, beacon.dst_port, beacon.proto, index]),
    })) ?? [],
    total: response?.total ?? 0,
  };
}

type DnsBase = Omit<DnsThreatResult, 'id' | 'threat_type' | 'score' | 'domain' | 'src_ip' | 'estimated_bytes_exfiltrated'>;
type DnsTunneling = DnsBase & {
  domain: string; src_ip: string; tunneling_score: number; estimated_bytes_exfiltrated: number | null;
};
type DnsDga = DnsBase & { domain: string; src_ip: string; dga_score: number };
type DnsFastFlux = DnsBase & { domain: string; src_ips?: string[]; fast_flux_score: number };
type DnsPattern = DnsBase & { domain: string | null; src_ip: string; suspicion_score: number };

interface DnsSummary {
  tunneling_detections: number;
  dga_detections: number;
  fast_flux_detections: number;
  other_patterns: number;
  top_tunneling: DnsTunneling[];
  top_dga: DnsDga[];
  top_fast_flux: DnsFastFlux[];
  top_patterns: DnsPattern[];
}

export async function getDnsThreats() {
  const response = await getDetectionData<{ summary: DnsSummary }>(
    '/hunt/dns/threats', 'No DNS query data loaded. Please ingest DNS logs first.',
  );
  const summary = response?.summary;
  const counts = {
    tunneling: summary?.tunneling_detections ?? 0,
    dga: summary?.dga_detections ?? 0,
    fast_flux: summary?.fast_flux_detections ?? 0,
    suspicious_pattern: summary?.other_patterns ?? 0,
  };
  const findings: Omit<DnsThreatResult, 'id'>[] = summary ? [
    ...summary.top_tunneling.map((result) => ({
      ...result,
      threat_type: 'tunneling' as const,
      score: result.tunneling_score,
      estimated_bytes_exfiltrated: result.estimated_bytes_exfiltrated ?? undefined,
    })),
    ...summary.top_dga.map((result) => ({ ...result, threat_type: 'dga' as const, score: result.dga_score })),
    ...summary.top_fast_flux.map((result) => ({
      ...result, threat_type: 'fast_flux' as const, score: result.fast_flux_score, src_ip: (result.src_ips ?? []).join(', '),
    })),
    ...summary.top_patterns.map((result) => ({
      ...result, threat_type: 'suspicious_pattern' as const, score: result.suspicion_score, domain: result.domain ?? '',
    })),
  ] : [];
  const threats = findings.sort((a, b) => b.score - a.score).map((finding, index) => ({
    ...finding,
    id: JSON.stringify([finding.threat_type, finding.src_ip, finding.domain, index]),
  }));
  return { threats, counts, total: counts.tunneling + counts.dga + counts.fast_flux + counts.suspicious_pattern };
}
