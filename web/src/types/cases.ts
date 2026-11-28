export type CaseStatus = 'open' | 'investigating' | 'escalated' | 'resolved' | 'closed';
export type CaseSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface CaseFinding {
  id: string;
  type: string;
  summary: string;
  severity: CaseSeverity;
  data: Record<string, unknown>;
  added_at: string;
}

export interface CaseNote {
  id: string;
  content: string;
  author: string;
  created_at: string;
  updated_at: string;
}

export interface CaseIoc {
  id: string;
  type: 'ip' | 'domain' | 'hash' | 'url';
  value: string;
  source: string;
  verdict: string;
  added_at: string;
}

export interface CaseTimelineEvent {
  id: string;
  timestamp: string;
  event_type: string;
  description: string;
  auto_generated: boolean;
}

export interface CaseRecord {
  id: string;
  title: string;
  description: string;
  status: CaseStatus;
  severity: CaseSeverity;
  assignee: string | null;
  tags: string[];
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  resolution: string | null;
  impact: string | null;
  summary: string | null;
  findings: CaseFinding[];
  notes: CaseNote[];
  timeline: CaseTimelineEvent[];
  iocs: CaseIoc[];
  related_connections: string[];
  related_rules: string[];
  attachments: unknown[];
}

export type CaseMetadataPatch = Partial<Pick<CaseRecord,
  'title' | 'description' | 'status' | 'severity' | 'assignee' | 'tags' |
  'related_connections' | 'related_rules' | 'attachments' | 'resolution' | 'impact' | 'summary'
>>;
