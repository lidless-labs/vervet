/**
 * V3 Connections — Enterprise DataTable with filters, search, export.
 * Clean alternating rows, sticky header, filter dropdowns.
 */
import React, { useState } from 'react';
import { Download, Filter, Search, X, ChevronUp, ChevronDown, ChevronsUpDown, ChevronLeft, ChevronRight } from 'lucide-react';
import { format } from 'date-fns';
import { useQuery } from '@tanstack/react-query';
import { useDebouncedSearch, workbenchGet } from '../workbenchData';
import AddToCase from '../../../components/AddToCase';

type SortDir = 'asc' | 'desc';
type SortKey = 'level' | 'entity' | 'score' | 'occurrences' | 'last_seen';

interface Connection {
  uid: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  timestamp: string;
  proto: string;
}

interface HostThreat {
  level: string;
  score: number;
  indicators: string[];
  mitre_techniques: string[];
  detection_count: number;
}

interface ConnectionsResponse {
  connections: Connection[];
  host_threats: Record<string, HostThreat | undefined>;
  total: number;
}


const SEVERITY_OPTIONS = ['all', 'critical', 'high', 'medium', 'low', 'info'] as const;

const Connections: React.FC = () => {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<string>('all');
  const [sortKey, setSortKey] = useState<SortKey>('score');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [page, setPage] = useState(1);
  const pageSize = 12;

  const query = useDebouncedSearch(search);
  const params = new URLSearchParams({
    correlate: 'true', search: query, sort: sortKey, direction: sortDir,
    limit: String(pageSize), offset: String((page - 1) * pageSize),
  });
  if (severity !== 'all') params.set('severity', severity);
  const results = useQuery({
    queryKey: ['workbench-connections', params.toString()],
    queryFn: () => workbenchGet<ConnectionsResponse>(`/data/connections?${params}`),
  });
  const total = results.data?.total ?? 0;
  const totalPages = Math.min(Math.ceil(total / pageSize), Math.floor(100000 / pageSize) + 1);
  const rows = results.data?.connections.map((connection) => ({
    connection,
    threat: results.data?.host_threats[connection.src_ip],
  })) ?? [];

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((direction) => direction === 'asc' ? 'desc' : 'asc');
    } else {
      setSortKey(key);
      setSortDir('desc');
    }
    setPage(1);
  };

  const SortIcon: React.FC<{ col: string }> = ({ col }) => {
    if (sortKey !== col) return <ChevronsUpDown size={12} style={{ opacity: 0.3 }} />;
    return sortDir === 'asc'
      ? <ChevronUp size={12} style={{ color: '#2563EB' }} />
      : <ChevronDown size={12} style={{ color: '#2563EB' }} />;
  };

  const severityColor = (level: string) => {
    const map: Record<string, string> = {
      critical: '#DC2626', high: '#EA580C', medium: '#D97706', low: '#2563EB', info: '#64748B',
    };
    return map[level] || '#64748B';
  };

  return (
    <div>
      <div style={{ marginBottom: 24 }}>
        <h1 className="v3-heading" style={{ fontSize: 22, margin: 0 }}>Connections</h1>
        <p className="v3-text-secondary" style={{ fontSize: 13, marginTop: 4 }}>
          Network connections with source-host threat context · {total.toLocaleString()} records
        </p>
      </div>

      {/* Toolbar */}
      <div className="v3-card" style={{ marginBottom: 16, padding: '12px 16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          {/* Search */}
          <div style={{ position: 'relative', flex: '1 1 260px', maxWidth: 360 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: '#94A3B8' }} />
            <input
              className="v3-input"
              style={{ width: '100%', paddingLeft: 32, paddingRight: search ? 28 : 12 }}
              placeholder="Search IP, domain, technique…"
              maxLength={256}
              value={search}
              onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            />
            {search && (
              <button
                onClick={() => { setSearch(''); setPage(1); }}
                style={{ position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', cursor: 'pointer', color: '#94A3B8', padding: 0 }}
              >
                <X size={14} />
              </button>
            )}
          </div>

          {/* Severity filter */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Filter size={14} style={{ color: '#64748B' }} />
            <select
              className="v3-select"
              value={severity}
              onChange={(e) => { setSeverity(e.target.value); setPage(1); }}
            >
              {SEVERITY_OPTIONS.map((s) => (
                <option key={s} value={s}>
                  {s === 'all' ? 'All Severities' : s.charAt(0).toUpperCase() + s.slice(1)}
                </option>
              ))}
            </select>
          </div>

          {/* Export button (UI only) */}
          <button className="v3-btn v3-btn-outline" style={{ marginLeft: 'auto' }}>
            <Download size={14} />
            Export CSV
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="v3-card" style={{ padding: 0 }}>
        <div className="v3-table-wrapper" style={{ maxHeight: 560, overflowY: 'auto' }}>
          <table className="v3-table">
            <thead>
              <tr>
                <th className="sortable" onClick={() => handleSort('level')} style={{ width: 90 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    Severity <SortIcon col="level" />
                  </span>
                </th>
                <th className="sortable" onClick={() => handleSort('entity')}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    Connection <SortIcon col="entity" />
                  </span>
                </th>
                <th className="sortable" onClick={() => handleSort('score')} style={{ width: 70 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    Host Score <SortIcon col="score" />
                  </span>
                </th>
                <th>Host Indicators</th>
                <th>Host MITRE</th>
                <th className="sortable" onClick={() => handleSort('occurrences')} style={{ width: 90 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    Host Detections <SortIcon col="occurrences" />
                  </span>
                </th>
                <th className="sortable" onClick={() => handleSort('last_seen')} style={{ width: 130 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    Seen <SortIcon col="last_seen" />
                  </span>
                </th>
                <th style={{ width: 120 }}>Case</th>
              </tr>
            </thead>
            <tbody>
              {results.isPending || results.isError || rows.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', padding: '32px 16px', color: '#94A3B8' }}>
                    {results.isPending ? <span role="status">Loading connections...</span> :
                      results.isError ? <span role="alert">Could not load connections.</span> :
                        'No connections match your filters.'}
                  </td>
                </tr>
              ) : (
                rows.map(({ connection, threat }, index) => {
                  const level = threat?.level ?? 'info';
                  const entity = `${connection.src_ip} → ${connection.dst_ip}`;
                  return (
                    <tr key={`${connection.uid}:${index}`}>
                      <td><span className={`v3-badge ${level}`}>{level}</span></td>
                      <td className="mono">{entity}</td>
                      <td>
                        <span
                          className="v3-score-badge"
                          style={{ background: `${severityColor(level)}10`, color: severityColor(level) }}
                        >
                          {threat ? Math.round(threat.score * 100) : 'N/A'}
                        </span>
                      </td>
                      <td style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        <span className="mono" style={{ fontSize: 12, color: '#64748B' }}>
                          {threat?.indicators.slice(0, 2).join(', ') || 'N/A'}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {threat?.mitre_techniques.slice(0, 2).map((technique) => (
                            <span key={technique} className="v3-tag" style={{ fontSize: 10, padding: '1px 6px' }}>{technique}</span>
                          ))}
                        </div>
                      </td>
                      <td className="mono" style={{ color: '#64748B' }}>{threat?.detection_count ?? 0}</td>
                      <td style={{ color: '#64748B', fontSize: 12 }}>
                        {format(new Date(connection.timestamp), 'MMM d, HH:mm')}
                      </td>
                      <td>
                        <AddToCase
                          findingType="connection"
                          summary={`Connection: ${entity}`}
                          severity={level}
                          data={{ ...connection, source_host_threat: threat }}
                        />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div style={{
            display: 'flex', alignItems: 'center', justifyContent: 'space-between',
            padding: '10px 16px', borderTop: '1px solid #E2E8F0', fontSize: 12, color: '#64748B',
          }}>
            <span>{total.toLocaleString()} results · Page {page} of {totalPages}</span>
            <div style={{ display: 'flex', gap: 4 }}>
              <button
                className="v3-btn v3-btn-outline"
                style={{ padding: '4px 8px' }}
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                <ChevronLeft size={14} />
              </button>
              <button
                className="v3-btn v3-btn-outline"
                style={{ padding: '4px 8px' }}
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default Connections;
