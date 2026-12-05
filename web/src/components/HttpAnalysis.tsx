import { apiFetch } from '../api/client';
import React, { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';

const API = import.meta.env.VITE_API_URL || '';

interface HttpSession {
  uid: string; ts: string; src_ip: string; dst_ip: string; dst_port: number;
  method: string; uri: string; user_agent: string; status_code: number;
  request_body_len: number; response_body_len: number;
  anomalies: string[]; score: string; mitre: string[];
}
interface HttpStats { total_requests: number; anomalies_found: number; malicious: number; suspicious: number; }

const ScoreBadge: React.FC<{score: string}> = ({ score }) => {
  const c: Record<string, string> = { malicious: 'bg-red-500/20 text-red-700', suspicious: 'bg-amber-500/20 text-amber-800', clean: 'bg-emerald-500/20 text-emerald-800' };
  return <span className={`px-2 py-0.5 rounded text-xs font-medium ${c[score] || c.clean}`}>{score}</span>;
};

const MethodBadge: React.FC<{method: string}> = ({ method }) => {
  const c: Record<string, string> = { GET: 'text-blue-700', POST: 'text-amber-800', PUT: 'text-orange-800', DELETE: 'text-red-700' };
  return <span className={`font-mono text-xs font-bold ${c[method] || 'text-slate-600'}`}>{method}</span>;
};

const HttpAnalysis: React.FC = () => {
  const [sessions, setSessions] = useState<HttpSession[]>([]);
  const [stats, setStats] = useState<HttpStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<HttpSession | null>(null);
  const [filter, setFilter] = useState('all');
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      await apiFetch(`${API}/api/v1/http/analyze`, { method: 'POST' });
      const [sessionData, statsData] = await Promise.all([
        apiFetch<{ sessions?: HttpSession[] }>(`${API}/api/v1/http/sessions`),
        apiFetch<HttpStats>(`${API}/api/v1/http/stats`),
      ]);
      setSessions(sessionData.sessions || []);
      setStats(statsData);
    } catch (err) {
      setSessions([]);
      setStats(null);
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally { setLoading(false); }
  };

  useEffect(() => { void load(); }, []);

  const filtered = filter === 'all' ? sessions : sessions.filter(s => s.score === filter);

  return (
    <div className="space-y-6">
      {stats && sessions.length > 0 && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            { label: 'Total Requests', value: stats.total_requests },
            { label: 'Anomalies Found', value: stats.anomalies_found, color: 'text-amber-800' },
            { label: 'Malicious', value: stats.malicious, color: 'text-red-700' },
            { label: 'Suspicious', value: stats.suspicious, color: 'text-amber-800' },
          ].map(({ label, value, color }) => (
            <div key={label} className="bg-white border border-slate-200 rounded-lg shadow-sm p-4">
              <span className="text-xs text-slate-500">{label}</span>
              <div className={`text-2xl font-bold ${color || 'text-slate-800'}`}>{value}</div>
            </div>
          ))}
        </div>
      )}

      {sessions.length > 0 && (
        <div className="flex gap-2">
          {['all', 'malicious', 'suspicious', 'clean'].map(f => (
            <button key={f} onClick={() => setFilter(f)}
              className={`px-3 py-1 rounded text-sm ${filter === f ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-800'}`}>{f}</button>
          ))}
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
        {loading ? <div className="p-8 text-center text-slate-500">Analyzing HTTP traffic...</div> : error ? (
          <div role="alert" className="p-8 text-center text-red-700">Could not load HTTP analysis. {error}</div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-slate-500">
            {sessions.length === 0 ? 'HTTP analysis is currently available only in demo mode.' : 'No HTTP sessions match this filter.'}
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-slate-500 text-xs">
              <th className="text-left p-3">Method</th><th className="text-left p-3">URI</th>
              <th className="text-left p-3 hidden md:table-cell">User-Agent</th>
              <th className="text-left p-3">Status</th><th className="text-left p-3">Score</th>
            </tr></thead>
            <tbody>
              {filtered.slice(0, 50).map(s => (
                <tr key={s.uid} onClick={() => setSelected(selected?.uid === s.uid ? null : s)}
                  className="border-b border-slate-200 hover:bg-slate-50 cursor-pointer">
                  <td className="p-3"><MethodBadge method={s.method} /></td>
                  <td className="p-3 font-mono text-xs text-slate-700 truncate max-w-[300px]">{s.uri}</td>
                  <td className="p-3 text-slate-500 text-xs truncate max-w-[200px] hidden md:table-cell">{s.user_agent || '(empty)'}</td>
                  <td className="p-3 text-slate-600 text-xs">{s.status_code}</td>
                  <td className="p-3"><ScoreBadge score={s.score} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="bg-white border border-slate-200 rounded-lg shadow-sm p-5 space-y-4">
          <h3 className="text-lg font-semibold text-slate-800 flex items-center gap-2">
            <MethodBadge method={selected.method} /> <span className="font-mono text-sm">{selected.uri}</span>
          </h3>
          <div className="grid grid-cols-2 gap-4 text-sm">
            <div><span className="text-slate-500">Source:</span> <span className="text-slate-700 font-mono">{selected.src_ip}</span></div>
            <div><span className="text-slate-500">Dest:</span> <span className="text-slate-700 font-mono">{selected.dst_ip}:{selected.dst_port}</span></div>
            <div><span className="text-slate-500">User-Agent:</span> <span className="text-slate-700 text-xs">{selected.user_agent || '(empty)'}</span></div>
            <div><span className="text-slate-500">Body Size:</span> <span className="text-slate-700">{selected.request_body_len.toLocaleString()} bytes</span></div>
          </div>
          {selected.anomalies.length > 0 && (
            <div>
              <h4 className="text-sm font-medium text-slate-600 mb-2">Anomalies</h4>
              {selected.anomalies.map((a, i) => <div key={i} className="text-sm text-amber-800 flex items-center gap-1"><AlertTriangle size={12} />{a}</div>)}
            </div>
          )}
          {selected.mitre.length > 0 && (
            <div>
              <h4 className="text-sm font-medium text-slate-600 mb-2">MITRE ATT&CK</h4>
              {selected.mitre.map((m, i) => <span key={i} className="inline-block bg-blue-500/10 border border-blue-500/30 text-blue-700 text-xs px-2 py-0.5 rounded mr-2 mb-1">{m}</span>)}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default HttpAnalysis;
