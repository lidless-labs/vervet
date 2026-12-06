import React from 'react';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip } from 'recharts';

type AnomalyItem = {
  id: string;
  detected_at: string;
  severity: string;
  type: string;
};

const AnomalyTimeline: React.FC<{ anomalies: AnomalyItem[] }> = ({ anomalies }) => {
  const buckets = new Map<string, number>();

  anomalies.forEach((a) => {
    const hour = new Date(a.detected_at);
    hour.setMinutes(0, 0, 0);
    const key = hour.toISOString();
    buckets.set(key, (buckets.get(key) || 0) + 1);
  });

  const data = Array.from(buckets.entries())
    .map(([time, count]) => ({ time, count }))
    .sort((a, b) => a.time.localeCompare(b.time));

  return (
    <div className="bg-white border border-slate-200 rounded-lg shadow-sm p-4 h-72">
      <h3 className="text-sm text-slate-700 mb-3">Anomaly Timeline</h3>
      <ResponsiveContainer width="100%" height="90%">
        <AreaChart accessibilityLayer={false} data={data}>
          <CartesianGrid stroke="#e2e8f0" strokeDasharray="3 3" />
          <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 10 }} />
          <YAxis stroke="#64748b" />
          <Tooltip contentStyle={{ borderColor: '#e2e8f0', borderRadius: 8, color: '#1e293b' }} itemStyle={{ color: '#1e293b' }} cursor={{ stroke: '#94a3b8' }} />
          <Area type="monotone" dataKey="count" stroke="#0891b2" fill="#0891b2" fillOpacity={0.2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};

export default AnomalyTimeline;
