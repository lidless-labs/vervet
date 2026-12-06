import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import PacketInspector from '../../../components/PacketInspector';
import { workbenchGet } from '../workbenchData';

interface RecentConnection {
  uid: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  proto: string;
  service: string | null;
}

function RecentConnections({ onSelect }: { onSelect: (uid: string) => void }) {
  const recent = useQuery({
    queryKey: ['packet-recent-connections'],
    queryFn: () => workbenchGet<{ connections: RecentConnection[] }>(
      '/data/connections?sort=last_seen&direction=desc&limit=8',
    ),
  });

  if (recent.isPending) {
    return <p className="text-sm text-slate-500" role="status">Loading recent connections...</p>;
  }
  if (recent.isError) {
    return <p className="text-sm text-slate-700" role="alert">Could not load recent connections.</p>;
  }
  if (!recent.data.connections.length) {
    return <p className="text-sm text-slate-500">Upload a PCAP or enable demo mode to get started.</p>;
  }

  return (
    <section className="bg-white border border-slate-200 rounded-lg shadow-sm">
      <h2 className="px-4 pt-4 pb-2 text-sm font-semibold text-slate-800">Recent connections</h2>
      <div className="hidden grid-cols-5 gap-3 px-4 py-2 text-xs text-slate-500 sm:grid" aria-hidden="true">
        <span>UID</span><span>Source</span><span>Destination</span><span>Protocol</span><span>Service</span>
      </div>
      <ul>
        {recent.data.connections.map((connection, index) => (
          <li key={`${connection.uid}:${index}`} className="border-t border-slate-200">
            <Link
              to={{ search: new URLSearchParams({ uid: connection.uid }).toString() }}
              onClick={() => onSelect(connection.uid)}
              className="grid grid-cols-2 gap-x-3 gap-y-1 px-4 py-2 text-sm text-slate-700 hover:bg-slate-50 focus-visible:bg-slate-50 sm:grid-cols-5"
            >
              <span className="col-span-2 break-all font-mono text-blue-700 sm:col-span-1">{connection.uid}</span>
              <span className="break-all">
                <span className="block text-xs text-slate-500 sm:sr-only">Source</span>
                {connection.src_ip}
              </span>
              <span className="break-all">
                <span className="block text-xs text-slate-500 sm:sr-only">Destination</span>
                {connection.dst_ip.includes(':') ? `[${connection.dst_ip}]` : connection.dst_ip}:{connection.dst_port}
              </span>
              <span>
                <span className="block text-xs text-slate-500 sm:sr-only">Protocol</span>
                {connection.proto}
              </span>
              <span>
                <span className="block text-xs text-slate-500 sm:sr-only">Service</span>
                {connection.service || 'Unknown'}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

const Packets: React.FC = () => {
  const [params, setParams] = useSearchParams();
  const [input, setInput] = useState(params.get('uid') || '');
  const uid = params.get('uid') || '';

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-slate-800">Packet View</h1>
        <p className="text-sm text-slate-500 mt-1">Deep-dive packet and flow details by connection UID</p>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg shadow-sm p-4 flex gap-2">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Enter connection UID..."
          className="flex-1 bg-white border border-slate-200 rounded px-3 py-2 text-sm placeholder-slate-500"
        />
        <button
          onClick={() => setParams({ uid: input })}
          className="px-3 py-2 rounded bg-blue-600 hover:bg-blue-700 text-sm text-white"
        >
          Inspect
        </button>
      </div>

      {!uid ? (
        <RecentConnections onSelect={setInput} />
      ) : (
        <PacketInspector uid={uid} />
      )}

      {uid && (
        <div className="text-xs text-slate-500">
          Shareable link: <Link className="text-blue-700" to={{ search: new URLSearchParams({ uid }).toString() }}>{uid}</Link>
        </div>
      )}
    </div>
  );
};

export default Packets;
