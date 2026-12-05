import React, { useRef, useState } from 'react';
import { apiFetchResponse } from '../../api/client';

const MAX_SIZE_BYTES = 100 * 1024 * 1024;
const API_BASE = import.meta.env.VITE_API_URL || '';

type UploadState = 'idle' | 'uploading' | 'parsing' | 'analyzing' | 'done' | 'error';

interface IngestStats {
  file_count: number;
  record_count: number;
  time_range: [string | null, string | null];
  unique_src_ips: number;
  unique_dst_ips: number;
  connections: number;
  dns_queries: number;
  alerts: number;
}

export interface PcapUploadProps {
  onComplete?: (stats: IngestStats) => void;
}

const PcapUpload: React.FC<PcapUploadProps> = ({ onComplete }) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [state, setState] = useState<UploadState>('idle');
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [stats, setStats] = useState<IngestStats | null>(null);

  const validateFile = (file: File): string | null => {
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.pcap') && !lower.endsWith('.pcapng')) {
      return 'Only .pcap and .pcapng files are supported.';
    }
    if (file.size > MAX_SIZE_BYTES) {
      return 'File exceeds 100MB limit.';
    }
    return null;
  };

  const uploadFile = async (file: File) => {
    const validationError = validateFile(file);
    if (validationError) {
      setState('error');
      setError(validationError);
      return;
    }

    setState('uploading');
    setProgress(0);
    setError(null);
    setStats(null);

    try {
      const form = new FormData();
      form.append('file', file);
      const response = await apiFetchResponse(`${API_BASE}/api/v1/ingest/pcap`, { method: 'POST', body: form });
      if (!response.ok) {
        let message = 'Upload failed.';
        try {
          const payload = await response.json();
          message = payload.detail || message;
          if (response.status === 501) message = 'tshark is not installed on the backend server.';
        } catch {
          // Keep the generic upload error when the response is not JSON.
        }
        setState('error');
        setError(message);
        return;
      }
      setProgress(100);
      setState('parsing');
      await new Promise((resolve) => setTimeout(resolve, 300));
      setState('analyzing');
      await new Promise((resolve) => setTimeout(resolve, 300));
      const payload = await response.json();
      const ingestStats = payload.stats as IngestStats;
      setStats(ingestStats);
      setState('done');
      onComplete?.(ingestStats);
    } catch {
      setState('error');
      setError('Network error while uploading file.');
    }
  };

  const onDrop = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(false);
    const file = event.dataTransfer.files?.[0];
    if (file) void uploadFile(file);
  };

  const statusLabel = {
    idle: 'Drop a PCAP file or browse',
    uploading: `Uploading… ${progress}%`,
    parsing: 'Parsing packets…',
    analyzing: 'Analyzing threats…',
    done: 'Upload complete',
    error: 'Upload failed',
  }[state];

  return (
    <div className="rounded-lg border border-slate-200 bg-white shadow-sm p-4">
      <h3 className="text-sm font-semibold text-slate-800 mb-3">PCAP Upload</h3>

      <div
        className={`border-2 border-dashed rounded-lg p-8 text-center transition-colors ${
          dragActive ? 'border-blue-500 bg-blue-500/5' : 'border-slate-300'
        }`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={onDrop}
      >
        <p className="text-sm text-slate-700">{statusLabel}</p>
        <p className="text-xs text-slate-500 mt-1">Accepted formats: .pcap, .pcapng (max 100MB)</p>

        <button
          type="button"
          onClick={() => inputRef.current?.click()}
          className="mt-3 px-3 py-1.5 text-xs rounded border border-slate-200 hover:border-blue-500 text-slate-800"
        >
          Browse Files
        </button>
        <input
          ref={inputRef}
          type="file"
          accept=".pcap,.pcapng"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) void uploadFile(file);
          }}
        />

        {state === 'uploading' && (
          <div className="mt-4 h-2 w-full max-w-md mx-auto bg-slate-100 rounded overflow-hidden">
            <div className="h-full bg-blue-500 transition-all" style={{ width: `${progress}%` }} />
          </div>
        )}
      </div>

      {error && <p className="mt-3 text-xs text-red-700">{error}</p>}

      {stats && (
        <div className="mt-4 grid grid-cols-2 md:grid-cols-4 gap-2 text-xs">
          <div className="p-2 rounded bg-slate-50 border border-slate-200">Connections: {stats.connections}</div>
          <div className="p-2 rounded bg-slate-50 border border-slate-200">DNS Queries: {stats.dns_queries}</div>
          <div className="p-2 rounded bg-slate-50 border border-slate-200">Alerts: {stats.alerts}</div>
          <div className="p-2 rounded bg-slate-50 border border-slate-200">Records: {stats.record_count}</div>
          <div className="col-span-2 md:col-span-4 p-2 rounded bg-slate-50 border border-slate-200">
            Time Range: {stats.time_range[0] || 'n/a'} → {stats.time_range[1] || 'n/a'}
          </div>
        </div>
      )}
    </div>
  );
};

export default PcapUpload;
