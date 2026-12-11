import { useEffect, useState, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle, Activity, TrendingDown, Clock, ShieldAlert,
  ChevronRight, RefreshCw, Upload,
} from 'lucide-react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts';
import * as api from '../api';
import type { DashboardStats, Incident } from '../types';

const SEV_COLORS: Record<string, string> = { critical: '#b91c1c', high: '#c26d1f', medium: '#7a4928', low: '#a87c56' };
const SEV_BADGE: Record<string, string> = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low' };

export default function Dashboard() {
  const nav = useNavigate();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedIdx, setSelectedIdx] = useState(-1);
  const [uploadStatus, setUploadStatus] = useState<{ message: string; label: string } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const res = await api.uploadLogs(file);
      setUploadStatus({ message: res.message, label: res.data_source_label });
      load();
    } catch (err: any) {
      setUploadStatus({ message: err.message || 'Upload failed', label: 'ERROR' });
    }
    e.target.value = '';
  };

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [s, inc] = await Promise.all([api.getStats(), api.getIncidents({ limit: '50' })]);
      setStats(s);
      setIncidents(inc.incidents);
    } catch (err: any) {
      setError(err?.message || 'Failed to connect to CyberSentinel backend API on port 8000.');
    }
    setLoading(false);
  }, []);

  useEffect(() => { load(); }, [load]);

  // Keyboard shortcuts: J/K to navigate incidents, Enter to open
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
      if (e.key === 'j' || e.key === 'J') {
        e.preventDefault();
        setSelectedIdx(prev => Math.min(prev + 1, incidents.length - 1));
      } else if (e.key === 'k' || e.key === 'K') {
        e.preventDefault();
        setSelectedIdx(prev => Math.max(prev - 1, 0));
      } else if (e.key === 'Enter' && selectedIdx >= 0 && selectedIdx < incidents.length) {
        e.preventDefault();
        nav(`/incidents/${incidents[selectedIdx].id}`);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [incidents, selectedIdx, nav]);

  if (loading) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">{Array.from({ length: 5 }).map((_, i) => <div key={i} className="skeleton h-24 rounded-xl" />)}</div>
        <div className="skeleton h-96 rounded-xl" />
      </div>
    );
  }

  if (error || !stats) {
    return (
      <div className="card border-red-700/30 p-8 text-center space-y-4 max-w-lg mx-auto mt-12">
        <AlertTriangle size={36} className="text-red-700 dark:text-red-400 mx-auto" />
        <h2 className="text-xl font-bold">Unable to Load SOC Dashboard</h2>
        <p className="text-sm text-brown-700 dark:text-beige-300">{error || 'Backend API did not return dashboard stats.'}</p>
        <p className="text-xs text-brown-500 dark:text-brown-300 font-mono">Ensure the backend is running: python -m uvicorn backend.main:app --port 8000</p>
        <button onClick={load} className="btn btn-primary mx-auto"><RefreshCw size={16} /> Retry</button>
      </div>
    );
  }

  const sevData = Object.entries(stats.severity_distribution).map(([k, v]) => ({ name: k, value: v, fill: SEV_COLORS[k] || '#8A5D3B' }));

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Page heading */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">SOC Dashboard</h1>
          <p className="text-sm text-brown-600 dark:text-brown-300">Real-time security posture overview</p>
        </div>
        <div className="flex items-center gap-2">
          <input ref={fileInputRef} type="file" accept=".csv,.json" onChange={handleFileUpload} className="hidden" />
          <button onClick={() => fileInputRef.current?.click()} className="btn btn-outline" aria-label="Upload Logs">
            <Upload size={16} /> Upload CSV/JSON
          </button>
          <button onClick={load} className="btn btn-ghost" aria-label="Refresh"><RefreshCw size={16} /> Refresh</button>
        </div>
      </div>

      {uploadStatus && (
        <div className="card-compact p-3 flex items-center justify-between border-accent/40">
          <div className="flex items-center gap-2 text-sm">
            <span className={`badge ${uploadStatus.label === 'LIVE' ? 'bg-green-700/15 text-green-800 dark:text-green-300' : 'badge-critical'}`}>{uploadStatus.label}</span>
            <span>{uploadStatus.message}</span>
          </div>
          <button onClick={() => setUploadStatus(null)} className="text-brown-500 hover:text-brown-900 dark:hover:text-beige-100 text-xs">✕</button>
        </div>
      )}

      {/* KPI strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        {[
          { label: 'Raw Alerts', value: stats.total_alerts.toLocaleString(), icon: AlertTriangle, color: 'text-amber-800 dark:text-amber-300' },
          { label: 'Incidents', value: stats.total_incidents, icon: Activity, color: 'text-accent dark:text-brown-300' },
          { label: 'Alert Reduction', value: `${stats.alert_reduction_pct}%`, icon: TrendingDown, color: 'text-green-800 dark:text-green-400' },
          { label: 'MTTD', value: stats.mean_time_to_detect_seconds != null ? `${Math.round(stats.mean_time_to_detect_seconds)}s` : 'N/A', icon: Clock, color: 'text-sky-800 dark:text-sky-300' },
          { label: 'High Sev Open', value: stats.high_severity_open, icon: ShieldAlert, color: 'text-red-700 dark:text-red-400' },
        ].map((kpi) => (
          <div key={kpi.label} className="card flex items-center gap-4">
            <div className={`w-10 h-10 rounded-lg bg-beige-200 dark:bg-brown-800 flex items-center justify-center ${kpi.color}`}>
              <kpi.icon size={20} />
            </div>
            <div>
              <div className="text-2xl font-bold text-brown-900 dark:text-beige-100">{kpi.value}</div>
              <div className="text-xs text-brown-600 dark:text-brown-300">{kpi.label}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="grid lg:grid-cols-3 gap-6">
        {/* Incident Queue */}
        <div className="lg:col-span-2 card">
          <h2 className="font-semibold text-lg mb-4 flex items-center gap-2 text-brown-900 dark:text-beige-100">
            <ShieldAlert size={18} className="text-accent dark:text-brown-300" /> Live Incident Queue
            <span className="badge badge-low ml-2">{incidents.length}</span>
          </h2>
          <div className="space-y-2 max-h-[480px] overflow-y-auto pr-1">
            {incidents.length === 0 ? (
              <p className="text-brown-600 py-8 text-center">No incidents yet. Launch the demo from the landing page.</p>
            ) : incidents.map((inc) => (
              <button
                key={inc.id}
                onClick={() => nav(`/incidents/${inc.id}`)}
                className={`w-full text-left card-compact flex items-center gap-4 hover:border-accent/50 transition-all group ${inc.severity === 'critical' ? 'glow-critical' : ''} ${incidents.indexOf(inc) === selectedIdx ? 'ring-2 ring-accent/60 border-accent/50' : ''}`}
              >
                <div className="flex flex-col items-center w-14 shrink-0">
                  <span className="text-2xl font-bold text-brown-900 dark:text-beige-100">{Math.round(inc.risk_score)}</span>
                  <span className="text-[10px] text-brown-500 dark:text-brown-300">RISK</span>
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-0.5">
                    <span className={`badge ${SEV_BADGE[inc.severity]}`}>{inc.severity}</span>
                    <span className="font-mono text-xs text-brown-600 dark:text-brown-300">{inc.id}</span>
                    <span className="text-xs text-brown-600 dark:text-brown-300 ml-auto">{inc.alert_count} alerts</span>
                  </div>
                  <h3 className="font-medium text-brown-900 dark:text-beige-100 truncate group-hover:text-accent">{inc.title}</h3>
                  <div className="flex items-center gap-2 mt-1 text-xs text-brown-600 dark:text-brown-300">
                    <span>{inc.kill_chain_stages.length} stages</span>
                    <span>·</span>
                    <span>{inc.affected_hosts.join(', ')}</span>
                  </div>
                </div>
                <ChevronRight size={16} className="text-brown-400 group-hover:text-accent transition-colors shrink-0" />
              </button>
            ))}
          </div>
        </div>

        {/* Right column */}
        <div className="space-y-6">
          {/* Severity chart */}
          <div className="card">
            <h2 className="font-semibold mb-4 text-brown-900 dark:text-beige-100">Alert Severity Distribution</h2>
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={sevData} cx="50%" cy="50%" innerRadius={50} outerRadius={80} paddingAngle={3} dataKey="value" label={({ name, value }) => `${name}: ${value}`}>
                  {sevData.map((d, i) => <Cell key={i} fill={d.fill} />)}
                </Pie>
                <Tooltip contentStyle={{ background: '#FAF6EE', border: '1px solid #D6C4AA', borderRadius: '8px', color: '#2A1A12' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>

          {/* Top affected assets */}
          <div className="card">
            <h2 className="font-semibold mb-4 text-brown-900 dark:text-beige-100">Top Affected Assets</h2>
            {stats.top_affected_assets.length === 0 ? (
              <p className="text-brown-600 text-sm">No data</p>
            ) : (
              <ResponsiveContainer width="100%" height={180}>
                <BarChart data={stats.top_affected_assets} layout="vertical">
                  <XAxis type="number" tick={{ fill: '#6E4730', fontSize: 11 }} />
                  <YAxis type="category" dataKey="hostname" width={100} tick={{ fill: '#3D261A', fontSize: 11 }} />
                  <Bar dataKey="incidents" fill="#7A4928" radius={[0, 4, 4, 0]} />
                  <Tooltip contentStyle={{ background: '#FAF6EE', border: '1px solid #D6C4AA', borderRadius: '8px', color: '#2A1A12' }} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          {/* Triage feedback */}
          <div className="card-compact p-3">
            <div className="text-xs text-brown-600 dark:text-brown-300 mb-1">Triage Feedback Weight</div>
            <div className="text-lg font-mono font-semibold text-accent dark:text-brown-300">{stats.triage_feedback_weight.toFixed(3)}</div>
            <div className="text-xs text-brown-500 dark:text-brown-400">Adjusted by analyst approve/reject decisions</div>
          </div>
        </div>
      </div>

      {/* Keyboard shortcut hint */}
      <div className="text-xs text-brown-600 dark:text-brown-300 text-center mt-2 opacity-75">
        <kbd className="px-1.5 py-0.5 rounded bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 font-mono text-[10px]">J</kbd>
        <kbd className="px-1.5 py-0.5 rounded bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 font-mono text-[10px] ml-1">K</kbd> Navigate incidents ·
        <kbd className="px-1.5 py-0.5 rounded bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 font-mono text-[10px] ml-1">Enter</kbd> Open
      </div>
    </div>
  );
}
