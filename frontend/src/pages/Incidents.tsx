import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle, Search, ChevronRight, RefreshCw, Filter, ShieldAlert, Clock,
} from 'lucide-react';
import * as api from '../api';
import type { Incident } from '../types';

const SEV_BADGE: Record<string, string> = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
};

const STATUS_BADGE: Record<string, string> = {
  open: 'bg-red-600/15 text-red-800 dark:text-red-300',
  investigating: 'bg-amber-600/20 text-amber-900 dark:text-amber-300',
  resolved: 'bg-green-700/15 text-green-800 dark:text-green-300',
  false_positive: 'bg-beige-200 text-brown-700 dark:bg-brown-800 dark:text-beige-300',
};

export default function Incidents() {
  const nav = useNavigate();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(-1);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params: Record<string, string> = { limit: '100' };
      if (statusFilter !== 'all') params.status = statusFilter;
      if (severityFilter !== 'all') params.severity = severityFilter;
      const res = await api.getIncidents(params);
      setIncidents(res.incidents);
    } catch (err: any) {
      setError(err?.message || 'Failed to load incidents from backend API.');
    }
    setLoading(false);
  }, [statusFilter, severityFilter]);

  useEffect(() => {
    load();
  }, [load]);

  const filtered = incidents.filter((inc) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      inc.id.toLowerCase().includes(q) ||
      inc.title.toLowerCase().includes(q) ||
      inc.affected_hosts.some((h) => h.toLowerCase().includes(q)) ||
      inc.affected_users.some((u) => u.toLowerCase().includes(q)) ||
      inc.technique_ids.some((t) => t.toLowerCase().includes(q))
    );
  });

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLSelectElement) return;
      if (e.key === 'j' || e.key === 'J') {
        e.preventDefault();
        setSelectedIdx((prev) => Math.min(prev + 1, filtered.length - 1));
      } else if (e.key === 'k' || e.key === 'K') {
        e.preventDefault();
        setSelectedIdx((prev) => Math.max(prev - 1, 0));
      } else if (e.key === 'Enter' && selectedIdx >= 0 && selectedIdx < filtered.length) {
        e.preventDefault();
        nav(`/incidents/${filtered[selectedIdx].id}`);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [filtered, selectedIdx, nav]);

  const handleStatusChange = async (e: React.MouseEvent, incId: string, newStatus: string) => {
    e.stopPropagation();
    try {
      await api.updateIncidentStatus(incId, newStatus);
      load();
    } catch { /* empty */ }
  };

  if (loading) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="skeleton h-14 rounded-xl" />
        <div className="skeleton h-96 rounded-xl" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="card border-red-700/30 p-8 text-center space-y-4 max-w-lg mx-auto mt-12">
        <AlertTriangle size={36} className="text-red-700 dark:text-red-400 mx-auto" />
        <h2 className="text-xl font-bold">Unable to Load Incidents</h2>
        <p className="text-sm text-brown-700 dark:text-beige-300">{error}</p>
        <button onClick={load} className="btn btn-primary mx-auto"><RefreshCw size={16} /> Retry</button>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-brown-900 dark:text-beige-100">
            <ShieldAlert size={22} className="text-accent dark:text-brown-300" /> Correlated Incidents
          </h1>
          <p className="text-sm text-brown-600 dark:text-brown-300">
            Ranked by business risk score · Click any incident to inspect its attack-chain graph and evidence
          </p>
        </div>
        <button onClick={load} className="btn btn-ghost self-start" aria-label="Refresh">
          <RefreshCw size={16} /> Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="card flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-brown-500" size={16} />
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setSelectedIdx(-1); }}
            placeholder="Filter by ID, title, host, user, or ATT&CK ID (e.g. T1566)..."
            className="input pl-9 text-sm"
          />
        </div>
        <div className="flex items-center gap-2">
          <Filter size={15} className="text-brown-500" />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="input w-36 text-sm"
            aria-label="Filter by severity"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="input w-40 text-sm"
            aria-label="Filter by status"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
        </div>
        <span className="text-xs text-brown-600 dark:text-brown-300 ml-auto">{filtered.length} incidents</span>
      </div>

      {/* Incident List */}
      <div className="space-y-3">
        {filtered.length === 0 ? (
          <div className="card text-center py-12 text-brown-600 dark:text-brown-300">
            No incidents match the current filters.
          </div>
        ) : (
          filtered.map((inc, idx) => (
            <div
              key={inc.id}
              onClick={() => nav(`/incidents/${inc.id}`)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => e.key === 'Enter' && nav(`/incidents/${inc.id}`)}
              className={`card-compact p-4 flex flex-col md:flex-row md:items-center gap-4 cursor-pointer hover:border-accent/50 transition-all group ${
                inc.severity === 'critical' ? 'glow-critical' : ''
              } ${idx === selectedIdx ? 'ring-2 ring-accent/60 border-accent/50' : ''}`}
            >
              {/* Risk Score */}
              <div className="flex items-center gap-3 md:w-20 shrink-0">
                <div className="text-center">
                  <div className="text-2xl font-bold text-brown-900 dark:text-beige-100">{Math.round(inc.risk_score)}</div>
                  <div className="text-[10px] text-brown-500 dark:text-brown-300 tracking-wider">RISK</div>
                </div>
              </div>

              {/* Details */}
              <div className="flex-1 min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`badge ${SEV_BADGE[inc.severity]}`}>{inc.severity}</span>
                  <span className="font-mono text-xs text-brown-600 dark:text-brown-300">{inc.id}</span>
                  <span className={`badge ${STATUS_BADGE[inc.status] || 'badge-low'}`}>
                    {inc.status.replace('_', ' ')}
                  </span>
                  <span className="text-xs text-brown-600 dark:text-brown-300 flex items-center gap-1 ml-auto">
                    <Clock size={12} /> {inc.alert_count} alerts · {inc.kill_chain_stages.length} stages
                  </span>
                </div>

                <h3 className="font-semibold text-brown-900 dark:text-beige-100 group-hover:text-accent transition-colors truncate">
                  {inc.title}
                </h3>

                <div className="flex flex-wrap items-center gap-2 text-xs text-brown-600 dark:text-brown-300">
                  {inc.affected_hosts.length > 0 && (
                    <span>Hosts: <span className="font-mono text-brown-800 dark:text-beige-200">{inc.affected_hosts.join(', ')}</span></span>
                  )}
                  {inc.affected_users.length > 0 && (
                    <span>· Users: <span className="font-mono text-brown-800 dark:text-beige-200">{inc.affected_users.join(', ')}</span></span>
                  )}
                </div>

                {inc.technique_ids.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-0.5">
                    {inc.technique_ids.slice(0, 6).map((tid) => (
                      <span key={tid} className="bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 px-2 py-0.5 rounded text-[11px] font-mono">
                        {tid}
                      </span>
                    ))}
                    {inc.technique_ids.length > 6 && (
                      <span className="text-[11px] text-brown-500">+{inc.technique_ids.length - 6} more</span>
                    )}
                  </div>
                )}
              </div>

              {/* Quick status + Open */}
              <div className="flex items-center gap-2 shrink-0" onClick={(e) => e.stopPropagation()}>
                <select
                  value={inc.status}
                  onChange={(e) => handleStatusChange(e as any, inc.id, e.target.value)}
                  className="input text-xs py-1 px-2 w-32"
                  aria-label={`Status for ${inc.id}`}
                >
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False Positive</option>
                </select>
                <ChevronRight
                  size={18}
                  className="text-brown-400 group-hover:text-accent transition-colors cursor-pointer"
                  onClick={() => nav(`/incidents/${inc.id}`)}
                />
              </div>
            </div>
          ))
        )}
      </div>

      {/* Keyboard shortcut hint */}
      <div className="text-xs text-brown-600 dark:text-brown-300 text-center opacity-75">
        <kbd className="px-1.5 py-0.5 rounded bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 font-mono text-[10px]">J</kbd>
        <kbd className="px-1.5 py-0.5 rounded bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 font-mono text-[10px] ml-1">K</kbd> Navigate ·
        <kbd className="px-1.5 py-0.5 rounded bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 font-mono text-[10px] ml-1">Enter</kbd> Inspect incident
      </div>
    </div>
  );
}
