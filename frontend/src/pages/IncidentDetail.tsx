import { useEffect, useState, useRef, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  ArrowLeft, Shield, Clock, Server, User, Globe, FileText, CheckCircle,
  XCircle, ChevronDown, ChevronUp, AlertTriangle, Info,
} from 'lucide-react';
import CytoscapeComponent from 'react-cytoscapejs';
import * as api from '../api';
import type { Incident, GraphData, AuditEntry, Event } from '../types';

const SEV_BADGE: Record<string, string> = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low' };
const ACTION_ICONS: Record<string, string> = { block_ip: '🚫', disable_account: '👤', isolate_host: '🔒', reset_credentials: '🔑' };

export default function IncidentDetail() {
  const { id } = useParams<{ id: string }>();
  const [incident, setIncident] = useState<Incident | null>(null);
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [explanation, setExplanation] = useState<string>('');
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showEvidence, setShowEvidence] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<Event | null>(null);
  const [showRisk, setShowRisk] = useState(false);
  const cyRef = useRef<any>(null);

  const load = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const [inc, g, expl, aud] = await Promise.all([
        api.getIncident(id),
        api.getIncidentGraph(id),
        api.getIncidentExplanation(id),
        api.getAuditLog(id),
      ]);
      setIncident(inc);
      setGraph(g);
      setExplanation(expl.explanation);
      setAudit(aud);
    } catch (err: any) {
      setError(err?.message || 'Failed to load incident details.');
    }
    setLoading(false);
  }, [id]);

  useEffect(() => { load(); }, [load]);

  // Keyboard shortcut: A to approve first pending action
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
      if ((e.key === 'a' || e.key === 'A') && incident) {
        const pending = incident.response_actions.find(a => a.status === 'pending');
        if (pending) {
          e.preventDefault();
          handleApprove(pending.id);
        }
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [incident]);

  const handleApprove = async (actionId: string) => {
    await api.approveAction(actionId);
    load();
  };

  const handleReject = async (actionId: string) => {
    await api.rejectAction(actionId);
    load();
  };

  const handleEventClick = async (eventId: string) => {
    try {
      const evt = await api.getEvent(eventId);
      setSelectedEvent(evt);
    } catch { /* empty */ }
  };

  if (loading) {
    return <div className="space-y-4 animate-pulse"><div className="skeleton h-12 w-64 rounded-lg" /><div className="skeleton h-96 rounded-xl" /></div>;
  }

  if (error || !incident) {
    return (
      <div className="card border-red-700/30 p-8 text-center space-y-4 max-w-lg mx-auto mt-12">
        <AlertTriangle size={36} className="text-red-700 dark:text-red-400 mx-auto" />
        <h2 className="text-xl font-bold">Unable to Load Incident</h2>
        <p className="text-sm text-brown-700 dark:text-beige-300">{error || 'Incident not found or backend unreachable.'}</p>
        <div className="flex justify-center gap-3">
          <Link to="/incidents" className="btn btn-outline">Back to Incidents</Link>
          <button onClick={load} className="btn btn-primary">Retry</button>
        </div>
      </div>
    );
  }

  const cyElements = graph ? [
    ...graph.nodes.map(n => ({
      data: { ...n.data },
      classes: n.data.type,
    })),
    ...graph.edges.map(e => ({
      data: { ...e.data },
    })),
  ] : [];

  const cyStylesheet: any[] = [
    { selector: 'node', style: { label: 'data(label)', 'text-valign': 'bottom', 'text-margin-y': 8, color: '#2A1A12', 'font-size': '11px', 'font-weight': '600', 'font-family': 'Inter, sans-serif', 'background-color': '#EFE3D2', 'border-width': 2, 'border-color': '#6E4730', width: 40, height: 40 } },
    { selector: 'node.host', style: { 'background-color': '#E7DCC8', 'border-color': '#543524', shape: 'round-rectangle' as any } },
    { selector: 'node.user', style: { 'background-color': '#FAF6EE', 'border-color': '#7A4928', shape: 'ellipse' } },
    { selector: 'node.ip', style: { 'background-color': '#FEE2E2', 'border-color': '#b91c1c', shape: 'diamond' } },
    { selector: 'node[?malicious]', style: { 'border-color': '#b91c1c', 'border-width': 3 } },
    { selector: 'edge', style: { 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'arrow-scale': 0.8, 'line-color': 'data(color)', 'target-arrow-color': 'data(color)', width: 2, label: 'data(label)', color: '#543524', 'font-size': '9px', 'text-rotation': 'autorotate', 'text-margin-y': -8 } },
  ];

  // Parse explanation to make event citations clickable
  const renderExplanation = (text: string) => {
    const parts = text.split(/(\[evt-\d{5}\])/g);
    return parts.map((part, i) => {
      const match = part.match(/^\[(evt-\d{5})\]$/);
      if (match) {
        return (
          <button key={i} onClick={() => handleEventClick(match[1])} className="text-accent dark:text-brown-300 hover:underline font-mono text-xs mx-0.5 bg-brown-700/10 dark:bg-brown-800 px-1.5 py-0.5 rounded">
            {match[1]}
          </button>
        );
      }
      return <span key={i}>{part}</span>;
    });
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Back link */}
      <Link to="/incidents" className="inline-flex items-center gap-2 text-sm text-brown-600 dark:text-brown-300 hover:text-accent transition-colors">
        <ArrowLeft size={16} /> Back to Incidents
      </Link>

      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 mb-2">
            <span className={`badge ${SEV_BADGE[incident.severity]}`}>{incident.severity}</span>
            <span className="font-mono text-sm text-brown-600 dark:text-brown-300">{incident.id}</span>
            <span className="badge badge-low">{incident.status}</span>
          </div>
          <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">{incident.title}</h1>
          <p className="text-sm text-brown-600 dark:text-brown-300 mt-1">{incident.alert_count} alerts · {incident.kill_chain_stages.length} kill-chain stages</p>
        </div>
        <div className="flex items-center gap-4 shrink-0">
          <div className="text-center">
            <div className="text-4xl font-bold text-brown-900 dark:text-beige-100">{Math.round(incident.risk_score)}</div>
            <div className="text-xs text-brown-600 dark:text-brown-300">RISK SCORE</div>
            <button onClick={() => setShowRisk(!showRisk)} className="text-xs text-accent dark:text-brown-300 hover:underline mt-1 flex items-center gap-1">
              Why this rank? {showRisk ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
            </button>
          </div>
          <a href={api.getReportUrl(incident.id)} target="_blank" rel="noopener noreferrer" className="btn btn-outline">
            <FileText size={16} /> Export Report
          </a>
        </div>
      </div>

      {/* Risk breakdown */}
      {showRisk && (
        <div className="card animate-fadeIn">
          <h3 className="font-semibold mb-3 flex items-center gap-2"><Info size={16} className="text-accent dark:text-brown-300" /> Risk Score Breakdown</h3>
          <div className="grid md:grid-cols-5 gap-3">
            {Object.entries(incident.risk_breakdown).map(([key, item]) => (
              <div key={key} className="card-compact text-center bg-beige-100 dark:bg-brown-800">
                <div className="text-lg font-bold text-brown-900 dark:text-beige-100">{Math.round(item.value)}</div>
                <div className="text-xs text-brown-600 dark:text-brown-300 capitalize">{key.replace('_', ' ')}</div>
                <div className="text-[10px] text-brown-500 mt-1">weight: {item.weight}</div>
                <div className="text-[10px] text-brown-600 dark:text-brown-300 mt-0.5">{item.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Kill chain + ATT&CK */}
      <div className="grid md:grid-cols-2 gap-4">
        <div className="card">
          <h3 className="font-semibold mb-3 flex items-center gap-2"><Clock size={16} className="text-accent dark:text-brown-300" /> Kill-Chain Timeline</h3>
          <div className="flex items-center flex-wrap gap-2">
            {incident.kill_chain_stages.map((stage, i) => (
              <span key={i} className="flex items-center gap-2">
                <span className="bg-brown-800 text-beige-50 px-3 py-1 rounded-full text-xs font-medium">{stage}</span>
                {i < incident.kill_chain_stages.length - 1 && <span className="text-brown-500">→</span>}
              </span>
            ))}
          </div>
        </div>
        <div className="card">
          <h3 className="font-semibold mb-3 flex items-center gap-2"><Shield size={16} className="text-accent dark:text-brown-300" /> MITRE ATT&CK</h3>
          <div className="flex flex-wrap gap-2">
            {incident.technique_ids.map((tid) => (
              <span key={tid} className="bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 border border-beige-300 px-2 py-1 rounded text-xs font-mono">{tid}</span>
            ))}
          </div>
        </div>
      </div>

      {/* Affected */}
      <div className="grid md:grid-cols-3 gap-4">
        <div className="card-compact flex items-center gap-3 p-3"><Server size={18} className="text-brown-700 dark:text-brown-300" /><div><div className="text-xs text-brown-600 dark:text-brown-300">Hosts</div><div className="font-medium text-brown-900 dark:text-beige-100">{incident.affected_hosts.join(', ')}</div></div></div>
        <div className="card-compact flex items-center gap-3 p-3"><User size={18} className="text-accent dark:text-brown-300" /><div><div className="text-xs text-brown-600 dark:text-brown-300">Users</div><div className="font-medium text-brown-900 dark:text-beige-100">{incident.affected_users.join(', ')}</div></div></div>
        <div className="card-compact flex items-center gap-3 p-3"><Globe size={18} className="text-red-700 dark:text-red-400" /><div><div className="text-xs text-brown-600 dark:text-brown-300">External IPs</div><div className="font-medium text-brown-900 dark:text-beige-100">{incident.affected_ips.join(', ') || 'None'}</div></div></div>
      </div>

      {/* Attack Graph */}
      {cyElements.length > 0 && (
        <div className="card">
          <h3 className="font-semibold mb-3">Attack-Chain Graph</h3>
          <div className="bg-beige-200/70 dark:bg-beige-100 rounded-lg border border-beige-300 overflow-hidden" style={{ height: 400 }}>
            <CytoscapeComponent
              elements={cyElements}
              stylesheet={cyStylesheet}
              layout={{ name: 'cose', animate: true, padding: 40 } as any}
              style={{ width: '100%', height: '100%' }}
              cy={(cy: any) => { cyRef.current = cy; }}
            />
          </div>
          <div className="flex items-center gap-4 mt-3 text-xs text-brown-600 dark:text-brown-300">
            <span className="flex items-center gap-1"><span className="w-3 h-3 rounded bg-beige-200 border border-brown-700" /> Host</span>
            <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-full bg-beige-50 border border-accent" /> User</span>
            <span className="flex items-center gap-1"><span className="w-3 h-3 rotate-45 bg-red-100 border border-red-700" /> External IP</span>
          </div>
        </div>
      )}

      {/* AI Explanation */}
      <div className="card">
        <h3 className="font-semibold mb-3 flex items-center gap-2">🧠 AI-Grounded Explanation</h3>
        <div className="prose prose-sm max-w-none text-brown-800 dark:text-beige-200 leading-relaxed whitespace-pre-wrap">
          {renderExplanation(explanation || 'No explanation generated yet.')}
        </div>
        <div className="mt-3 text-xs text-brown-500 dark:text-brown-300 flex items-center gap-1">
          <Info size={12} /> Click any [evt-XXXXX] citation to view the raw log line
        </div>
      </div>

      {/* Selected event raw log */}
      {selectedEvent && (
        <div className="card border-accent/50 animate-fadeIn">
          <div className="flex items-center justify-between mb-2">
            <h4 className="font-semibold text-accent dark:text-brown-300 font-mono">{selectedEvent.id}</h4>
            <button onClick={() => setSelectedEvent(null)} className="text-brown-500 hover:text-brown-900 dark:hover:text-beige-100">✕</button>
          </div>
          <div className="bg-beige-200/80 dark:bg-brown-800 rounded-lg p-4 font-mono text-xs text-brown-900 dark:text-beige-100 overflow-x-auto border border-beige-300">
            <div><span className="text-brown-500 dark:text-brown-300">timestamp:</span> {selectedEvent.timestamp}</div>
            <div><span className="text-brown-500 dark:text-brown-300">source:</span> {selectedEvent.source}</div>
            <div><span className="text-brown-500 dark:text-brown-300">host:</span> {selectedEvent.host}</div>
            <div><span className="text-brown-500 dark:text-brown-300">user:</span> {selectedEvent.user}</div>
            <div><span className="text-brown-500 dark:text-brown-300">src_ip:</span> {selectedEvent.src_ip}</div>
            <div><span className="text-brown-500 dark:text-brown-300">dst_ip:</span> {selectedEvent.dst_ip}</div>
            <div><span className="text-brown-500 dark:text-brown-300">event_type:</span> {selectedEvent.event_type}</div>
            <div><span className="text-brown-500 dark:text-brown-300">severity:</span> {selectedEvent.severity_raw}</div>
            <div><span className="text-brown-500 dark:text-brown-300">raw_message:</span> {selectedEvent.raw_message}</div>
            <div><span className="text-brown-500 dark:text-brown-300">geo:</span> {selectedEvent.geo}</div>
            <div><span className="text-brown-500 dark:text-brown-300">bytes_out:</span> {selectedEvent.bytes_out}</div>
            <div><span className="text-brown-500 dark:text-brown-300">label:</span> <span className="badge-simulated px-1.5 py-0.5 rounded">{selectedEvent.data_source_label}</span></div>
          </div>
        </div>
      )}

      {/* Evidence table */}
      <div className="card">
        <button onClick={() => setShowEvidence(!showEvidence)} className="flex items-center justify-between w-full">
          <h3 className="font-semibold flex items-center gap-2"><AlertTriangle size={16} className="text-amber-700 dark:text-amber-400" /> Evidence ({incident.alerts.length} alerts)</h3>
          {showEvidence ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
        </button>
        {showEvidence && (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b border-beige-300 dark:border-brown-700">
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Alert</th>
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Rule</th>
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Method</th>
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Severity</th>
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Confidence</th>
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">ATT&CK</th>
                <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Event</th>
              </tr></thead>
              <tbody>
                {incident.alerts.map(a => (
                  <tr key={a.id} className="border-b border-beige-200 dark:border-brown-800 hover:bg-beige-200/60 dark:hover:bg-brown-800/50">
                    <td className="py-2 px-3 font-mono text-xs">{a.id}</td>
                    <td className="py-2 px-3 text-xs">{a.rule_id}</td>
                    <td className="py-2 px-3"><span className={`badge ${a.detection_method === 'rule' ? 'badge-medium' : 'badge-high'}`}>{a.detection_method}</span></td>
                    <td className="py-2 px-3"><span className={`badge ${SEV_BADGE[a.severity]}`}>{a.severity}</span></td>
                    <td className="py-2 px-3 font-mono">{(a.confidence * 100).toFixed(0)}%</td>
                    <td className="py-2 px-3 font-mono text-xs text-accent dark:text-brown-300">{a.technique_id}</td>
                    <td className="py-2 px-3">
                      <button onClick={() => handleEventClick(a.event_id)} className="text-accent dark:text-brown-300 hover:underline font-mono text-xs">{a.event_id}</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Response Actions */}
      <div className="card">
        <h3 className="font-semibold mb-4 flex items-center gap-2">🛡️ Response Actions</h3>
        <p className="text-xs text-amber-800 dark:text-amber-300 mb-3 flex items-center gap-1"><AlertTriangle size={12} /> All actions are SIMULATED — no real systems are affected</p>
        <div className="space-y-3">
          {incident.response_actions.length === 0 ? (
            <p className="text-brown-600 text-sm">No response actions suggested.</p>
          ) : incident.response_actions.map(action => (
            <div key={action.id} className="card-compact bg-beige-100 dark:bg-brown-800 flex items-center gap-4 p-3">
              <span className="text-2xl">{ACTION_ICONS[action.action_type] || '⚡'}</span>
              <div className="flex-1 min-w-0">
                <div className="font-medium text-brown-900 dark:text-beige-100">{action.action_type.replace('_', ' ').toUpperCase()}</div>
                <div className="text-sm text-brown-700 dark:text-beige-200">Target: <span className="font-mono font-semibold text-brown-900 dark:text-beige-50">{action.target}</span></div>
                <div className="text-xs text-brown-600 dark:text-brown-300">{action.description}</div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {action.status === 'pending' ? (
                  <>
                    <button onClick={() => handleApprove(action.id)} className="btn btn-primary text-xs px-3 py-1.5" title="Approve (A)">
                      <CheckCircle size={14} /> Approve
                    </button>
                    <button onClick={() => handleReject(action.id)} className="btn btn-danger text-xs px-3 py-1.5" title="Reject">
                      <XCircle size={14} /> Reject
                    </button>
                  </>
                ) : (
                  <span className={`badge ${action.status === 'approved' ? 'bg-green-700/15 text-green-800 ring-1 ring-green-700/30 dark:text-green-300' : 'bg-red-700/15 text-red-800 ring-1 ring-red-700/30 dark:text-red-300'}`}>
                    {action.status} by {action.analyst}
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Audit Trail */}
      {audit.length > 0 && (
        <div className="card">
          <h3 className="font-semibold mb-3">📋 Audit Trail</h3>
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {audit.map(entry => (
              <div key={entry.id} className="flex items-start gap-3 text-sm border-b border-beige-200 dark:border-brown-800 pb-2">
                <span className="text-xs text-brown-500 font-mono whitespace-nowrap">{new Date(entry.timestamp).toLocaleTimeString()}</span>
                <span className="font-medium text-brown-800 dark:text-beige-200">{entry.analyst}</span>
                <span className="text-brown-700 dark:text-beige-300 flex-1">{entry.details}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
