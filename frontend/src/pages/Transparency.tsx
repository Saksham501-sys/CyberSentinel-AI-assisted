import { useEffect, useState } from 'react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import { Eye, AlertTriangle, Info, Shield } from 'lucide-react';
import * as api from '../api';
import type { TransparencyData, WhyNotFlagged, PromptInjectionDemo } from '../types';

export default function Transparency() {
  const [data, setData] = useState<TransparencyData | null>(null);
  const [wnf, setWnf] = useState<WhyNotFlagged[]>([]);
  const [injection, setInjection] = useState<PromptInjectionDemo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const [t, w, inj] = await Promise.all([api.getTransparency(), api.getWhyNotFlagged(), api.getPromptInjectionDemo()]);
        if ((t as any).error) {
          setError((t as any).error);
        } else {
          setData(t);
        }
        setWnf(w);
        setInjection(inj);
      } catch (err: any) {
        setError(err?.message || 'Failed to load model transparency metrics.');
      }
      setLoading(false);
    })();
  }, []);

  if (loading) return <div className="skeleton h-96 rounded-xl animate-pulse" />;

  if (error || !data) {
    return (
      <div className="card border-red-700/30 p-8 text-center space-y-3 max-w-lg mx-auto mt-12">
        <AlertTriangle size={32} className="text-red-700 dark:text-red-400 mx-auto" />
        <h2 className="text-lg font-bold">Unable to Load Transparency Data</h2>
        <p className="text-sm text-brown-700 dark:text-beige-300">{error || 'No transparency data returned from backend.'}</p>
      </div>
    );
  }

  const cs = data.cybersentinel;
  const nb = data.naive_baseline;

  const comparisonData = [
    { metric: 'Precision', CyberSentinel: +(cs.precision * 100).toFixed(1), Baseline: +(nb.precision * 100).toFixed(1) },
    { metric: 'Recall', CyberSentinel: +(cs.recall * 100).toFixed(1), Baseline: +(nb.recall * 100).toFixed(1) },
    { metric: 'F1 Score', CyberSentinel: +(cs.f1 * 100).toFixed(1), Baseline: +(nb.f1 * 100).toFixed(1) },
  ];

  const fprData = [
    { metric: 'FPR', CyberSentinel: +(cs.fpr * 100).toFixed(2), Baseline: +(nb.fpr * 100).toFixed(2) },
    { metric: '1-FPR', CyberSentinel: +((1 - cs.fpr) * 100).toFixed(1), Baseline: +((1 - nb.fpr) * 100).toFixed(1) },
  ];

  return (
    <div className="space-y-6 animate-fadeIn">
      <div>
        <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">Model & Data Transparency</h1>
        <p className="text-sm text-brown-600 dark:text-brown-300">All metrics computed from ground-truth labels — nothing is hardcoded</p>
      </div>

      {/* Data provenance */}
      <div className="card-compact p-3 flex items-center gap-3">
        <span className="badge badge-simulated flex items-center gap-1"><Eye size={10} /> {data.data_provenance.data_source_label}</span>
        <span className="text-sm text-brown-700 dark:text-beige-300">{data.data_provenance.total_events.toLocaleString()} events ({data.data_provenance.malicious_events} malicious, {data.data_provenance.benign_events} benign)</span>
      </div>

      {/* Metrics cards */}
      <div className="grid md:grid-cols-2 gap-6">
        {/* CyberSentinel */}
        <div className="card">
          <h3 className="font-semibold mb-3 text-accent dark:text-brown-300 flex items-center gap-2"><Shield size={16} /> CyberSentinel Detection</h3>
          <div className="grid grid-cols-2 gap-3 mb-4">
            <div className="text-center"><div className="text-3xl font-bold text-brown-900 dark:text-beige-100">{(cs.precision * 100).toFixed(1)}%</div><div className="text-xs text-brown-600 dark:text-brown-300">Precision</div></div>
            <div className="text-center"><div className="text-3xl font-bold text-brown-900 dark:text-beige-100">{(cs.recall * 100).toFixed(1)}%</div><div className="text-xs text-brown-600 dark:text-brown-300">Recall</div></div>
            <div className="text-center"><div className="text-3xl font-bold text-brown-900 dark:text-beige-100">{(cs.f1 * 100).toFixed(1)}%</div><div className="text-xs text-brown-600 dark:text-brown-300">F1 Score</div></div>
            <div className="text-center"><div className="text-3xl font-bold text-amber-800 dark:text-amber-300">{(cs.fpr * 100).toFixed(2)}%</div><div className="text-xs text-brown-600 dark:text-brown-300">False Positive Rate</div></div>
          </div>
          <h4 className="text-sm font-semibold mb-2 text-brown-600 dark:text-brown-300">Confusion Matrix</h4>
          <div className="grid grid-cols-2 gap-1 text-center text-sm max-w-xs">
            <div className="bg-green-700/15 text-green-900 dark:text-green-300 p-2 rounded">TP: {cs.confusion_matrix.tp}</div>
            <div className="bg-red-700/15 text-red-900 dark:text-red-300 p-2 rounded">FP: {cs.confusion_matrix.fp}</div>
            <div className="bg-amber-700/15 text-amber-900 dark:text-amber-300 p-2 rounded">FN: {cs.confusion_matrix.fn}</div>
            <div className="bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 p-2 rounded">TN: {cs.confusion_matrix.tn}</div>
          </div>
        </div>

        {/* Naive baseline */}
        <div className="card">
          <h3 className="font-semibold mb-3 text-brown-600 dark:text-brown-300 flex items-center gap-2"><AlertTriangle size={16} /> Naive Baseline (severity ≥ medium)</h3>
          <div className="grid grid-cols-2 gap-3 mb-4">
            <div className="text-center"><div className="text-3xl font-bold text-brown-600 dark:text-brown-300">{(nb.precision * 100).toFixed(1)}%</div><div className="text-xs text-brown-500">Precision</div></div>
            <div className="text-center"><div className="text-3xl font-bold text-brown-600 dark:text-brown-300">{(nb.recall * 100).toFixed(1)}%</div><div className="text-xs text-brown-500">Recall</div></div>
            <div className="text-center"><div className="text-3xl font-bold text-brown-600 dark:text-brown-300">{(nb.f1 * 100).toFixed(1)}%</div><div className="text-xs text-brown-500">F1 Score</div></div>
            <div className="text-center"><div className="text-3xl font-bold text-red-700 dark:text-red-400">{(nb.fpr * 100).toFixed(2)}%</div><div className="text-xs text-brown-500">False Positive Rate</div></div>
          </div>
          <h4 className="text-sm font-semibold mb-2 text-brown-600 dark:text-brown-300">Confusion Matrix</h4>
          <div className="grid grid-cols-2 gap-1 text-center text-sm max-w-xs">
            <div className="bg-green-700/10 text-green-900 dark:text-green-300 p-2 rounded">TP: {nb.confusion_matrix.tp}</div>
            <div className="bg-red-700/10 text-red-900 dark:text-red-300 p-2 rounded">FP: {nb.confusion_matrix.fp}</div>
            <div className="bg-amber-700/10 text-amber-900 dark:text-amber-300 p-2 rounded">FN: {nb.confusion_matrix.fn}</div>
            <div className="bg-beige-200 dark:bg-brown-800 text-brown-800 dark:text-beige-200 p-2 rounded">TN: {nb.confusion_matrix.tn}</div>
          </div>
        </div>
      </div>

      {/* Comparison chart */}
      <div className="grid md:grid-cols-2 gap-6">
        <div className="card">
          <h3 className="font-semibold mb-3">Model Comparison</h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={comparisonData}>
              <XAxis dataKey="metric" tick={{ fill: '#6E4730', fontSize: 12 }} />
              <YAxis tick={{ fill: '#6E4730', fontSize: 12 }} domain={[0, 100]} />
              <Tooltip contentStyle={{ background: '#FAF6EE', border: '1px solid #D6C4AA', borderRadius: '8px', color: '#2A1A12' }} />
              <Legend />
              <Bar dataKey="CyberSentinel" fill="#7A4928" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Baseline" fill="#C8A27A" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="card">
          <h3 className="font-semibold mb-3">False Positive Rate Comparison</h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={fprData}>
              <XAxis dataKey="metric" tick={{ fill: '#6E4730', fontSize: 12 }} />
              <YAxis tick={{ fill: '#6E4730', fontSize: 12 }} domain={[0, 100]} />
              <Tooltip contentStyle={{ background: '#FAF6EE', border: '1px solid #D6C4AA', borderRadius: '8px', color: '#2A1A12' }} />
              <Legend />
              <Bar dataKey="CyberSentinel" fill="#7A4928" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Baseline" fill="#C8A27A" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Detection breakdown */}
      <div className="card">
        <h3 className="font-semibold mb-3">Detection Method Breakdown</h3>
        <div className="flex gap-6">
          <div><span className="text-2xl font-bold text-accent dark:text-brown-300">{data.detection_breakdown.rule_based_alerts}</span><div className="text-xs text-brown-600 dark:text-brown-300">Rule-Based</div></div>
          <div><span className="text-2xl font-bold text-amber-800 dark:text-amber-300">{data.detection_breakdown.anomaly_based_alerts}</span><div className="text-xs text-brown-600 dark:text-brown-300">ML Anomaly</div></div>
          <div><span className="text-2xl font-bold text-brown-900 dark:text-beige-100">{data.detection_breakdown.total_alerts}</span><div className="text-xs text-brown-600 dark:text-brown-300">Total Alerts</div></div>
        </div>
      </div>

      {/* Prompt Injection Demo */}
      {injection && injection.injection_detected && (
        <div className="card border-amber-700/35">
          <h3 className="font-semibold mb-3 flex items-center gap-2">🧪 Prompt-Injection Guard Demo</h3>
          <div className="space-y-3">
            <div>
              <div className="text-xs text-brown-600 dark:text-brown-300 mb-1">Original log message (contains injection):</div>
              <div className="bg-red-600/10 border border-red-700/25 rounded-lg p-3 font-mono text-xs text-red-900 dark:text-red-300 break-all">{injection.original_log}</div>
            </div>
            <div>
              <div className="text-xs text-brown-600 dark:text-brown-300 mb-1">Sanitized (safe for LLM):</div>
              <div className="bg-green-700/10 border border-green-700/25 rounded-lg p-3 font-mono text-xs text-green-900 dark:text-green-300 break-all">{injection.sanitized_log}</div>
            </div>
            <div className="text-sm text-brown-700 dark:text-beige-200"><Info size={14} className="inline mr-1 text-accent dark:text-brown-300" />{injection.explanation}</div>
          </div>
        </div>
      )}

      {/* Why Not Flagged */}
      {wnf.length > 0 && (
        <div className="card">
          <h3 className="font-semibold mb-3 flex items-center gap-2"><Eye size={16} className="text-accent dark:text-brown-300" /> "Why Not Flagged?" — Benign Events Explained</h3>
          <div className="space-y-3 max-h-80 overflow-y-auto">
            {wnf.slice(0, 20).map((item, i) => (
              <div key={i} className="card-compact bg-beige-100 dark:bg-brown-800 p-3">
                <div className="flex items-center gap-2 mb-1">
                  <span className="font-mono text-xs text-brown-600 dark:text-brown-300">{item.event.id}</span>
                  <span className="badge badge-low">{item.event.source}</span>
                  <span className="text-xs text-brown-600 dark:text-brown-300">{item.event.host}</span>
                </div>
                <div className="text-xs text-brown-700 dark:text-beige-300 mb-1 truncate">{item.event.raw_message}</div>
                <ul className="text-xs text-green-800 dark:text-green-300 space-y-0.5">
                  {item.reasons.map((r, j) => <li key={j}>✓ {r}</li>)}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Known limitations */}
      <div className="card">
        <h3 className="font-semibold mb-3">Known Limitations</h3>
        <ul className="space-y-2 text-sm text-brown-700 dark:text-beige-300">
          {data.known_limitations.map((l, i) => (
            <li key={i} className="flex items-start gap-2"><AlertTriangle size={14} className="text-amber-700 dark:text-amber-300 shrink-0 mt-0.5" />{l}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}
