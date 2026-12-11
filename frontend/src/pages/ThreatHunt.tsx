import { useState } from 'react';
import { Search, ArrowRight, Info } from 'lucide-react';
import * as api from '../api';
import type { HuntResult } from '../types';

const EXAMPLES = [
  'logins from new countries',
  'failed logins',
  'large downloads',
  'lateral movement',
  'phishing emails',
  'ransomware',
  'credential dumping',
  'c2 communication',
];

export default function ThreatHunt() {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<HuntResult | null>(null);
  const [loading, setLoading] = useState(false);

  const runQuery = async (q: string) => {
    const text = q || query;
    if (!text.trim()) return;
    setLoading(true);
    try {
      const res = await api.runHunt(text);
      setResult(res);
    } catch { /* empty */ }
    setLoading(false);
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      <div>
        <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">Threat Hunt</h1>
        <p className="text-sm text-brown-600 dark:text-brown-300">Search with natural language — the query is translated and shown before execution</p>
      </div>

      {/* Search */}
      <div className="card">
        <div className="flex gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-brown-500" size={18} />
            <input
              type="text"
              value={query}
              onChange={e => setQuery(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && runQuery(query)}
              placeholder="e.g. logins from new countries followed by large downloads"
              className="input pl-10"
            />
          </div>
          <button onClick={() => runQuery(query)} disabled={loading} className="btn btn-primary">
            {loading ? <span className="w-4 h-4 border-2 border-beige-50 border-t-transparent rounded-full animate-spin" /> : <ArrowRight size={16} />}
            Search
          </button>
        </div>

        {/* Example queries */}
        <div className="flex flex-wrap gap-2 mt-3">
          {EXAMPLES.map(ex => (
            <button key={ex} onClick={() => { setQuery(ex); runQuery(ex); }} className="text-xs bg-beige-200 dark:bg-brown-800 hover:bg-beige-300 dark:hover:bg-brown-700 text-brown-800 dark:text-beige-200 px-3 py-1.5 rounded-full transition-colors border border-beige-300 dark:border-brown-700">
              {ex}
            </button>
          ))}
        </div>
      </div>

      {/* Results */}
      {result && (
        <div className="space-y-4 animate-fadeIn">
          {/* Parsed query */}
          <div className="card-compact p-4 border-accent/40">
            <div className="flex items-center gap-2 text-sm text-accent dark:text-brown-300 font-medium mb-1"><Info size={14} /> Translated Query</div>
            <p className="text-brown-800 dark:text-beige-200">{result.parsed_query}</p>
            {result.structured_query && (
              <pre className="text-xs text-brown-800 dark:text-beige-200 mt-2 bg-beige-200/80 dark:bg-brown-800 p-2 rounded font-mono overflow-x-auto border border-beige-300">
                {JSON.stringify(result.structured_query, null, 2)}
              </pre>
            )}
          </div>

          {/* Count */}
          <div className="text-sm text-brown-600 dark:text-brown-300">{result.total} events found</div>

          {/* Results table */}
          {result.results.length > 0 && (
            <div className="card overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-beige-300 dark:border-brown-700">
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">ID</th>
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Time</th>
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Source</th>
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Host</th>
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">User</th>
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Type</th>
                    <th className="text-left py-2 px-3 text-brown-600 dark:text-brown-300">Message</th>
                  </tr>
                </thead>
                <tbody>
                  {result.results.slice(0, 100).map(evt => (
                    <tr key={evt.id} className={`border-b border-beige-200 dark:border-brown-800 hover:bg-beige-200/60 dark:hover:bg-brown-800/50 ${evt.is_malicious ? 'bg-red-600/5' : ''}`}>
                      <td className="py-2 px-3 font-mono text-xs text-accent dark:text-brown-300">{evt.id}</td>
                      <td className="py-2 px-3 text-xs text-brown-600 dark:text-brown-300">{evt.timestamp?.split('T')[1]?.slice(0, 8)}</td>
                      <td className="py-2 px-3"><span className="badge badge-low">{evt.source}</span></td>
                      <td className="py-2 px-3 text-xs">{evt.host}</td>
                      <td className="py-2 px-3 text-xs">{evt.user}</td>
                      <td className="py-2 px-3 text-xs">{evt.event_type}</td>
                      <td className="py-2 px-3 text-xs text-brown-700 dark:text-beige-300 max-w-xs truncate">{evt.raw_message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
