import { useEffect, useState } from 'react';
import { Server, Shield, AlertTriangle } from 'lucide-react';
import * as api from '../api';
import type { Asset } from '../types';

export default function Assets() {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    (async () => {
      try { setAssets(await api.getAssets()); } catch { /* empty */ }
      setLoading(false);
    })();
  }, []);

  if (loading) return <div className="skeleton h-96 rounded-xl animate-pulse" />;

  const critColor = (c: number) => {
    if (c >= 9) return 'text-red-700 dark:text-red-400';
    if (c >= 7) return 'text-amber-800 dark:text-amber-300';
    if (c >= 4) return 'text-accent dark:text-brown-300';
    return 'text-brown-600 dark:text-brown-300';
  };

  const critBar = (c: number) => {
    const pct = (c / 10) * 100;
    const color = c >= 9 ? 'bg-red-700' : c >= 7 ? 'bg-amber-700' : c >= 4 ? 'bg-accent' : 'bg-brown-400';
    return (
      <div className="w-full bg-beige-200 dark:bg-brown-800 rounded-full h-1.5">
        <div className={`${color} h-1.5 rounded-full`} style={{ width: `${pct}%` }} />
      </div>
    );
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      <div>
        <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">Asset Inventory</h1>
        <p className="text-sm text-brown-600 dark:text-brown-300">Criticality, exposure, and open incidents for all monitored assets</p>
      </div>

      <div className="card overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-beige-300 dark:border-brown-700">
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">Asset</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">IP</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">Type</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">Criticality</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">Owner</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">Department</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">OS</th>
              <th className="text-left py-3 px-4 text-brown-600 dark:text-brown-300">Open Incidents</th>
            </tr>
          </thead>
          <tbody>
            {assets.map(a => (
              <tr key={a.id} className="border-b border-beige-200 dark:border-brown-800 hover:bg-beige-200/60 dark:hover:bg-brown-800/50 transition-colors">
                <td className="py-3 px-4">
                  <div className="flex items-center gap-2">
                    <Server size={14} className={critColor(a.criticality)} />
                    <span className="font-medium text-brown-900 dark:text-beige-100">{a.hostname}</span>
                  </div>
                </td>
                <td className="py-3 px-4 font-mono text-xs text-brown-700 dark:text-beige-300">{a.ip_address}</td>
                <td className="py-3 px-4"><span className="badge badge-low">{a.asset_type}</span></td>
                <td className="py-3 px-4">
                  <div className="flex items-center gap-2 w-28">
                    <span className={`font-bold ${critColor(a.criticality)}`}>{a.criticality}/10</span>
                    {critBar(a.criticality)}
                  </div>
                </td>
                <td className="py-3 px-4 text-brown-700 dark:text-beige-300">{a.owner}</td>
                <td className="py-3 px-4 text-brown-700 dark:text-beige-300">{a.department}</td>
                <td className="py-3 px-4 text-xs text-brown-600 dark:text-brown-300">{a.os_info}</td>
                <td className="py-3 px-4">
                  {(a.open_incidents || 0) > 0 ? (
                    <span className="badge badge-critical flex items-center gap-1 w-fit"><AlertTriangle size={10} /> {a.open_incidents}</span>
                  ) : (
                    <span className="badge badge-low flex items-center gap-1 w-fit"><Shield size={10} /> 0</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
