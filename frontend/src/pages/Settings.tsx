import { useEffect, useState } from 'react';
import { Settings as SettingsIcon, Moon, Sun, Save, RotateCcw } from 'lucide-react';
import * as api from '../api';

export default function SettingsPage() {
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [reseeding, setReseeding] = useState(false);
  const [message, setMessage] = useState('');

  useEffect(() => {
    (async () => {
      try { setSettings(await api.getSettings()); } catch { /* empty */ }
      setLoading(false);
    })();
  }, []);

  const save = async () => {
    setSaving(true);
    try {
      await api.updateSettings(settings);
      setMessage('Settings saved!');
      setTimeout(() => setMessage(''), 3000);
    } catch { setMessage('Failed to save'); }
    setSaving(false);
  };

  const reseed = async () => {
    setReseeding(true);
    try {
      const res = await api.resetData();
      setMessage(`Database reset: ${(res as any).total_events} events, ${(res as any).total_incidents} incidents`);
    } catch { setMessage('Reset failed'); }
    setReseeding(false);
  };

  const toggleTheme = () => {
    const newTheme = settings.theme === 'dark' ? 'beige' : 'dark';
    setSettings(s => ({ ...s, theme: newTheme }));
    document.documentElement.classList.toggle('dark', newTheme === 'dark');
  };

  if (loading) return <div className="skeleton h-96 rounded-xl animate-pulse" />;

  return (
    <div className="space-y-6 animate-fadeIn max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">Settings</h1>
        <p className="text-sm text-brown-600 dark:text-brown-300">Configure CyberSentinel behavior and appearance</p>
      </div>

      {message && <div className="card-compact p-3 bg-brown-700/10 border-accent/40 text-accent dark:text-brown-300 text-sm font-medium">{message}</div>}

      {/* Theme */}
      <div className="card">
        <h3 className="font-semibold mb-4 flex items-center gap-2"><SettingsIcon size={16} className="text-accent dark:text-brown-300" /> Appearance</h3>
        <div className="flex items-center justify-between">
          <span className="text-sm text-brown-700 dark:text-beige-200">Theme</span>
          <button onClick={toggleTheme} className="btn btn-outline">
            {settings.theme === 'dark' ? <><Moon size={16} /> Dark Espresso</> : <><Sun size={16} /> Beige & Brown</>}
          </button>
        </div>
      </div>

      {/* LLM Provider */}
      <div className="card">
        <h3 className="font-semibold mb-4">LLM Provider</h3>
        <select
          value={settings.llm_provider || 'mock'}
          onChange={e => setSettings(s => ({ ...s, llm_provider: e.target.value }))}
          className="input"
        >
          <option value="mock">Mock (Template-based, no API key needed)</option>
          <option value="anthropic">Anthropic (requires ANTHROPIC_API_KEY env var)</option>
          <option value="openai">OpenAI (requires OPENAI_API_KEY env var)</option>
        </select>
        <p className="text-xs text-brown-600 dark:text-brown-300 mt-2">The mock provider generates deterministic, evidence-grounded explanations using templates.</p>
      </div>

      {/* Detection Thresholds */}
      <div className="card">
        <h3 className="font-semibold mb-4">Detection Thresholds</h3>
        <div className="space-y-4">
          <div>
            <label className="text-sm text-brown-700 dark:text-beige-200 block mb-1">Detection Confidence Threshold</label>
            <input
              type="number"
              step="0.05"
              min="0"
              max="1"
              value={settings.detection_threshold || '0.5'}
              onChange={e => setSettings(s => ({ ...s, detection_threshold: e.target.value }))}
              className="input"
            />
          </div>
          <div>
            <label className="text-sm text-brown-700 dark:text-beige-200 block mb-1">Anomaly Contamination Factor</label>
            <input
              type="number"
              step="0.01"
              min="0.01"
              max="0.5"
              value={settings.anomaly_contamination || '0.03'}
              onChange={e => setSettings(s => ({ ...s, anomaly_contamination: e.target.value }))}
              className="input"
            />
          </div>
          <div>
            <label className="text-sm text-brown-700 dark:text-beige-200 block mb-1">Correlation Time Window (seconds)</label>
            <input
              type="number"
              min="60"
              max="86400"
              value={settings.correlation_time_window || '3600'}
              onChange={e => setSettings(s => ({ ...s, correlation_time_window: e.target.value }))}
              className="input"
            />
          </div>
        </div>
      </div>

      {/* Threat Intel Keys */}
      <div className="card">
        <h3 className="font-semibold mb-4">Threat Intelligence (optional)</h3>
        <p className="text-xs text-brown-600 dark:text-brown-300 mb-3">Set via environment variables. Local IOC list is always available.</p>
        <div className="space-y-2 text-sm text-brown-700 dark:text-beige-200">
          <div className="flex items-center gap-2"><span className="font-mono text-xs bg-beige-200 dark:bg-brown-800 px-2 py-1 rounded border border-beige-300">ABUSEIPDB_KEY</span> <span>{settings.abuseipdb_key ? '✅ Set' : '❌ Not set'}</span></div>
          <div className="flex items-center gap-2"><span className="font-mono text-xs bg-beige-200 dark:bg-brown-800 px-2 py-1 rounded border border-beige-300">OTX_KEY</span> <span>{settings.otx_key ? '✅ Set' : '❌ Not set'}</span></div>
        </div>
      </div>

      {/* Actions */}
      <div className="flex gap-3">
        <button onClick={save} disabled={saving} className="btn btn-primary flex-1"><Save size={16} /> Save Settings</button>
        <button onClick={reseed} disabled={reseeding} className="btn btn-outline">
          {reseeding ? <span className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin" /> : <RotateCcw size={16} />}
          Reset & Re-seed
        </button>
      </div>
    </div>
  );
}
