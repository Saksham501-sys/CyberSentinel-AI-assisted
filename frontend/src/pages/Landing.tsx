import { useNavigate } from 'react-router-dom';
import { Shield, ArrowRight, Zap, Brain, CheckCircle, AlertTriangle, Eye, Lock } from 'lucide-react';
import { useState } from 'react';
import * as api from '../api';

export default function Landing() {
  const nav = useNavigate();
  const [seeding, setSeeding] = useState(false);
  const [stats, setStats] = useState<{ events: number; alerts: number; incidents: number } | null>(null);

  const handleLaunch = async () => {
    setSeeding(true);
    try {
      const res = await api.seedData();
      setStats({ events: res.total_events, alerts: res.total_alerts, incidents: res.total_incidents });
      setTimeout(() => nav('/dashboard'), 1200);
    } catch {
      nav('/dashboard');
    }
  };

  return (
    <div className="min-h-screen bg-beige-100 text-brown-900">
      {/* Hero */}
      <section className="relative overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-br from-brown-300/20 via-transparent to-beige-300/30" />
        <div className="absolute top-20 left-1/2 -translate-x-1/2 w-[600px] h-[600px] bg-brown-400/10 rounded-full blur-3xl" />
        <nav className="relative z-10 flex items-center justify-between px-8 py-5 max-w-7xl mx-auto">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 bg-brown-800 rounded-xl flex items-center justify-center shadow-sm">
              <Shield className="w-6 h-6 text-beige-50" />
            </div>
            <span className="font-bold text-xl tracking-tight text-brown-900">CyberSentinel</span>
          </div>
          <span className="badge badge-simulated text-xs flex items-center gap-1"><Eye size={10} /> DEMO</span>
        </nav>

        <div className="relative z-10 max-w-4xl mx-auto text-center px-6 pt-16 pb-20">
          <div className="inline-flex items-center gap-2 bg-brown-800/10 text-brown-800 border border-brown-400/30 rounded-full px-4 py-1.5 text-sm font-medium mb-8">
            <Zap size={14} /> AI-Assisted Security Operations Center
          </div>
          <h1 className="text-5xl md:text-6xl font-extrabold leading-tight mb-6 tracking-tight text-brown-900">
            From <span className="text-brown-600">5,000 raw alerts</span>
            <br />to <span className="text-accent">12 actionable incidents</span>
          </h1>
          <p className="text-lg text-brown-700 max-w-2xl mx-auto mb-10 leading-relaxed">
            CyberSentinel ingests multi-source security logs, correlates scattered alerts into
            attack-chain incidents mapped to MITRE ATT&CK, ranks them by real business risk,
            and explains them in plain language grounded in log evidence.
          </p>

          <button
            onClick={handleLaunch}
            disabled={seeding}
            className="btn btn-primary text-lg px-8 py-3.5 rounded-xl shadow-lg shadow-brown-900/15 hover:shadow-brown-900/25 transition-all"
          >
            {seeding ? (
              stats ? (
                <span className="flex items-center gap-2">
                  <CheckCircle size={20} /> {stats.events} events → {stats.incidents} incidents
                </span>
              ) : (
                <span className="flex items-center gap-2">
                  <span className="w-5 h-5 border-2 border-beige-50 border-t-transparent rounded-full animate-spin" />
                  Generating simulated data...
                </span>
              )
            ) : (
              <span className="flex items-center gap-2">Launch Live Demo <ArrowRight size={20} /></span>
            )}
          </button>
        </div>
      </section>

      {/* Counter strip */}
      <section className="bg-beige-200/70 border-y border-beige-300">
        <div className="max-w-6xl mx-auto grid grid-cols-2 md:grid-cols-4 gap-6 py-10 px-6 text-center">
          {[
            { label: 'Raw Events Ingested', value: '~5,000' },
            { label: 'Correlated Incidents', value: '~12' },
            { label: 'Alert Reduction', value: '>99%' },
            { label: 'ATT&CK Techniques', value: '30+' },
          ].map((s) => (
            <div key={s.label}>
              <div className="text-3xl font-bold text-accent">{s.value}</div>
              <div className="text-sm text-brown-600 mt-1">{s.label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* How it works */}
      <section className="max-w-6xl mx-auto py-20 px-6">
        <h2 className="text-3xl font-bold text-center mb-12 text-brown-900">How CyberSentinel Works</h2>
        <div className="grid md:grid-cols-4 gap-6">
          {[
            { step: '1', icon: Zap, title: 'Ingest & Normalize', desc: 'Multi-source logs (auth, network, endpoint, email) normalized into a unified schema.' },
            { step: '2', icon: Brain, title: 'Detect & Correlate', desc: 'Sigma-style rules + IsolationForest ML detect threats. NetworkX groups alerts into attack-chain incidents.' },
            { step: '3', icon: AlertTriangle, title: 'Rank & Explain', desc: 'Risk scoring by severity, confidence, asset criticality, chain depth, and threat intel. AI explains findings citing evidence.' },
            { step: '4', icon: CheckCircle, title: 'Respond & Audit', desc: 'Recommended playbooks (block, isolate, reset) execute only after human approval. Every decision logged.' },
          ].map((item) => (
            <div key={item.step} className="card relative group hover:border-accent/50 transition-colors">
              <div className="absolute -top-3 -left-3 w-8 h-8 bg-brown-800 rounded-lg flex items-center justify-center text-beige-50 font-bold text-sm shadow-md">
                {item.step}
              </div>
              <item.icon className="w-8 h-8 text-accent mb-4 mt-2" />
              <h3 className="font-semibold text-brown-900 mb-2">{item.title}</h3>
              <p className="text-sm text-brown-700 leading-relaxed">{item.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Features grid */}
      <section className="bg-beige-200/50 py-20 px-6 border-y border-beige-300/60">
        <div className="max-w-6xl mx-auto">
          <h2 className="text-3xl font-bold text-center mb-12 text-brown-900">Key Features</h2>
          <div className="grid md:grid-cols-3 gap-5">
            {[
              { icon: '🔗', title: 'Attack-Chain Graphs', desc: 'Interactive Cytoscape.js visualization of multi-stage attacks with MITRE ATT&CK technique tagging.' },
              { icon: '🧠', title: 'Grounded AI Explanations', desc: 'Every sentence cites evidence event IDs. Click a citation to see the raw log. Insufficient evidence is stated, never guessed.' },
              { icon: '🛡️', title: 'Human-in-the-Loop', desc: 'No destructive action executes without analyst approval. Full audit trail of every decision.' },
              { icon: '📊', title: 'Honest Transparency', desc: 'Precision, recall, F1, false-positive rate computed from ground-truth — not hardcoded. Known limitations disclosed.' },
              { icon: '🔍', title: 'Natural-Language Hunt', desc: 'Search like "logins from new countries followed by large downloads" — query shown before execution.' },
              { icon: '🧪', title: 'Prompt-Injection Guard', desc: 'Log content is untrusted data. Injection attempts in log messages are detected, neutralized, and flagged.' },
            ].map((f) => (
              <div key={f.title} className="card-compact p-4 hover:border-accent/40 transition-colors">
                <div className="text-2xl mb-3">{f.icon}</div>
                <h3 className="font-semibold text-brown-900 mb-1">{f.title}</h3>
                <p className="text-sm text-brown-700">{f.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Honest limits */}
      <section className="max-w-4xl mx-auto py-20 px-6">
        <h2 className="text-3xl font-bold text-center mb-4 text-brown-900">Honest Limitations</h2>
        <p className="text-brown-600 text-center mb-8">CyberSentinel is a research demo, not production software.</p>
        <div className="card space-y-3">
          {[
            'All data in this demo is SIMULATED — no live feeds are connected by default.',
            'Detection rules are tuned for the synthetic dataset and may not generalize.',
            'The anomaly model uses 5 features; production would need deeper behavioral signals.',
            'AI explanations assist analysts — they do not replace human judgment.',
            'Response actions are simulated and do not affect real infrastructure.',
          ].map((l, i) => (
            <div key={i} className="flex items-start gap-3 text-sm">
              <Lock size={14} className="text-amber-800 shrink-0 mt-0.5" />
              <span className="text-brown-800">{l}</span>
            </div>
          ))}
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-beige-300 py-8 text-center text-sm text-brown-600">
        <p>CyberSentinel — AI-Assisted Security Operations Center</p>
        <p className="mt-1">Built for research and education. Not intended for production use.</p>
      </footer>
    </div>
  );
}
