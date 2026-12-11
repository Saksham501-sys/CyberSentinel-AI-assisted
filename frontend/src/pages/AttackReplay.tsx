import { useState, useEffect, useRef } from 'react';
import { Play, Pause, RotateCcw, Gauge } from 'lucide-react';
import * as api from '../api';
import type { Event } from '../types';

export default function AttackReplay() {
  const [events, setEvents] = useState<Event[]>([]);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(5);
  const [scenario, setScenario] = useState('all');
  const [progress, setProgress] = useState(0);
  const wsRef = useRef<WebSocket | null>(null);
  const tickerRef = useRef<HTMLDivElement>(null);

  const startReplay = async () => {
    setEvents([]);
    setProgress(0);
    const ws = api.createWebSocket();
    wsRef.current = ws;
    ws.onmessage = (msg) => {
      const data = JSON.parse(msg.data);
      if (data.type === 'event') {
        setEvents(prev => [...prev.slice(-500), data.data as Event]);
        setProgress(data.progress || 0);
      }
      if (data.type === 'replay_complete') {
        setPlaying(false);
        setProgress(100);
      }
    };
    ws.onopen = async () => {
      await api.startReplay(speed, scenario);
      setPlaying(true);
    };
    ws.onerror = () => setPlaying(false);
    ws.onclose = () => setPlaying(false);
  };

  const stopReplay = async () => {
    await api.stopReplay();
    setPlaying(false);
    wsRef.current?.close();
  };

  const reset = () => {
    stopReplay();
    setEvents([]);
    setProgress(0);
  };

  useEffect(() => {
    if (tickerRef.current) {
      tickerRef.current.scrollTop = tickerRef.current.scrollHeight;
    }
  }, [events]);

  useEffect(() => {
    return () => { wsRef.current?.close(); };
  }, []);

  const malCount = events.filter(e => e.is_malicious).length;
  const srcCounts = events.reduce((acc, e) => { acc[e.source] = (acc[e.source] || 0) + 1; return acc; }, {} as Record<string, number>);

  const sevColor = (s: string) => {
    if (s === 'critical') return 'text-red-700 dark:text-red-400 font-semibold';
    if (s === 'high') return 'text-amber-800 dark:text-amber-300 font-semibold';
    if (s === 'medium') return 'text-sky-800 dark:text-sky-300';
    return 'text-brown-500 dark:text-brown-300';
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      <div>
        <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">Attack Replay</h1>
        <p className="text-sm text-brown-600 dark:text-brown-300">Replay simulated attack scenarios and watch the alert chain assemble in real time</p>
      </div>

      {/* Controls */}
      <div className="card flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-2">
          <label className="text-sm text-brown-700 dark:text-beige-200">Scenario:</label>
          <select value={scenario} onChange={e => setScenario(e.target.value)} className="input w-52" disabled={playing}>
            <option value="all">All Scenarios</option>
            <option value="attack-phishing-chain">Phishing → Exfiltration</option>
            <option value="attack-brute-force">Brute Force → Takeover</option>
            <option value="attack-ransomware">Ransomware</option>
          </select>
        </div>
        <div className="flex items-center gap-2">
          <Gauge size={16} className="text-brown-500" />
          <label className="text-sm text-brown-700 dark:text-beige-200">Speed:</label>
          <input type="range" min={1} max={50} value={speed} onChange={e => setSpeed(Number(e.target.value))} className="w-24 accent-accent" disabled={playing} />
          <span className="text-sm font-mono text-accent dark:text-brown-300 font-semibold">{speed}x</span>
        </div>
        <div className="flex items-center gap-2 ml-auto">
          {!playing ? (
            <button onClick={startReplay} className="btn btn-primary"><Play size={16} /> Play</button>
          ) : (
            <button onClick={stopReplay} className="btn btn-danger"><Pause size={16} /> Stop</button>
          )}
          <button onClick={reset} className="btn btn-ghost"><RotateCcw size={16} /> Reset</button>
        </div>
      </div>

      {/* Progress */}
      <div className="card-compact p-3">
        <div className="flex items-center justify-between text-sm mb-2">
          <span className="text-brown-600 dark:text-brown-300">Progress</span>
          <span className="font-mono text-accent dark:text-brown-300 font-semibold">{progress.toFixed(1)}%</span>
        </div>
        <div className="w-full bg-beige-200 dark:bg-brown-800 rounded-full h-2">
          <div className="bg-accent dark:bg-brown-300 h-2 rounded-full transition-all duration-300" style={{ width: `${progress}%` }} />
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="card-compact p-3 text-center"><div className="text-2xl font-bold text-brown-900 dark:text-beige-100">{events.length}</div><div className="text-xs text-brown-600 dark:text-brown-300">Events</div></div>
        <div className="card-compact p-3 text-center"><div className="text-2xl font-bold text-red-700 dark:text-red-400">{malCount}</div><div className="text-xs text-brown-600 dark:text-brown-300">Malicious</div></div>
        <div className="card-compact p-3 text-center"><div className="text-2xl font-bold text-brown-800 dark:text-brown-300">{srcCounts.auth || 0}</div><div className="text-xs text-brown-600 dark:text-brown-300">Auth</div></div>
        <div className="card-compact p-3 text-center"><div className="text-2xl font-bold text-accent dark:text-amber-300">{srcCounts.network || 0}</div><div className="text-xs text-brown-600 dark:text-brown-300">Network</div></div>
        <div className="card-compact p-3 text-center"><div className="text-2xl font-bold text-amber-800 dark:text-beige-200">{srcCounts.endpoint || 0}</div><div className="text-xs text-brown-600 dark:text-brown-300">Endpoint</div></div>
      </div>

      {/* Live event ticker */}
      <div className="card">
        <h3 className="font-semibold mb-3 text-brown-900 dark:text-beige-100">Live Event Ticker</h3>
        <div ref={tickerRef} className="bg-beige-200/80 dark:bg-brown-950 rounded-lg border border-beige-300 dark:border-brown-700 h-96 overflow-y-auto font-mono text-xs p-3 space-y-0.5">
          {events.length === 0 ? (
            <p className="text-brown-500 text-center py-16">Press Play to start the replay...</p>
          ) : events.map((evt, i) => (
            <div key={`${evt.id}-${i}`} className={`flex items-center gap-2 py-0.5 ${evt.is_malicious ? 'bg-red-600/10 border-l-2 border-red-700 pl-2' : ''} animate-slideIn`}>
              <span className="text-brown-500 w-20 shrink-0">{evt.timestamp?.split('T')[1]?.slice(0, 8)}</span>
              <span className={`w-16 shrink-0 ${sevColor(evt.severity_raw)}`}>{evt.severity_raw}</span>
              <span className="w-16 shrink-0 text-brown-600 dark:text-brown-300">{evt.source}</span>
              <span className="w-20 shrink-0 text-brown-700 dark:text-beige-200">{evt.host}</span>
              <span className="text-brown-900 dark:text-beige-100 truncate">{evt.raw_message}</span>
              {evt.is_malicious && <span className="shrink-0 text-red-700 dark:text-red-400 text-[10px] font-semibold">⚠ ATTACK</span>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
