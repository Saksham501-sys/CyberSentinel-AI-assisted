import { Routes, Route, NavLink, useLocation } from 'react-router-dom';
import { useState, useEffect } from 'react';
import {
  Shield, LayoutDashboard, AlertTriangle, Play, Search, Mail, Server,
  BarChart3, Settings as SettingsIcon, Menu, X, ChevronRight, Eye, Moon, Sun,
} from 'lucide-react';
import Landing from './pages/Landing';
import Dashboard from './pages/Dashboard';
import Incidents from './pages/Incidents';
import IncidentDetail from './pages/IncidentDetail';
import AttackReplay from './pages/AttackReplay';
import ThreatHunt from './pages/ThreatHunt';
import PhishingAnalyzer from './pages/PhishingAnalyzer';
import Assets from './pages/Assets';
import Transparency from './pages/Transparency';
import SettingsPage from './pages/Settings';

const NAV_ITEMS = [
  { to: '/dashboard', icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/incidents', icon: AlertTriangle, label: 'Incidents', end: false },
  { to: '/replay', icon: Play, label: 'Attack Replay' },
  { to: '/hunt', icon: Search, label: 'Threat Hunt' },
  { to: '/phishing', icon: Mail, label: 'Phishing Analyzer' },
  { to: '/assets', icon: Server, label: 'Assets' },
  { to: '/transparency', icon: BarChart3, label: 'Transparency' },
  { to: '/settings', icon: SettingsIcon, label: 'Settings' },
];

function Sidebar({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <>
      {open && <div className="fixed inset-0 bg-brown-950/50 z-30 lg:hidden" onClick={onClose} />}
      <aside className={`fixed top-0 left-0 z-40 h-full w-64 bg-brown-800 border-r border-brown-700 transform transition-transform duration-300 lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'} flex flex-col`}>
        <NavLink to="/" className="flex items-center gap-3 px-5 py-5 border-b border-brown-700 hover:bg-brown-700/60 transition-colors" onClick={onClose}>
          <div className="w-9 h-9 bg-brown-600 rounded-lg flex items-center justify-center ring-1 ring-brown-400/40">
            <Shield className="w-5 h-5 text-beige-50" />
          </div>
          <div>
            <span className="font-bold text-beige-50 text-lg tracking-tight">CyberSentinel</span>
            <span className="block text-[10px] text-brown-300 font-medium -mt-0.5 tracking-widest">AI-ASSISTED SOC</span>
          </div>
          <button
            type="button"
            onClick={(e) => { e.preventDefault(); onClose(); }}
            className="ml-auto lg:hidden text-beige-200 hover:text-beige-50 p-1"
            aria-label="Close menu"
          >
            <X size={18} />
          </button>
        </NavLink>
        <nav className="flex-1 py-3 px-3 space-y-0.5 overflow-y-auto">
          {NAV_ITEMS.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/incidents'}
              onClick={onClose}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-200 group ${
                  isActive
                    ? 'bg-brown-700 text-beige-50 ring-1 ring-brown-400/40 shadow-sm'
                    : 'text-brown-200 hover:text-beige-50 hover:bg-brown-700/50'
                }`
              }
            >
              <Icon className="w-4.5 h-4.5 shrink-0" size={18} />
              <span>{label}</span>
              <ChevronRight className="w-3.5 h-3.5 ml-auto opacity-0 group-hover:opacity-60 transition-opacity" />
            </NavLink>
          ))}
        </nav>
        <div className="p-4 border-t border-brown-700">
          <div className="flex items-center gap-2 text-xs text-brown-300">
            <Eye size={12} /> <span>All data labeled by source</span>
          </div>
        </div>
      </aside>
    </>
  );
}

export default function App() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [dark, setDark] = useState(false);
  const location = useLocation();
  const isLanding = location.pathname === '/';

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
  }, [dark]);

  if (isLanding) return <Landing />;

  return (
    <div className="min-h-screen flex bg-beige-100 dark:bg-brown-950 text-brown-900 dark:text-beige-100">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="flex-1 lg:ml-64 flex flex-col min-h-screen">
        {/* Top bar */}
        <header className="sticky top-0 z-20 bg-beige-100/85 dark:bg-brown-950/85 backdrop-blur-md border-b border-beige-300 dark:border-brown-700/60 px-4 h-14 flex items-center justify-between gap-4">
          <button className="lg:hidden btn-ghost p-2 rounded-lg" onClick={() => setSidebarOpen(true)} aria-label="Open menu">
            <Menu size={20} />
          </button>
          <div className="flex-1" />
          <span className="badge-simulated flex items-center gap-1 px-2.5 py-0.5 rounded-full font-semibold"><Eye size={10} /> SIMULATED</span>
          <button onClick={() => setDark(!dark)} className="btn-ghost p-2 rounded-lg" aria-label="Toggle theme" title={dark ? 'Switch to Beige Theme' : 'Switch to Dark Espresso Theme'}>
            {dark ? <Sun size={18} /> : <Moon size={18} />}
          </button>
        </header>
        {/* Main content */}
        <main className="flex-1 p-4 md:p-6 lg:p-8 max-w-[1600px] mx-auto w-full">
          <Routes>
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<IncidentDetail />} />
            <Route path="/replay" element={<AttackReplay />} />
            <Route path="/hunt" element={<ThreatHunt />} />
            <Route path="/phishing" element={<PhishingAnalyzer />} />
            <Route path="/assets" element={<Assets />} />
            <Route path="/transparency" element={<Transparency />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
