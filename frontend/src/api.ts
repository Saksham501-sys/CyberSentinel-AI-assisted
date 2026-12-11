// ---- API client for CyberSentinel backend ----
import type {
  Event, Alert, Incident, Asset, AuditEntry, DashboardStats,
  GraphData, TransparencyData, PhishingResult, HuntResult,
  WhyNotFlagged, PromptInjectionDemo, ResponseAction,
} from './types';

const API_HOST = (import.meta.env.VITE_API_URL ?? '')
  .trim()
  .replace(/\/+$/, '')
  .replace(/\/api$/, '');
const BASE = `${API_HOST}/api`;

async function fetchJSON<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${url}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });
  if (!res.ok) {
    const err = await res.text().catch(() => res.statusText);
    throw new Error(`API ${res.status}: ${err}`);
  }
  return res.json();
}

// ---- Events ----
export async function getEvents(params?: Record<string, string>): Promise<{ total: number; events: Event[] }> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : '';
  return fetchJSON(`/events${qs}`);
}
export async function getEvent(id: string): Promise<Event> {
  return fetchJSON(`/events/${id}`);
}

// ---- Alerts ----
export async function getAlerts(params?: Record<string, string>): Promise<{ total: number; alerts: Alert[] }> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : '';
  return fetchJSON(`/alerts${qs}`);
}

// ---- Incidents ----
export async function getIncidents(params?: Record<string, string>): Promise<{ total: number; incidents: Incident[] }> {
  const qs = params ? '?' + new URLSearchParams(params).toString() : '';
  return fetchJSON(`/incidents${qs}`);
}
export async function getIncident(id: string): Promise<Incident> {
  return fetchJSON(`/incidents/${id}`);
}
export async function getIncidentGraph(id: string): Promise<GraphData> {
  return fetchJSON(`/incidents/${id}/graph`);
}
export async function getIncidentExplanation(id: string): Promise<{ explanation: string; cached: boolean }> {
  return fetchJSON(`/incidents/${id}/explanation`);
}
export async function updateIncidentStatus(id: string, status: string, analyst = 'analyst'): Promise<Incident> {
  return fetchJSON(`/incidents/${id}/status`, { method: 'PUT', body: JSON.stringify({ status, analyst }) });
}

// ---- Response Actions ----
export async function getActions(incidentId: string): Promise<ResponseAction[]> {
  return fetchJSON(`/incidents/${incidentId}/actions`);
}
export async function createAction(incidentId: string, body: Record<string, string>): Promise<ResponseAction> {
  return fetchJSON(`/incidents/${incidentId}/actions`, { method: 'POST', body: JSON.stringify(body) });
}
export async function approveAction(actionId: string, analyst = 'analyst'): Promise<ResponseAction> {
  return fetchJSON(`/actions/${actionId}/approve`, { method: 'PUT', body: JSON.stringify({ analyst }) });
}
export async function rejectAction(actionId: string, analyst = 'analyst'): Promise<ResponseAction> {
  return fetchJSON(`/actions/${actionId}/reject`, { method: 'PUT', body: JSON.stringify({ analyst }) });
}

// ---- Audit ----
export async function getAuditLog(incidentId?: string): Promise<AuditEntry[]> {
  const qs = incidentId ? `?incident_id=${incidentId}` : '';
  return fetchJSON(`/audit${qs}`);
}

// ---- Assets ----
export async function getAssets(): Promise<Asset[]> {
  return fetchJSON('/assets');
}

// ---- Stats ----
export async function getStats(): Promise<DashboardStats> {
  return fetchJSON('/stats');
}

// ---- Threat Hunt ----
export async function runHunt(query: string): Promise<HuntResult> {
  return fetchJSON('/hunt', { method: 'POST', body: JSON.stringify({ query }) });
}

// ---- Phishing ----
export async function analyzePhishing(headers: string, body: string): Promise<PhishingResult> {
  return fetchJSON('/phishing/analyze', { method: 'POST', body: JSON.stringify({ headers, body }) });
}

// ---- Transparency ----
export async function getTransparency(): Promise<TransparencyData> {
  return fetchJSON('/transparency');
}

// ---- Why Not Flagged ----
export async function getWhyNotFlagged(): Promise<WhyNotFlagged[]> {
  return fetchJSON('/why-not-flagged');
}

// ---- Prompt Injection Demo ----
export async function getPromptInjectionDemo(): Promise<PromptInjectionDemo> {
  return fetchJSON('/prompt-injection-demo');
}

// ---- MITRE Techniques ----
export async function getMitreTechniques(): Promise<Record<string, unknown>[]> {
  return fetchJSON('/mitre/techniques');
}

// ---- Threat Intel ----
export async function getIOCs(): Promise<Record<string, unknown>[]> {
  return fetchJSON('/threat-intel/iocs');
}
export async function enrichIndicator(indicator: string): Promise<Record<string, unknown>> {
  return fetchJSON(`/threat-intel/enrich/${encodeURIComponent(indicator)}`);
}

// ---- Settings ----
export async function getSettings(): Promise<Record<string, string>> {
  return fetchJSON('/settings');
}
export async function updateSettings(body: Record<string, string>): Promise<{ status: string }> {
  return fetchJSON('/settings', { method: 'PUT', body: JSON.stringify(body) });
}

// ---- Seed / Reset ----
export async function seedData(): Promise<{ message: string; total_events: number; total_alerts: number; total_incidents: number }> {
  return fetchJSON('/simulate/seed', { method: 'POST' });
}
export async function resetData(): Promise<unknown> {
  return fetchJSON('/reset', { method: 'POST' });
}

// ---- Replay ----
export async function startReplay(speed = 1, scenario = 'all'): Promise<unknown> {
  return fetchJSON('/simulate/start', { method: 'POST', body: JSON.stringify({ speed, scenario }) });
}
export async function stopReplay(): Promise<unknown> {
  return fetchJSON('/simulate/stop', { method: 'POST' });
}

// ---- Report ----
export function getReportUrl(incidentId: string): string {
  return `${BASE}/incidents/${incidentId}/report`;
}

// ---- Upload ----
export async function uploadLogs(file: File): Promise<{ message: string; data_source_label: string }> {
  const form = new FormData();
  form.append('file', file);
  const res = await fetch(`${BASE}/upload`, { method: 'POST', body: form });
  if (!res.ok) {
    const err = await res.text().catch(() => res.statusText);
    throw new Error(`Upload ${res.status}: ${err}`);
  }
  return res.json();
}

// ---- WebSocket ----
export function createWebSocket(): WebSocket {
  if (API_HOST) {
    const wsHost = API_HOST.replace(/^http(s?):/, 'ws$1:');
    return new WebSocket(`${wsHost}/api/ws`);
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return new WebSocket(`${protocol}//${window.location.host}/api/ws`);
}
