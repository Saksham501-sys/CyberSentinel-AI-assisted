// ---- API types mirroring the backend schema ----

export interface Event {
  id: string;
  timestamp: string;
  source: 'auth' | 'network' | 'endpoint' | 'email';
  host: string;
  user: string;
  src_ip: string;
  dst_ip: string;
  event_type: string;
  severity_raw: string;
  raw_message: string;
  geo: string;
  bytes_out: number;
  is_malicious: boolean;
  scenario_id: string | null;
  data_source_label: 'SIMULATED' | 'LIVE' | 'PUBLIC-BENCHMARK';
}

export interface Alert {
  id: string;
  event_id: string;
  rule_id: string;
  detection_method: 'rule' | 'anomaly';
  confidence: number;
  severity: Severity;
  technique_id: string;
  technique_name: string;
  tactic: string;
  description: string;
  is_true_positive: boolean | null;
  created_at: string;
  evidence_event_ids: string[];
  event: Event | null;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface RiskBreakdownItem {
  value: number;
  weight: number;
  detail: string;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  risk_score: number;
  risk_breakdown: Record<string, RiskBreakdownItem>;
  status: 'open' | 'investigating' | 'resolved' | 'false_positive';
  kill_chain_stages: string[];
  technique_ids: string[];
  affected_hosts: string[];
  affected_users: string[];
  affected_ips: string[];
  explanation: string;
  created_at: string;
  updated_at: string;
  alert_count: number;
  alerts: Alert[];
  response_actions: ResponseAction[];
}

export interface ResponseAction {
  id: string;
  incident_id: string;
  action_type: 'block_ip' | 'disable_account' | 'isolate_host' | 'reset_credentials';
  target: string;
  description: string;
  status: 'pending' | 'approved' | 'rejected';
  analyst: string | null;
  decided_at: string | null;
  created_at: string;
}

export interface Asset {
  id: string;
  hostname: string;
  ip_address: string;
  asset_type: string;
  criticality: number;
  owner: string;
  department: string;
  os_info: string;
  open_incidents?: number;
}

export interface AuditEntry {
  id: string;
  action: string;
  incident_id: string | null;
  action_id: string | null;
  analyst: string;
  details: string;
  timestamp: string;
}

export interface DashboardStats {
  total_events: number;
  total_alerts: number;
  total_incidents: number;
  open_incidents: number;
  high_severity_open: number;
  alert_reduction_pct: number;
  mean_time_to_detect_seconds: number | null;
  severity_distribution: Record<string, number>;
  top_affected_assets: { hostname: string; criticality: number; incidents: number }[];
  triage_feedback_weight: number;
}

export interface GraphData {
  nodes: { data: { id: string; label: string; type: string; criticality?: number; malicious?: boolean } }[];
  edges: { data: { id: string; source: string; target: string; label: string; event_id: string; phase: string; color: string; technique_id: string } }[];
}

export interface TransparencyData {
  cybersentinel: ModelMetrics;
  naive_baseline: ModelMetrics;
  detection_breakdown: { rule_based_alerts: number; anomaly_based_alerts: number; total_alerts: number };
  data_provenance: { total_events: number; malicious_events: number; benign_events: number; data_source_label: string };
  rules: { id: string; name: string; description: string; severity: string; technique_id: string; confidence: number }[];
  known_limitations: string[];
  triage_feedback_weight: number;
}

export interface ModelMetrics {
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  confusion_matrix: { tp: number; fp: number; fn: number; tn: number };
}

export interface PhishingResult {
  verdict: string;
  confidence: number;
  indicators: { type: string; detail: string; severity: string }[];
  score: number;
  recommendation: string;
}

export interface HuntResult {
  parsed_query: string;
  structured_query?: Record<string, unknown>;
  results: Event[];
  total: number;
}

export interface WhyNotFlagged {
  event: Event;
  reasons: string[];
  is_false_positive_trap: boolean;
}

export interface PromptInjectionDemo {
  original_log: string;
  sanitized_log: string;
  injection_detected: boolean;
  event_id: string;
  explanation: string;
}
