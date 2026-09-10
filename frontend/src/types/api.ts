export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

export const Severity = {
  INFO: 'INFO',
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL',
} as const;

export type Severity = (typeof Severity)[keyof typeof Severity];

export const Priority = {
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL',
} as const;

export type Priority = (typeof Priority)[keyof typeof Priority];

export const AlertLifecycleState = {
  OPEN: 'OPEN',
  ACKNOWLEDGED: 'ACKNOWLEDGED',
  CLOSED: 'CLOSED',
} as const;

export type AlertLifecycleState = (typeof AlertLifecycleState)[keyof typeof AlertLifecycleState];

export interface HealthComponent {
  name: string;
  status: string;
  message: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  uptime_seconds: number;
  checked_at: string;
  components: HealthComponent[];
}

export interface MetricItem {
  name: string;
  description: string;
  value: string | number | boolean | null;
}

export interface MetricsResponse {
  uptime_seconds: number;
  captured_at: string;
  metrics: MetricItem[];
}

export interface Alert {
  alert_id: string;
  title: string;
  description: string;
  severity: Severity;
  priority: Priority | null;
  lifecycle_state: AlertLifecycleState;
  source: string;
  created_at: string;
  tags: string[];
  metadata: Record<string, unknown>;
  schema_version: number;
  assessment_id: string | null;
  detector_confidence: number | null;
  contextual_confidence: number | null;
  contextual_explanation: string;
  supporting_evidence: Record<string, unknown>[];
  contradictory_evidence: Record<string, unknown>[];
  investigation_pivots: string[];
  entity_context: Record<string, unknown> | null;
  incident_id: string | null;
  attck_observations?: Record<string, unknown>[];
}

export interface AlertSearchResponse {
  alerts: Alert[];
  status: string;
  reason: string | null;
  total_count: number;
}

export interface LifecycleActionResponse {
  alert_id: string;
  previous_state: string;
  current_state: string;
}

export interface AlertSearchParams {
  limit?: number;
  min_priority?: Priority;
  min_severity?: Severity;
  rule_id?: string;
  host?: string;
  lifecycle_state?: AlertLifecycleState;
  entity_key?: string;
  incident_id?: string;
}

export interface ApiError {
  detail: string;
  status_code?: number;
}