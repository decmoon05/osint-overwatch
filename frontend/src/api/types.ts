export type AssetType = "domain" | "ip_range" | "ip_address" | "code_repo" | "document";
export type AssetStatus = "identified" | "pending" | "analyzed" | "verified" | "stale";
export type ThreatSeverity = "critical" | "high" | "medium";
export type ThreatConfidence = "unconfirmed" | "confirmed";

export interface PaginatedResponse<T> {
  total: number;
  page: number;
  size: number;
  pages: number;
  items: T[];
}

export interface HealthResponse {
  status: string;
  database: string;
  redis: string;
}

export interface Asset {
  id: number;
  asset_type: AssetType;
  value: string;
  normalized_value: string;
  source: string;
  status: AssetStatus;
  first_seen_at: string;
  last_seen_at: string;
  metadata_: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface AssetStats {
  total: number;
  by_type: Record<string, number>;
  by_status: Record<string, number>;
  by_source: Record<string, number>;
}

export interface Threat {
  id: number;
  asset_id: number;
  title: string;
  description: string | null;
  severity: ThreatSeverity;
  base_deduction: number;
  exploit_multiplier: number;
  staleness_multiplier: number;
  final_deduction: number;
  confidence: ThreatConfidence;
  source: string;
  cve_id: string | null;
  source_data: Record<string, unknown> | null;
  detected_at: string;
  resolved_at: string | null;
}

export interface CollectorResult {
  source: string;
  new_assets: number;
  updated_assets: number;
  errors: number;
  duration_seconds: number;
  message: string;
}

export interface CollectorInfo {
  source: string;
  class: string;
  description: string;
}

export interface DashboardSummary {
  overall_score: number;
  grade: string;
  traffic_light: string;
  total_assets: number;
  unresolved_threats: number;
  new_subdomains_24h: number;
  threat_count_by_severity: Record<string, number>;
}

export interface VulnerableAsset {
  rank: number;
  asset: string;
  type: string;
  threats: number;
  score: number;
}

export interface ScoreHistoryEntry {
  asset_id: number | null;
  score: number;
  threat_count: number;
  calculated_at: string;
}

export interface ThreatMapSource {
  ip: string;
  lat: number;
  lng: number;
  severity: ThreatSeverity;
  source: string;
  country: string;
  title: string;
}

export interface ThreatMapData {
  campus: { lat: number; lng: number };
  threats: ThreatMapSource[];
}

export interface SearchResponse {
  threats: Threat[];
  assets: Asset[];
}

export interface SchedulerJob {
  id: string;
  name: string;
  next_run_time: string | null;
  trigger: string;
  enabled: boolean;
}

export interface WeeklyReport {
  generated_at: string;
  period_start: string;
  period_end: string;
  period_days: number;
  summary: DashboardSummary;
  top_assets: VulnerableAsset[];
  new_threats: Array<{
    id: number;
    title: string;
    severity: string;
    source: string;
    confidence: string;
    detected_at: string | null;
  }>;
  period_severity: Record<string, number>;
  collector_stats: Array<{ source: string; calls: number; errors: number }>;
  recommendations: string[];
}
