import apiClient from "./client";
import type {
  Asset,
  AssetStats,
  CollectorInfo,
  CollectorResult,
  DashboardSummary,
  HealthResponse,
  PaginatedResponse,
  SchedulerJob,
  ScoreHistoryEntry,
  SearchResponse,
  Threat,
  ThreatMapData,
  VulnerableAsset,
  WeeklyReport,
} from "./types";

export async function getHealth(): Promise<HealthResponse> {
  const { data } = await apiClient.get<HealthResponse>("/health");
  return data;
}

export async function listAssets(params?: {
  page?: number;
  size?: number;
  asset_type?: string;
  status?: string;
  source?: string;
  search?: string;
}): Promise<PaginatedResponse<Asset>> {
  const { data } = await apiClient.get<PaginatedResponse<Asset>>("/assets", { params });
  return data;
}

export async function getAssetStats(): Promise<AssetStats> {
  const { data } = await apiClient.get<AssetStats>("/assets/stats");
  return data;
}

export async function listCollectors(): Promise<CollectorInfo[]> {
  const { data } = await apiClient.get<CollectorInfo[]>("/collectors");
  return data;
}

export async function runCollector(source: string): Promise<CollectorResult> {
  const { data } = await apiClient.post<CollectorResult>(`/collectors/run?source=${source}`, null, {
    timeout: 180000, // 수집기는 최대 3분 대기
  });
  return data;
}

export interface EnrichResult {
  status: string;
  enriched: number;
  skipped: number;
  errors: number;
}

export async function enrichThreats(): Promise<EnrichResult> {
  const { data } = await apiClient.post<EnrichResult>("/collectors/enrich", null, {
    timeout: 600000,
  });
  return data;
}

export interface ValidateResult {
  status: string;
  validated: number;
  upgraded: number;
  downgraded: number;
  auto_resolved: number;
  tier_high: number;
  tier_medium: number;
  tier_low: number;
}

export async function validateThreats(): Promise<ValidateResult> {
  const { data } = await apiClient.post<ValidateResult>("/collectors/validate", null, {
    timeout: 120000,
  });
  return data;
}

export async function getDashboardSummary(): Promise<DashboardSummary> {
  const { data } = await apiClient.get<DashboardSummary>("/dashboard/summary");
  return data;
}

export async function getScoreHistory(days = 7): Promise<ScoreHistoryEntry[]> {
  const { data } = await apiClient.get<ScoreHistoryEntry[]>("/dashboard/score-history", {
    params: { days },
  });
  return data;
}

export async function getTopVulnerableAssets(limit = 5): Promise<VulnerableAsset[]> {
  const { data } = await apiClient.get<VulnerableAsset[]>("/dashboard/top-vulnerable", {
    params: { limit },
  });
  return data;
}

export async function getThreatMapData(): Promise<ThreatMapData> {
  const { data } = await apiClient.get<ThreatMapData>("/dashboard/threat-map");
  return data;
}

export async function listThreats(params?: {
  page?: number;
  size?: number;
  severity?: string;
  asset_id?: number;
  unresolved_only?: boolean;
}): Promise<PaginatedResponse<Threat>> {
  const { data } = await apiClient.get<PaginatedResponse<Threat>>("/threats", { params });
  return data;
}

export async function getThreat(id: number): Promise<Threat> {
  const { data } = await apiClient.get<Threat>(`/threats/${id}`);
  return data;
}

export async function getSchedulerJobs(): Promise<SchedulerJob[]> {
  const { data } = await apiClient.get<SchedulerJob[]>("/scheduler/jobs");
  return data;
}

export async function pauseJob(jobId: string): Promise<unknown> {
  const { data } = await apiClient.post(`/scheduler/jobs/${jobId}/pause`);
  return data;
}

export async function resumeJob(jobId: string): Promise<unknown> {
  const { data } = await apiClient.post(`/scheduler/jobs/${jobId}/resume`);
  return data;
}

export async function runAllCollectors(): Promise<unknown> {
  const { data } = await apiClient.post("/scheduler/run-all");
  return data;
}

export async function getWeeklyReport(days = 7): Promise<WeeklyReport> {
  const { data } = await apiClient.get<WeeklyReport>("/reports/weekly", {
    params: { days },
  });
  return data;
}

export async function generateReport(days = 7): Promise<unknown> {
  const { data } = await apiClient.post("/reports/generate", null, {
    params: { days },
  });
  return data;
}

export interface AIReportResponse {
  status: "success" | "no_api_key" | "missing_dependency" | "error";
  report: string | null;
  message?: string;
  model?: string;
  usage?: { input_tokens: number; output_tokens: number };
  context_summary?: {
    total_threats: number;
    severity_distribution: Record<string, number>;
    confidence_distribution: Record<string, number>;
    multi_source_assets: number;
  };
}

export interface AIReportStatus {
  available: boolean;
  has_api_key: boolean;
  has_package: boolean;
}

export async function generateAIReport(days = 7): Promise<AIReportResponse> {
  const { data } = await apiClient.post<AIReportResponse>("/reports/ai-generate", null, {
    params: { days },
    timeout: 120000, // AI 응답 대기 2분
  });
  return data;
}

export async function getAIReportStatus(): Promise<AIReportStatus> {
  const { data } = await apiClient.get<AIReportStatus>("/reports/ai-status");
  return data;
}

export interface AIPromptResponse {
  status: string;
  full_prompt: string;
  system_prompt: string;
  user_prompt: string;
  context_summary: {
    total_threats: number;
    severity_distribution: Record<string, number>;
    confidence_distribution: Record<string, number>;
    multi_source_assets: number;
  };
  estimated_tokens: number;
}

export async function getAIPrompt(days = 7): Promise<AIPromptResponse> {
  const { data } = await apiClient.get<AIPromptResponse>("/reports/ai-prompt", {
    params: { days },
  });
  return data;
}

// ═══════════════════════════════════════
// Unified Search
// ═══════════════════════════════════════

export async function searchAll(q: string): Promise<SearchResponse> {
  const { data } = await apiClient.get<SearchResponse>("/search", { params: { q } });
  return data;
}

// ═══════════════════════════════════════
// Threat Management Actions
// ═══════════════════════════════════════

export async function resolveThreat(id: number, reason: string, actor = "admin"): Promise<Threat> {
  const { data } = await apiClient.patch<Threat>(`/threats/${id}/resolve`, { reason, actor });
  return data;
}

export async function unresolveThreat(id: number, reason: string, actor = "admin"): Promise<Threat> {
  const { data } = await apiClient.patch<Threat>(`/threats/${id}/unresolve`, { reason, actor });
  return data;
}

export async function markFalsePositive(id: number, reason: string, actor = "admin"): Promise<Threat> {
  const { data } = await apiClient.patch<Threat>(`/threats/${id}/false-positive`, { reason, actor });
  return data;
}

export async function changeSeverity(id: number, newSeverity: string, reason: string, actor = "admin"): Promise<Threat> {
  const { data } = await apiClient.patch<Threat>(`/threats/${id}/severity`, {
    new_severity: newSeverity, reason, actor,
  });
  return data;
}

export async function escalateThreat(id: number, reason: string, actor = "admin", escalateTo?: string): Promise<Threat> {
  const { data } = await apiClient.patch<Threat>(`/threats/${id}/escalate`, {
    reason, actor, escalate_to: escalateTo,
  });
  return data;
}

// ═══════════════════════════════════════
// Incident Notes
// ═══════════════════════════════════════

export interface IncidentNote {
  id: number;
  threat_id: number;
  author: string;
  content: string;
  note_type: string;
  created_at: string;
}

export async function listNotes(threatId: number): Promise<IncidentNote[]> {
  const { data } = await apiClient.get<IncidentNote[]>(`/threats/${threatId}/notes`);
  return data;
}

export async function addNote(
  threatId: number,
  content: string,
  noteType = "analysis",
  author = "admin",
): Promise<IncidentNote> {
  const { data } = await apiClient.post<IncidentNote>(`/threats/${threatId}/notes`, {
    content, note_type: noteType, author,
  });
  return data;
}

export async function deleteNote(threatId: number, noteId: number): Promise<void> {
  await apiClient.delete(`/threats/${threatId}/notes/${noteId}`);
}

// ═══════════════════════════════════════
// Audit Log
// ═══════════════════════════════════════

export interface AuditLogEntry {
  id: number;
  action: string;
  actor: string;
  target_type: string | null;
  target_id: number | null;
  detail: string | null;
  before_value: Record<string, unknown> | null;
  after_value: Record<string, unknown> | null;
  ip_address: string | null;
  created_at: string;
}

export async function getAuditLog(params?: {
  action?: string;
  target_type?: string;
  actor?: string;
  limit?: number;
  offset?: number;
}): Promise<AuditLogEntry[]> {
  const { data } = await apiClient.get<AuditLogEntry[]>("/audit-log", { params });
  return data;
}

export async function getThreatAuditLog(threatId: number): Promise<AuditLogEntry[]> {
  const { data } = await apiClient.get<AuditLogEntry[]>(`/audit-log/threat/${threatId}`);
  return data;
}

// ── Auth ──

export async function login(password: string): Promise<{ success: boolean; token?: string; message?: string }> {
  const { data } = await apiClient.post("/auth/login", { password });
  return data;
}

export async function logout(): Promise<void> {
  await apiClient.post("/auth/logout");
}

export async function getAuthStatus(): Promise<{ authenticated: boolean; mode: string }> {
  const { data } = await apiClient.get("/auth/status");
  return data;
}

// ── CVE Lookup ──

export interface CVEDetail {
  cve_id: string;
  description: string;
  cvss_score: number | null;
  cvss_severity: string;
  attack_vector: string;
  attack_complexity: string;
  privileges_required: string;
  user_interaction: string;
  scope: string;
  confidentiality_impact: string;
  integrity_impact: string;
  availability_impact: string;
  affected_software: { vendor: string; product: string; version_range: string }[];
  references: { url: string; source: string; tags: string[] }[];
  published: string;
  last_modified: string;
}

export async function getCVEDetail(cveId: string): Promise<CVEDetail> {
  const { data } = await apiClient.get<CVEDetail>(`/cve/${cveId}`);
  return data;
}

// ═══════════════════════════════════════
// Domain Management
// ═══════════════════════════════════════

export interface Domain {
  id: number;
  name: string;
  display_name: string;
  status: string;
  schedule_config: Record<string, any>;
  metadata_: Record<string, any>;
  created_at: string;
  updated_at: string;
}

export async function listDomains(): Promise<Domain[]> {
  const { data } = await apiClient.get<Domain[]>("/domains");
  return data;
}

export async function createDomain(name: string, display_name: string): Promise<Domain> {
  const { data } = await apiClient.post<Domain>("/domains", { name, display_name });
  return data;
}

export async function deleteDomain(id: number): Promise<void> {
  await apiClient.delete(`/domains/${id}`);
}
