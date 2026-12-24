import { useState, useCallback } from "react";
import { useAccessMode } from "../hooks/useAccessMode";
import AdminLock from "../components/shared/AdminLock";
import { useApi } from "../hooks/useApi";
import {
  listCollectors,
  runCollector,
  enrichThreats,
  validateThreats,
  getSchedulerJobs,
  pauseJob,
  resumeJob,
} from "../api/endpoints";
import Card from "../components/shared/Card";
import Button from "../components/shared/Button";
import Badge from "../components/shared/Badge";
import { useToast } from "../components/shared/ToastContext";
import type { CollectorResult } from "../api/types";
import {
  Search,
  GitBranch,
  Shield,
  Radar,
  Globe,
  Users,
  Key,
  Play,
  PlayCircle,
  Clock,
  Database,
  ShieldCheck,
  Zap,
  AlertCircle,
  CheckCircle,
  Timer,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

const SOURCE_ICONS: Record<string, LucideIcon> = {
  google_dork: Search,
  github_search: GitBranch,
  shodan: Shield,
  censys: Radar,
  crtsh: Globe,
  abuseipdb: Users,
  whois_krnic: Key,
};

export default function Operations() {
  const { isAdmin } = useAccessMode();
  if (!isAdmin) return <AdminLock />;

  const collectorsFetcher = useCallback(() => listCollectors(), []);
  const { data: collectors } = useApi(collectorsFetcher);

  const schedulerFetcher = useCallback(() => getSchedulerJobs(), []);
  const { data: jobs, refetch: refetchJobs } = useApi(schedulerFetcher);

  const [results, setResults] = useState<Record<string, CollectorResult>>({});
  const [running, setRunning] = useState<Record<string, boolean>>({});
  const [runAllLoading, setRunAllLoading] = useState(false);
  const [enrichLoading, setEnrichLoading] = useState(false);
  const [enrichResult, setEnrichResult] = useState<{ enriched: number; skipped: number; errors: number } | null>(null);
  const [validateLoading, setValidateLoading] = useState(false);
  const [validateResult, setValidateResult] = useState<{
    validated: number; upgraded: number; downgraded: number;
    auto_resolved: number; tier_high: number; tier_medium: number; tier_low: number;
  } | null>(null);

  const { toast } = useToast();
  const { setShowLoginModal } = useAccessMode();

  const handleEnrich = async () => {
    setEnrichLoading(true);
    setEnrichResult(null);
    try {
      const result = await enrichThreats();
      setEnrichResult(result);
      if (result.enriched > 0) {
        toast(`NVD Enrichment 완료 — ${result.enriched}건 보강`, "success");
      } else {
        toast("보강할 위협이 없습니다", "info");
      }
    } catch (err: any) {
      const status = err?.response?.status;
      if (status === 401) {
        toast("관리자 인증이 필요합니다", "error");
        localStorage.removeItem("admin_token");
        setShowLoginModal(true);
      } else {
        toast("NVD Enrichment 실패", "error");
      }
    } finally {
      setEnrichLoading(false);
    }
  };

  const handleValidate = async () => {
    setValidateLoading(true);
    setValidateResult(null);
    try {
      const result = await validateThreats();
      setValidateResult(result);
      toast(
        `검증 완료 — H:${result.tier_high} M:${result.tier_medium} L:${result.tier_low}` +
        (result.auto_resolved > 0 ? ` | ${result.auto_resolved}건 FP 자동 제거` : ""),
        "success",
      );
    } catch (err: any) {
      if (err?.response?.status === 401) {
        toast("관리자 인증이 필요합니다", "error");
        localStorage.removeItem("admin_token");
        setShowLoginModal(true);
      } else {
        toast("교차 검증 실패", "error");
      }
    } finally {
      setValidateLoading(false);
    }
  };

  const handleRun = async (source: string) => {
    setRunning((prev) => ({ ...prev, [source]: true }));
    try {
      const result = await runCollector(source);
      setResults((prev) => ({ ...prev, [source]: result }));
      if (result.errors > 0) {
        toast(`${source} 수집 완료 (에러 ${result.errors}건)`, "warning");
      } else {
        toast(`${source} 수집 완료 — 신규 ${result.new_assets}건`, "success");
      }
    } catch (err: any) {
      const status = err?.response?.status;
      let message = "실행 실패 — 네트워크 오류";
      if (status === 401) {
        message = "관리자 인증이 필요합니다. 다시 로그인해주세요.";
        localStorage.removeItem("admin_token");
        setShowLoginModal(true);
      } else if (status === 500) {
        message = "서버 내부 오류 — 백엔드 로그 확인 필요";
      } else if (status === 504) {
        message = "수집기 타임아웃 — 수집 대상이 많아 시간이 오래 걸릴 수 있습니다";
      }
      setResults((prev) => ({
        ...prev,
        [source]: {
          source,
          new_assets: 0,
          updated_assets: 0,
          errors: 1,
          duration_seconds: 0,
          message,
        },
      }));
      toast(`${source}: ${message}`, "error");
    } finally {
      setRunning((prev) => ({ ...prev, [source]: false }));
    }
  };

  const handleRunAll = async () => {
    if (!collectors || collectors.length === 0) return;
    setRunAllLoading(true);
    const sources = collectors.map((c) => c.source);

    // 모든 수집기 로딩 상태 켜기
    setRunning((prev) => {
      const next = { ...prev };
      sources.forEach((s) => { next[s] = true; });
      return next;
    });

    // 병렬 실행
    const results = await Promise.allSettled(
      sources.map(async (source) => {
        try {
          const result = await runCollector(source);
          setResults((prev) => ({ ...prev, [source]: result }));
          return { source, ok: true };
        } catch (err: any) {
          const status = err?.response?.status;
          let message = "실행 실패 — 네트워크 오류";
          if (status === 401) {
            message = "관리자 인증 필요 — 다시 로그인해주세요";
            localStorage.removeItem("admin_token");
            setShowLoginModal(true);
          } else if (status === 500) {
            message = "서버 내부 오류";
          } else if (status === 504) {
            message = "수집기 타임아웃";
          }
          setResults((prev) => ({
            ...prev,
            [source]: {
              source,
              new_assets: 0,
              updated_assets: 0,
              errors: 1,
              duration_seconds: 0,
              message,
            },
          }));
          return { source, ok: false };
        } finally {
          setRunning((prev) => ({ ...prev, [source]: false }));
        }
      }),
    );

    const success = results.filter(
      (r) => r.status === "fulfilled" && r.value.ok,
    ).length;
    const failed = sources.length - success;

    if (failed === 0) {
      toast(`전체 수집 완료 — ${success}개 수집기 성공`, "success");
    } else {
      toast(`전체 수집 완료 — 성공 ${success}, 실패 ${failed}`, "warning");
    }
    setRunAllLoading(false);
  };

  const handleToggleJob = async (jobId: string, enabled: boolean) => {
    try {
      if (enabled) {
        await pauseJob(jobId);
        toast(`${jobId} 일시정지`, "info");
      } else {
        await resumeJob(jobId);
        toast(`${jobId} 재개`, "success");
      }
      refetchJobs();
    } catch {
      toast("작업 상태 변경 실패", "error");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1
            className="text-xl font-bold tracking-wider uppercase"
            style={{ fontFamily: "var(--font-display)" }}
          >
            COLLECTOR MANAGEMENT
          </h1>
          <p className="text-xs text-[var(--color-text-dim)] mt-1 tracking-wide">
            OSINT 수집기 제어 및 자동화 스케줄러
          </p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="secondary"
            size="md"
            loading={validateLoading}
            icon={<ShieldCheck size={16} />}
            onClick={handleValidate}
          >
            {validateLoading ? "VALIDATING..." : "VALIDATE"}
          </Button>
          <Button
            variant="secondary"
            size="md"
            loading={enrichLoading}
            icon={<Database size={16} />}
            onClick={handleEnrich}
          >
            {enrichLoading ? "ENRICHING..." : "NVD ENRICH"}
          </Button>
          <Button
            variant="primary"
            size="md"
            loading={runAllLoading}
            icon={<PlayCircle size={16} />}
            onClick={handleRunAll}
          >
            {runAllLoading ? "COLLECTING..." : "RUN ALL"}
          </Button>
        </div>
      </div>

      {/* NVD Enrichment Result */}
      {enrichResult && (
        <div
          className="p-3 text-xs flex items-center gap-4"
          style={{
            background: enrichResult.enriched > 0 ? "var(--color-low-bg)" : "var(--color-surface)",
            border: `1px solid ${enrichResult.enriched > 0 ? "rgba(64,229,108,0.2)" : "rgba(68,71,77,0.15)"}`,
          }}
        >
          <Database size={14} className="text-[var(--color-primary)]" />
          <span className="metric-label">NVD ENRICHMENT</span>
          <span className="metric-value text-[var(--color-low)]">{enrichResult.enriched} enriched</span>
          <span className="metric-value text-[var(--color-text-dim)]">{enrichResult.skipped} skipped</span>
          {enrichResult.errors > 0 && (
            <span className="metric-value text-[var(--color-critical)]">{enrichResult.errors} errors</span>
          )}
        </div>
      )}

      {/* Validation Result */}
      {validateResult && (
        <div
          className="p-3 text-xs flex items-center gap-4"
          style={{
            background: validateResult.upgraded > 0 || validateResult.downgraded > 0 ? "var(--color-primary-glow)" : "var(--color-surface)",
            border: "1px solid rgba(0,218,243,0.2)",
          }}
        >
          <ShieldCheck size={14} className="text-[var(--color-primary)]" />
          <span className="metric-label">CROSS-SOURCE VALIDATION</span>
          <span className="metric-value">{validateResult.validated} total</span>
          <span className="metric-value text-[var(--color-low)]">H:{validateResult.tier_high}</span>
          <span className="metric-value text-[var(--color-medium)]">M:{validateResult.tier_medium}</span>
          <span className="metric-value text-[var(--color-text-dim)]">L:{validateResult.tier_low}</span>
          <span className="metric-value text-[var(--color-low)]">{validateResult.upgraded} upgraded</span>
          <span className="metric-value text-[var(--color-high)]">{validateResult.downgraded} downgraded</span>
          {validateResult.auto_resolved > 0 && (
            <span className="metric-value text-[var(--color-critical)]">{validateResult.auto_resolved} FP removed</span>
          )}
        </div>
      )}

      {/* Collector Cards Grid */}
      <div className="grid grid-cols-2 gap-4">
        {(collectors ?? []).map((col) => {
          const Icon = SOURCE_ICONS[col.source] ?? Globe;
          const result = results[col.source];
          const isRunning = running[col.source];

          return (
            <div
              key={col.source}
              className="p-5 transition-all duration-[var(--transition-normal)] hover:bg-[var(--color-surface-hover)]"
              style={{
                background: "var(--color-surface)",
                border: "1px solid rgba(68,71,77,0.15)",
                boxShadow: "var(--shadow-sm)",
              }}
            >
              {/* Card Header */}
              <div className="flex items-start justify-between mb-3">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2.5">
                    <div
                      className="w-8 h-8 flex items-center justify-center"
                      style={{
                        background: "var(--color-primary-glow)",
                        border: "1px solid rgba(0,218,243,0.2)",
                      }}
                    >
                      <Icon size={16} className="text-[var(--color-primary)]" />
                    </div>
                    <div>
                      <span
                        className="font-semibold text-sm tracking-wider uppercase block"
                        style={{ fontFamily: "var(--font-display)" }}
                      >
                        {col.source}
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-[var(--color-text-dim)] mt-2 leading-relaxed">
                    {col.description}
                  </p>
                </div>
                <Button
                  variant="primary"
                  size="sm"
                  loading={isRunning}
                  icon={<Play size={12} />}
                  onClick={() => handleRun(col.source)}
                >
                  {isRunning ? "..." : "RUN NOW"}
                </Button>
              </div>

              {/* Result Stats */}
              {result && (
                <div
                  className="mt-3 p-3 text-xs"
                  style={{
                    background:
                      result.errors > 0
                        ? "var(--color-critical-bg)"
                        : "var(--color-low-bg)",
                    border: `1px solid ${
                      result.errors > 0
                        ? "rgba(255,107,107,0.2)"
                        : "rgba(64,229,108,0.2)"
                    }`,
                  }}
                >
                  <div className="flex gap-5">
                    <div className="flex items-center gap-1.5">
                      <Zap size={11} className="text-[var(--color-low)]" />
                      <span className="metric-label">NEW</span>
                      <span className="metric-value text-[var(--color-low)]">
                        {result.new_assets}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <CheckCircle size={11} className="text-[var(--color-text-dim)]" />
                      <span className="metric-label">UPDATED</span>
                      <span className="metric-value">{result.updated_assets}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <AlertCircle
                        size={11}
                        className={
                          result.errors > 0
                            ? "text-[var(--color-critical)]"
                            : "text-[var(--color-text-dim)]"
                        }
                      />
                      <span className="metric-label">ERRORS</span>
                      <span
                        className={`metric-value ${
                          result.errors > 0 ? "text-[var(--color-critical)]" : ""
                        }`}
                      >
                        {result.errors}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Timer size={11} className="text-[var(--color-text-dim)]" />
                      <span className="metric-label">DURATION</span>
                      <span className="metric-value text-[var(--color-text-dim)]">
                        {result.duration_seconds.toFixed(1)}s
                      </span>
                    </div>
                  </div>
                  {result.message && (
                    <p className="text-[var(--color-text-dim)] mt-2">{result.message}</p>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Automation Scheduler Section */}
      <div className="flex items-center gap-2 mt-4">
        <Clock size={14} className="text-[var(--color-primary-dim)]" />
        <h2
          className="text-sm font-semibold tracking-widest uppercase text-[var(--color-text-dim)]"
          style={{ fontFamily: "var(--font-display)" }}
        >
          AUTOMATION SCHEDULER
        </h2>
      </div>

      <Card>
        {!jobs || jobs.length === 0 ? (
          <p className="metric-label text-center py-8">NO SCHEDULED JOBS</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-sentinel w-full text-sm">
              <thead>
                <tr>
                  <th className="text-left">JOB ID</th>
                  <th className="text-left">SCHEDULE</th>
                  <th className="text-left">NEXT RUN</th>
                  <th className="text-left">STATUS</th>
                  <th className="text-right">CONTROL</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.id}>
                    <td className="font-mono text-xs">{job.id}</td>
                    <td className="text-xs text-[var(--color-text-dim)]">
                      {job.trigger}
                    </td>
                    <td className="text-xs text-[var(--color-text-dim)]">
                      {job.next_run_time
                        ? new Date(job.next_run_time).toLocaleString("ko-KR")
                        : "-"}
                    </td>
                    <td>
                      <Badge
                        label={job.enabled ? "ACTIVE" : "PAUSED"}
                        variant="status"
                      />
                    </td>
                    <td className="text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => handleToggleJob(job.id, job.enabled)}
                      >
                        {job.enabled ? "PAUSE" : "RESUME"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
