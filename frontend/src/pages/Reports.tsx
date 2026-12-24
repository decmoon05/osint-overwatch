import { useState, useCallback } from "react";
import DOMPurify from "dompurify";
import { useAccessMode } from "../hooks/useAccessMode";
import { useApi } from "../hooks/useApi";
import {
  getWeeklyReport,
  generateReport,
  getAIPrompt,
  type AIPromptResponse,
} from "../api/endpoints";
import Card from "../components/shared/Card";
import Badge from "../components/shared/Badge";
import Button from "../components/shared/Button";
import Skeleton from "../components/shared/Skeleton";
import {
  BarChart3,
  Bot,
  Check,
  ClipboardCopy,
  Download,
  ExternalLink,
  FileDown,
  RefreshCw,
  Shield,
  Target,
  AlertTriangle,
  Globe,
} from "lucide-react";
import apiClient from "../api/client";

const PERIOD_OPTIONS = [
  { value: 7, label: "7D" },
  { value: 14, label: "14D" },
  { value: 30, label: "30D" },
  { value: 90, label: "90D" },
];

const SEVERITY_COLORS: Record<string, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-high)",
  medium: "var(--color-medium)",
  low: "var(--color-low)",
};

type Tab = "standard" | "ai";

export default function Reports() {
  const { isAdmin } = useAccessMode();
  const [days, setDays] = useState(7);
  const [generating, setGenerating] = useState(false);
  const [tab, setTab] = useState<Tab>("standard");

  // Standard report
  const reportFetcher = useCallback(() => getWeeklyReport(days), [days]);
  const { data: report, loading, error, refetch } = useApi(reportFetcher);

  const handleGenerate = async () => {
    setGenerating(true);
    try {
      await generateReport(days);
      refetch();
    } finally {
      setGenerating(false);
    }
  };

  // PDF export
  const [pdfLoading, setPdfLoading] = useState(false);

  const handleDownloadPdf = async () => {
    setPdfLoading(true);
    try {
      const { data: htmlContent } = await apiClient.get<string>("/reports/weekly/html", {
        params: { days },
        responseType: "text" as const,
      });

      const printWindow = window.open("", "_blank");
      if (!printWindow) {
        alert("팝업이 차단되었습니다. 팝업 차단을 해제해주세요.");
        return;
      }

      const now = new Date();
      const dateStr = now.toLocaleDateString("ko-KR", {
        year: "numeric",
        month: "long",
        day: "numeric",
      });

      printWindow.document.write(`<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>OSINT_OVERWATCH Security Report</title>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: 'Inter', -apple-system, sans-serif;
      color: #1a1a1a;
      background: #fff;
      padding: 40px;
      font-size: 12px;
      line-height: 1.6;
    }
    .print-header {
      border-bottom: 2px solid #1a1a1a;
      padding-bottom: 16px;
      margin-bottom: 32px;
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
    }
    .print-header h1 {
      font-size: 20px;
      font-weight: 700;
      letter-spacing: 2px;
      text-transform: uppercase;
    }
    .print-header .date {
      font-size: 11px;
      color: #666;
      letter-spacing: 1px;
    }
    .print-footer {
      border-top: 1px solid #ccc;
      padding-top: 12px;
      margin-top: 40px;
      display: flex;
      justify-content: space-between;
      font-size: 10px;
      color: #999;
      letter-spacing: 1px;
      text-transform: uppercase;
    }
    .report-body { margin-bottom: 20px; }
    .report-body h1, .report-body h2, .report-body h3 {
      margin-top: 24px;
      margin-bottom: 8px;
      letter-spacing: 1px;
    }
    .report-body table {
      width: 100%;
      border-collapse: collapse;
      margin: 12px 0;
    }
    .report-body th, .report-body td {
      border: 1px solid #ddd;
      padding: 6px 10px;
      text-align: left;
      font-size: 11px;
    }
    .report-body th {
      background: #f5f5f5;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    @media print {
      body { padding: 20px; }
      .print-header { break-after: avoid; }
      .no-print { display: none !important; }
    }
  </style>
</head>
<body>
  <div class="print-header">
    <h1>OSINT_OVERWATCH Security Report</h1>
    <div class="date">${dateStr} &middot; ${days}D PERIOD</div>
  </div>
  <div class="report-body">${DOMPurify.sanitize(htmlContent)}</div>
  <div class="print-footer">
    <span>Passive OSINT only</span>
    <span>OSINT_OVERWATCH v1.0.0</span>
  </div>
  <script>
    window.onload = function() {
      setTimeout(function() { window.print(); }, 300);
    };
  <\/script>
</body>
</html>`);
      printWindow.document.close();
    } catch {
      alert("보고서 로딩 실패. 먼저 GENERATE REPORT를 실행해주세요.");
    } finally {
      setPdfLoading(false);
    }
  };

  // AI prompt
  const [aiPrompt, setAiPrompt] = useState<AIPromptResponse | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleGeneratePrompt = async () => {
    setAiLoading(true);
    setAiError(null);
    setAiPrompt(null);
    setCopied(false);
    try {
      const result = await getAIPrompt(days);
      setAiPrompt(result);
    } catch (e) {
      setAiError(e instanceof Error ? e.message : "프롬프트 생성 실패");
    } finally {
      setAiLoading(false);
    }
  };

  const handleCopy = async () => {
    if (!aiPrompt) return;
    try {
      await navigator.clipboard.writeText(aiPrompt.full_prompt);
      setCopied(true);
      setTimeout(() => setCopied(false), 3000);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = aiPrompt.full_prompt;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
      setTimeout(() => setCopied(false), 3000);
    }
  };

  // Severity bar chart helper
  const renderSeverityBar = (label: string, count: number, max: number, color: string) => {
    const pct = max > 0 ? (count / max) * 100 : 0;
    return (
      <div key={label} className="flex items-center gap-3 text-xs">
        <span
          className="w-16 text-right uppercase tracking-wider font-medium"
          style={{ fontFamily: "var(--font-display)", color }}
        >
          {label}
        </span>
        <div className="flex-1 h-5 bg-[var(--color-bg)] relative" style={{ border: "1px solid rgba(68,71,77,0.15)" }}>
          <div
            className="h-full transition-all duration-500"
            style={{ width: `${pct}%`, background: color, opacity: 0.7 }}
          />
          <span
            className="absolute right-2 top-1/2 -translate-y-1/2 metric-value text-xs"
            style={{ color }}
          >
            {count}
          </span>
        </div>
      </div>
    );
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Page Header */}
      <div>
        <h1
          className="text-xl font-bold tracking-wider uppercase"
          style={{ fontFamily: "var(--font-display)" }}
        >
          Reports & AI Analysis
        </h1>
        <p className="text-xs text-[var(--color-text-dim)] mt-1 tracking-wide">
          보안 보고서 생성 및 AI 기반 위협 분석
        </p>
      </div>

      {/* Tab + Period Selector Row */}
      <div className="flex items-center gap-4 flex-wrap">
        {/* Tab toggle */}
        <div
          className="flex p-0.5"
          style={{ background: "var(--color-bg)", border: "1px solid rgba(68,71,77,0.15)" }}
        >
          <button
            onClick={() => setTab("standard")}
            className={`px-4 py-2 text-xs font-semibold tracking-wider uppercase transition-all duration-[var(--transition-fast)] flex items-center gap-1.5`}
            style={{
              fontFamily: "var(--font-display)",
              background: tab === "standard" ? "var(--color-surface-elevated)" : "transparent",
              color: tab === "standard" ? "var(--color-primary)" : "var(--color-text-dim)",
              borderRadius: 0,
            }}
          >
            <BarChart3 size={13} />
            STANDARD REPORT
          </button>
          <button
            onClick={() => setTab("ai")}
            className={`px-4 py-2 text-xs font-semibold tracking-wider uppercase transition-all duration-[var(--transition-fast)] flex items-center gap-1.5`}
            style={{
              fontFamily: "var(--font-display)",
              background: tab === "ai" ? "var(--color-surface-elevated)" : "transparent",
              color: tab === "ai" ? "var(--color-primary)" : "var(--color-text-dim)",
              borderRadius: 0,
            }}
          >
            <Bot size={13} />
            AI PROMPT
            <span
              className="text-[9px] px-1.5 py-0.5 font-bold"
              style={{
                background: "rgba(64, 229, 108, 0.15)",
                color: "var(--color-low)",
                border: "1px solid rgba(64, 229, 108, 0.3)",
              }}
            >
              FREE
            </span>
          </button>
        </div>

        {/* Period selector */}
        <div
          className="flex p-0.5"
          style={{ background: "var(--color-bg)", border: "1px solid rgba(68,71,77,0.15)" }}
        >
          {PERIOD_OPTIONS.map((opt) => (
            <button
              key={opt.value}
              onClick={() => setDays(opt.value)}
              className="px-3 py-2 text-xs font-semibold tracking-wider transition-all duration-[var(--transition-fast)]"
              style={{
                fontFamily: "var(--font-display)",
                background: days === opt.value ? "var(--color-surface-elevated)" : "transparent",
                color: days === opt.value ? "var(--color-primary)" : "var(--color-text-dim)",
                borderRadius: 0,
              }}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* ==================== STANDARD TAB ==================== */}
      {tab === "standard" && (
        <>
          {/* Action Bar */}
          <div className="flex items-center gap-3">
            {isAdmin && (
              <Button
                variant="primary"
                loading={generating}
                icon={<RefreshCw size={14} />}
                onClick={handleGenerate}
              >
                {generating ? "GENERATING..." : "GENERATE REPORT"}
              </Button>
            )}
            <div className="ml-auto flex gap-2">
              {isAdmin && (
                <button
                  onClick={handleDownloadPdf}
                  disabled={pdfLoading}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold tracking-wider uppercase text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-all duration-[var(--transition-fast)] disabled:opacity-50"
                  style={{
                    border: "1px solid rgba(68,71,77,0.15)",
                    borderRadius: 0,
                    fontFamily: "var(--font-display)",
                    background: "transparent",
                    cursor: pdfLoading ? "wait" : "pointer",
                  }}
                >
                  <FileDown size={12} /> {pdfLoading ? "LOADING..." : "DOWNLOAD PDF"}
                </button>
              )}
              <a
                href={`/api/v1/reports/weekly/html?days=${days}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold tracking-wider uppercase text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-all duration-[var(--transition-fast)]"
                style={{
                  border: "1px solid rgba(68,71,77,0.15)",
                  borderRadius: 0,
                  fontFamily: "var(--font-display)",
                }}
              >
                <Download size={12} /> HTML
              </a>
              <a
                href={`/api/v1/reports/weekly/markdown?days=${days}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold tracking-wider uppercase text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-all duration-[var(--transition-fast)]"
                style={{
                  border: "1px solid rgba(68,71,77,0.15)",
                  borderRadius: 0,
                  fontFamily: "var(--font-display)",
                }}
              >
                <Download size={12} /> Markdown
              </a>
            </div>
          </div>

          {loading ? (
            <div className="flex flex-col gap-4">
              {Array.from({ length: 4 }).map((_, i) => (
                <Skeleton key={i} height="80px" />
              ))}
            </div>
          ) : error ? (
            <Card>
              <p className="text-xs text-[var(--color-critical)] text-center py-4">
                보고서 로딩 실패: {error}
              </p>
              <p className="text-xs text-[var(--color-text-dim)] text-center">
                "GENERATE REPORT" 버튼을 눌러 새 보고서를 생성해보세요.
              </p>
            </Card>
          ) : report ? (
            <>
              {/* Top Metrics */}
              <div className="grid grid-cols-4 gap-4">
                <Card hoverable icon={<Shield size={14} />} title="SECURITY SCORE">
                  <div className="flex items-end gap-2">
                    <span
                      className="metric-value text-3xl"
                      style={{
                        color:
                          report.summary.overall_score < 40
                            ? "var(--color-critical)"
                            : report.summary.overall_score < 65
                              ? "var(--color-high)"
                              : report.summary.overall_score < 85
                                ? "var(--color-medium)"
                                : "var(--color-low)",
                      }}
                    >
                      {report.summary.overall_score}
                    </span>
                    <span className="metric-label mb-1">{report.summary.grade}</span>
                  </div>
                </Card>
                <Card hoverable icon={<Target size={14} />} title="ASSET COUNT">
                  <div className="metric-value text-3xl text-[var(--color-text)]">
                    {report.summary.total_assets}
                  </div>
                </Card>
                <Card hoverable icon={<AlertTriangle size={14} />} title="UNRESOLVED THREATS">
                  <div className="metric-value text-3xl text-[var(--color-high)]">
                    {report.summary.unresolved_threats}
                  </div>
                </Card>
                <Card hoverable icon={<Globe size={14} />} title="24H SUBDOMAINS">
                  <div className="metric-value text-3xl text-[var(--color-primary)]">
                    {report.summary.new_subdomains_24h}
                  </div>
                </Card>
              </div>

              {/* Threat Distribution Bar Chart */}
              {report.period_severity && Object.keys(report.period_severity).length > 0 && (
                <Card title="THREAT DISTRIBUTION BY VECTOR">
                  <div className="flex flex-col gap-2">
                    {(() => {
                      const entries = Object.entries(report.period_severity);
                      const maxCount = Math.max(...entries.map(([, c]) => c as number));
                      return entries.map(([sev, count]) =>
                        renderSeverityBar(
                          sev,
                          count as number,
                          maxCount,
                          SEVERITY_COLORS[sev] ?? "var(--color-text-dim)"
                        )
                      );
                    })()}
                  </div>
                </Card>
              )}

              {/* AI Recommendations (from report.recommendations) */}
              {report.recommendations && report.recommendations.length > 0 && (
                <Card title="AI RECOMMENDATIONS">
                  <div className="grid grid-cols-3 gap-4">
                    {/* HIGH IMPACT */}
                    <div
                      className="p-4"
                      style={{
                        background: "var(--color-critical-bg)",
                        border: "1px solid rgba(255,107,107,0.2)",
                      }}
                    >
                      <div
                        className="text-[10px] font-bold tracking-widest uppercase mb-3"
                        style={{ color: "var(--color-critical)", fontFamily: "var(--font-display)" }}
                      >
                        HIGH IMPACT
                      </div>
                      <ul className="space-y-2">
                        {report.recommendations.slice(0, Math.ceil(report.recommendations.length / 3)).map((rec, i) => (
                          <li key={i} className="text-xs text-[var(--color-text)] flex gap-2">
                            <span className="text-[var(--color-critical)] shrink-0">-</span>
                            <span>{rec}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    {/* OPTIMIZATION */}
                    <div
                      className="p-4"
                      style={{
                        background: "var(--color-medium-bg)",
                        border: "1px solid rgba(255,214,102,0.2)",
                      }}
                    >
                      <div
                        className="text-[10px] font-bold tracking-widest uppercase mb-3"
                        style={{ color: "var(--color-medium)", fontFamily: "var(--font-display)" }}
                      >
                        OPTIMIZATION
                      </div>
                      <ul className="space-y-2">
                        {report.recommendations
                          .slice(
                            Math.ceil(report.recommendations.length / 3),
                            Math.ceil((report.recommendations.length * 2) / 3)
                          )
                          .map((rec, i) => (
                            <li key={i} className="text-xs text-[var(--color-text)] flex gap-2">
                              <span className="text-[var(--color-medium)] shrink-0">-</span>
                              <span>{rec}</span>
                            </li>
                          ))}
                      </ul>
                    </div>
                    {/* MONITOR */}
                    <div
                      className="p-4"
                      style={{
                        background: "var(--color-low-bg)",
                        border: "1px solid rgba(64,229,108,0.2)",
                      }}
                    >
                      <div
                        className="text-[10px] font-bold tracking-widest uppercase mb-3"
                        style={{ color: "var(--color-low)", fontFamily: "var(--font-display)" }}
                      >
                        MONITOR
                      </div>
                      <ul className="space-y-2">
                        {report.recommendations
                          .slice(Math.ceil((report.recommendations.length * 2) / 3))
                          .map((rec, i) => (
                            <li key={i} className="text-xs text-[var(--color-text)] flex gap-2">
                              <span className="text-[var(--color-low)] shrink-0">-</span>
                              <span>{rec}</span>
                            </li>
                          ))}
                      </ul>
                    </div>
                  </div>
                </Card>
              )}

              {/* Critical Asset Exposure Table */}
              {report.top_assets && report.top_assets.length > 0 && (
                <Card title="CRITICAL ASSET EXPOSURE">
                  <table className="table-sentinel w-full text-sm">
                    <thead>
                      <tr>
                        <th className="text-left">#</th>
                        <th className="text-left">ASSET</th>
                        <th className="text-left">THREATS</th>
                        <th className="text-left">SCORE</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.top_assets.map((a) => (
                        <tr key={a.rank}>
                          <td className="text-xs text-[var(--color-text-dim)]">{a.rank}</td>
                          <td className="font-mono text-xs">{a.asset}</td>
                          <td className="text-xs">
                            <span className="metric-value">{a.threats}</span>
                          </td>
                          <td>
                            <span
                              className="metric-value text-xs"
                              style={{
                                color:
                                  a.score < 40
                                    ? "var(--color-critical)"
                                    : a.score < 65
                                      ? "var(--color-high)"
                                      : a.score < 85
                                        ? "var(--color-medium)"
                                        : "var(--color-low)",
                              }}
                            >
                              {a.score}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </Card>
              )}

              {/* New Threats */}
              {report.new_threats && report.new_threats.length > 0 && (
                <Card title={`NEW THREATS (${report.new_threats.length})`}>
                  <div className="space-y-1">
                    {report.new_threats.slice(0, 10).map((t) => (
                      <div
                        key={t.id}
                        className="flex items-center justify-between p-2 transition-colors hover:bg-[var(--color-surface-hover)]"
                        style={{
                          background: "var(--color-bg)",
                          border: "1px solid rgba(68,71,77,0.1)",
                        }}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <Badge label={t.severity} />
                          <span className="text-sm truncate">{t.title}</span>
                        </div>
                        <span className="metric-label flex-shrink-0 ml-2">
                          {t.source}
                        </span>
                      </div>
                    ))}
                    {report.new_threats.length > 10 && (
                      <p className="metric-label text-center pt-2">
                        ...+{report.new_threats.length - 10} MORE
                      </p>
                    )}
                  </div>
                </Card>
              )}
            </>
          ) : null}
        </>
      )}

      {/* ==================== AI TAB ==================== */}
      {tab === "ai" && (
        <div className="flex flex-col gap-4">
          {/* How it works */}
          <Card>
            <div className="flex items-start gap-3 p-1">
              <Bot size={20} className="text-[var(--color-primary)] shrink-0 mt-0.5" />
              <div>
                <h3
                  className="font-semibold text-xs mb-2 tracking-wider uppercase"
                  style={{ fontFamily: "var(--font-display)" }}
                >
                  WORKFLOW
                </h3>
                <div className="text-xs text-[var(--color-text-dim)] space-y-1">
                  <p>
                    1. <strong>GENERATE PROMPT</strong> — 현재 위협 데이터 기반 분석용 프롬프트 생성
                  </p>
                  <p>
                    2. <strong>COPY TO CLIPBOARD</strong> — 생성된 프롬프트 복사
                  </p>
                  <p>
                    3. <strong>PASTE INTO CLAUDE.AI</strong> — AI가 보안 분석 보고서 작성
                  </p>
                  <p className="text-[var(--color-low)] mt-1">
                    API 비용 없음 — Claude Max 구독으로 무료 사용
                  </p>
                </div>
              </div>
            </div>
          </Card>

          {/* Generate button */}
          <div className="flex items-center gap-3">
            <Button
              variant="primary"
              loading={aiLoading}
              icon={<Bot size={16} />}
              onClick={handleGeneratePrompt}
              disabled={aiLoading}
            >
              {aiLoading ? "COLLECTING DATA..." : "GENERATE PROMPT"}
            </Button>
            {aiPrompt && (
              <>
                <Button
                  variant={copied ? "primary" : "secondary"}
                  icon={copied ? <Check size={14} /> : <ClipboardCopy size={14} />}
                  onClick={handleCopy}
                >
                  {copied ? "COPIED!" : "COPY PROMPT"}
                </Button>
                <a
                  href="https://claude.ai/new"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold tracking-wider uppercase text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-all"
                  style={{
                    border: "1px solid rgba(68,71,77,0.15)",
                    borderRadius: 0,
                    fontFamily: "var(--font-display)",
                  }}
                >
                  <ExternalLink size={12} /> CLAUDE.AI
                </a>
              </>
            )}
          </div>

          {/* Error */}
          {aiError && !aiLoading && (
            <Card>
              <p className="text-xs text-[var(--color-critical)] text-center py-4">
                {aiError}
              </p>
            </Card>
          )}

          {/* Prompt content */}
          {aiPrompt?.status === "success" && (
            <>
              {/* Context summary */}
              <div className="grid grid-cols-4 gap-4">
                <Card hoverable title="ANALYSIS TARGETS">
                  <div className="metric-value text-2xl text-[var(--color-text)]">
                    {aiPrompt.context_summary.total_threats}
                  </div>
                </Card>
                <Card hoverable title="CRITICAL">
                  <div className="metric-value text-2xl text-[var(--color-critical)]">
                    {aiPrompt.context_summary.severity_distribution?.critical || 0}
                  </div>
                </Card>
                <Card hoverable title="UNCONFIRMED">
                  <div className="metric-value text-2xl text-[var(--color-medium)]">
                    {aiPrompt.context_summary.confidence_distribution?.unconfirmed || 0}
                  </div>
                </Card>
                <Card hoverable title="MULTI-SOURCE ASSETS">
                  <div className="metric-value text-2xl text-[var(--color-high)]">
                    {aiPrompt.context_summary.multi_source_assets}
                  </div>
                </Card>
              </div>

              {/* Estimated tokens */}
              <div className="flex items-center gap-4 text-xs text-[var(--color-text-dim)]">
                <span className="metric-label">
                  EST. TOKENS: ~{aiPrompt.estimated_tokens.toLocaleString()}
                </span>
                <span className="text-[var(--color-text-muted)]">|</span>
                <span className="metric-label">SENSITIVE DATA MASKED</span>
              </div>

              {/* Prompt preview */}
              <Card title="GENERATED PROMPT PREVIEW">
                <div className="flex items-center justify-end mb-3">
                  <button
                    onClick={handleCopy}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold tracking-wider uppercase text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-all"
                    style={{
                      border: "1px solid rgba(68,71,77,0.15)",
                      borderRadius: 0,
                      fontFamily: "var(--font-display)",
                    }}
                  >
                    {copied ? (
                      <Check size={12} className="text-[var(--color-low)]" />
                    ) : (
                      <ClipboardCopy size={12} />
                    )}
                    {copied ? "COPIED!" : "COPY"}
                  </button>
                </div>
                <div className="relative">
                  <pre
                    className="p-4 text-xs font-mono text-[var(--color-text-dim)] overflow-auto max-h-[500px] whitespace-pre-wrap break-words leading-relaxed"
                    style={{
                      background: "var(--color-bg)",
                      border: "1px solid rgba(68,71,77,0.15)",
                      borderRadius: 0,
                    }}
                  >
                    {aiPrompt.full_prompt}
                  </pre>
                  <div
                    className="absolute bottom-0 left-0 right-0 h-16 pointer-events-none"
                    style={{
                      background: "linear-gradient(to top, var(--color-surface), transparent)",
                    }}
                  />
                </div>
              </Card>
            </>
          )}

          {/* Placeholder */}
          {!aiPrompt && !aiLoading && !aiError && (
            <Card>
              <div className="text-center py-12">
                <Bot size={40} className="text-[var(--color-primary)] mx-auto mb-4" />
                <h3
                  className="font-semibold text-sm mb-2 tracking-wider uppercase"
                  style={{ fontFamily: "var(--font-display)" }}
                >
                  AI SECURITY ANALYSIS PROMPT
                </h3>
                <p className="text-xs text-[var(--color-text-dim)] max-w-md mx-auto leading-relaxed">
                  현재 위협 데이터를 수집하고, 민감 정보를 마스킹한 뒤, Claude AI에게 전달할
                  분석 프롬프트를 생성합니다.
                </p>
                <p className="metric-label mt-3 text-[var(--color-low)]">
                  API 비용 없이 CLAUDE.AI에서 직접 실행
                </p>
              </div>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
