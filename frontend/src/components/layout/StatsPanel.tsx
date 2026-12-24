import { useCallback } from "react";
import {
  BarChart3,
  ChevronLeft,
  Shield,
  Activity,
  Database,
  Eye,
} from "lucide-react";
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import { useApi } from "../../hooks/useApi";
import {
  getDashboardSummary,
  getAssetStats,
  getScoreHistory,
} from "../../api/endpoints";

interface StatsPanelProps {
  isOpen: boolean;
  onToggle: () => void;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ff6b6b",
  high: "#ffb4ab",
  medium: "#ffd666",
  low: "#40e56c",
};

const SOURCE_COLORS: Record<string, string> = {
  shodan: "#00daf3",
  google_dork: "#ffd666",
  github_search: "#40e56c",
  censys: "#ffb4ab",
  crtsh: "#c4b5fd",
  abuseipdb: "#ff6b6b",
  whois_krnic: "#8b8f96",
};

const ASSET_TYPE_LABELS: Record<string, string> = {
  domain: "도메인",
  ip_address: "IP",
  ip_range: "IP 범위",
  code_repo: "코드 저장소",
  document: "문서",
};

export default function StatsPanel({ isOpen, onToggle }: StatsPanelProps) {
  const summaryFetcher = useCallback(() => getDashboardSummary(), []);
  const assetsFetcher = useCallback(() => getAssetStats(), []);
  const historyFetcher = useCallback(() => getScoreHistory(7), []);

  const { data: summary } = useApi(summaryFetcher);
  const { data: assetStats } = useApi(assetsFetcher);
  const { data: history } = useApi(historyFetcher);

  // Prepare chart data
  const severityData = summary
    ? Object.entries(summary.threat_count_by_severity).map(([name, value]) => ({
        name: name.toUpperCase(),
        value,
        color: SEVERITY_COLORS[name] || "#8b8f96",
      }))
    : [];

  const assetTypeData = assetStats
    ? Object.entries(assetStats.by_type)
        .filter(([, v]) => v > 0)
        .sort((a, b) => b[1] - a[1])
        .map(([name, value]) => ({
          name: ASSET_TYPE_LABELS[name] || name,
          value,
        }))
    : [];

  const sourceData = assetStats
    ? Object.entries(assetStats.by_source)
        .filter(([, v]) => v > 0)
        .sort((a, b) => b[1] - a[1])
        .map(([name, value]) => ({
          name,
          value,
          color: SOURCE_COLORS[name] || "#8b8f96",
        }))
    : [];

  // Aggregate threat_count by date
  const trendData = (() => {
    if (!history || history.length === 0) return [];
    const byDate = new Map<string, number>();
    for (const entry of history) {
      if (!entry.calculated_at) continue;
      const dateKey = new Date(entry.calculated_at).toLocaleDateString("ko-KR", {
        month: "numeric",
        day: "numeric",
      });
      byDate.set(dateKey, (byDate.get(dateKey) || 0) + entry.threat_count);
    }
    return Array.from(byDate.entries()).map(([date, threats]) => ({ date, threats }));
  })();

  const gradeColor =
    summary?.grade === "CRITICAL"
      ? "var(--color-critical)"
      : summary?.grade === "HIGH"
      ? "var(--color-high)"
      : summary?.grade === "MEDIUM"
      ? "var(--color-medium)"
      : "var(--color-low)";

  // Closed state — just a thin tab
  if (!isOpen) {
    return (
      <div
        className="flex-shrink-0 flex flex-col items-center justify-center cursor-pointer
          border-r border-[var(--color-border)] hover:bg-[var(--color-surface-hover)]
          transition-all duration-300"
        style={{ width: 40, background: "var(--color-surface)" }}
        onClick={onToggle}
        title="통계 패널 열기"
      >
        <BarChart3
          size={18}
          className="text-[var(--color-text-muted)] hover:text-[var(--color-primary)]"
        />
        <span
          className="text-[8px] mt-1 tracking-widest text-[var(--color-text-muted)]"
          style={{
            writingMode: "vertical-rl",
            fontFamily: "'Inter', sans-serif",
          }}
        >
          STATS
        </span>
      </div>
    );
  }

  return (
    <div
      className="flex-shrink-0 border-r border-[var(--color-border)] overflow-y-auto overflow-x-hidden
        transition-all duration-300"
      style={{ width: 280, background: "var(--color-surface)" }}
    >
      {/* Header */}
      <div
        className="flex items-center justify-between px-4 py-3 border-b border-[var(--color-border)]"
        style={{ background: "var(--color-bg)" }}
      >
        <div className="flex items-center gap-2">
          <BarChart3 size={14} className="text-[var(--color-primary)]" />
          <span
            className="text-[10px] font-semibold tracking-widest text-[var(--color-text)]"
            style={{ fontFamily: "'Space Grotesk', sans-serif" }}
          >
            LIVE STATISTICS
          </span>
        </div>
        <button
          onClick={onToggle}
          className="p-1 hover:bg-[var(--color-surface-hover)] transition-colors"
          title="패널 닫기"
        >
          <ChevronLeft size={14} className="text-[var(--color-text-muted)]" />
        </button>
      </div>

      <div className="p-3 space-y-4">
        {/* 1. Security Score */}
        <WidgetCard icon={Shield} title="SECURITY SCORE">
          <div className="flex items-end gap-3">
            <span
              className="metric-value text-3xl"
              style={{ color: gradeColor }}
            >
              {summary?.overall_score ?? "—"}
            </span>
            <div>
              <span className="metric-label">/100</span>
              <div
                className="text-[10px] font-semibold mt-0.5 px-1.5 py-0.5"
                style={{
                  background: `color-mix(in srgb, ${gradeColor} 15%, transparent)`,
                  color: gradeColor,
                  fontFamily: "'Space Grotesk', sans-serif",
                }}
              >
                {summary?.grade ?? "—"}
              </div>
            </div>
          </div>
        </WidgetCard>

        {/* 2. Severity Distribution — Donut */}
        <WidgetCard icon={Activity} title="SEVERITY DISTRIBUTION">
          {severityData.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={120}>
                <PieChart>
                  <Pie
                    data={severityData}
                    cx="50%"
                    cy="50%"
                    innerRadius={30}
                    outerRadius={50}
                    paddingAngle={2}
                    dataKey="value"
                    stroke="none"
                  >
                    {severityData.map((entry, i) => (
                      <Cell key={i} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      background: "var(--color-surface-elevated)",
                      border: "1px solid rgba(68,71,77,0.15)",
                      borderRadius: 0,
                      fontSize: 11,
                      color: "var(--color-text)",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex justify-center gap-3 mt-1">
                {severityData.map((d) => (
                  <div key={d.name} className="flex items-center gap-1">
                    <div
                      className="w-2 h-2"
                      style={{ background: d.color }}
                    />
                    <span className="text-[9px] text-[var(--color-text-muted)]">
                      {d.name} {d.value}
                    </span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <NoData />
          )}
        </WidgetCard>

        {/* 3. Asset Type Distribution — Horizontal Bars */}
        <WidgetCard icon={Database} title="ASSET TYPES">
          {assetTypeData.length > 0 ? (
            <div className="space-y-2">
              {assetTypeData.map((item) => {
                const max = Math.max(...assetTypeData.map((d) => d.value));
                const pct = max > 0 ? (item.value / max) * 100 : 0;
                return (
                  <div key={item.name}>
                    <div className="flex justify-between text-[10px] mb-0.5">
                      <span className="text-[var(--color-text-dim)]">
                        {item.name}
                      </span>
                      <span className="metric-value text-[var(--color-text)]">
                        {item.value}
                      </span>
                    </div>
                    <div
                      className="h-1.5 w-full"
                      style={{ background: "var(--color-bg)" }}
                    >
                      <div
                        className="h-full transition-all duration-500"
                        style={{
                          width: `${pct}%`,
                          background: "var(--color-primary)",
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <NoData />
          )}
        </WidgetCard>

        {/* 4. Threats by Source — Horizontal Bars */}
        <WidgetCard icon={Eye} title="THREATS BY SOURCE">
          {sourceData.length > 0 ? (
            <div className="space-y-2">
              {sourceData.map((item) => {
                const max = Math.max(...sourceData.map((d) => d.value));
                const pct = max > 0 ? (item.value / max) * 100 : 0;
                return (
                  <div key={item.name}>
                    <div className="flex justify-between text-[10px] mb-0.5">
                      <span className="text-[var(--color-text-dim)]">
                        {item.name}
                      </span>
                      <span className="metric-value text-[var(--color-text)]">
                        {item.value}
                      </span>
                    </div>
                    <div
                      className="h-1.5 w-full"
                      style={{ background: "var(--color-bg)" }}
                    >
                      <div
                        className="h-full transition-all duration-500"
                        style={{ width: `${pct}%`, background: item.color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <NoData />
          )}
        </WidgetCard>

        {/* 5. Vulnerability Trend — Area Chart */}
        <WidgetCard icon={Activity} title="VULN TREND (7D)">
          {trendData.length > 0 ? (
            <ResponsiveContainer width="100%" height={80}>
              <AreaChart data={trendData}>
                <defs>
                  <linearGradient id="miniThreatGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ff6b6b" stopOpacity={0.3} />
                    <stop offset="100%" stopColor="#ff6b6b" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <Area
                  type="monotone"
                  dataKey="threats"
                  stroke="#ff6b6b"
                  strokeWidth={1.5}
                  fill="url(#miniThreatGrad)"
                />
                <XAxis
                  dataKey="date"
                  tick={{ fontSize: 9, fill: "var(--color-text-muted)" }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis hide />
                <Tooltip
                  contentStyle={{
                    background: "var(--color-surface-elevated)",
                    border: "1px solid rgba(68,71,77,0.15)",
                    borderRadius: 0,
                    fontSize: 11,
                    color: "var(--color-text)",
                  }}
                  formatter={(v: number) => [`${v}건`, "취약점"]}
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <NoData />
          )}
        </WidgetCard>

        {/* 6. Quick Stats */}
        <WidgetCard icon={BarChart3} title="QUICK OVERVIEW">
          <div className="grid grid-cols-2 gap-2">
            <QuickStat
              label="TOTAL ASSETS"
              value={summary?.total_assets ?? 0}
              color="var(--color-primary)"
            />
            <QuickStat
              label="UNRESOLVED"
              value={summary?.unresolved_threats ?? 0}
              color="var(--color-critical)"
            />
            <QuickStat
              label="NEW 24H"
              value={summary?.new_subdomains_24h ?? 0}
              color="var(--color-medium)"
            />
            <QuickStat
              label="SOURCES"
              value={assetStats ? Object.keys(assetStats.by_source).length : 0}
              color="var(--color-low)"
            />
          </div>
        </WidgetCard>
      </div>
    </div>
  );
}

/* ─── Sub-components ─── */

function WidgetCard({
  icon: Icon,
  title,
  children,
}: {
  icon: React.ElementType;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className="p-3 ghost-border"
      style={{ background: "var(--color-bg)" }}
    >
      <div className="flex items-center gap-1.5 mb-2">
        <Icon size={11} className="text-[var(--color-primary)]" />
        <span
          className="text-[9px] tracking-widest text-[var(--color-text-muted)] font-medium"
          style={{ fontFamily: "'Space Grotesk', sans-serif" }}
        >
          {title}
        </span>
      </div>
      {children}
    </div>
  );
}

function QuickStat({
  label,
  value,
  color,
}: {
  label: string;
  value: number;
  color: string;
}) {
  return (
    <div className="p-2" style={{ background: "var(--color-surface)" }}>
      <div className="metric-value text-lg" style={{ color }}>
        {value}
      </div>
      <div className="metric-label text-[8px]">{label}</div>
    </div>
  );
}

function NoData() {
  return (
    <div className="text-center py-4 text-[10px] text-[var(--color-text-muted)]">
      NO DATA AVAILABLE
    </div>
  );
}
