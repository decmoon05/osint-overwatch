import { useCallback, useMemo } from "react";
import {
  ComposedChart,
  Area,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import { useApi } from "../../hooks/useApi";
import { getScoreHistory, listThreats } from "../../api/endpoints";
import { TrendingUp, RefreshCw } from "lucide-react";
import Skeleton from "../shared/Skeleton";

export default function WeeklyTrendChart() {
  const scoreFetcher = useCallback(() => getScoreHistory(7), []);
  const { data: history, loading: scoreLoading } = useApi(scoreFetcher);

  const threatFetcher = useCallback(
    () => listThreats({ size: 200, unresolved_only: false }),
    []
  );
  const { data: threatsData, loading: threatsLoading } = useApi(threatFetcher);

  const loading = scoreLoading || threatsLoading;

  // Build a merged chart dataset from both score_history and threats
  const chartData = useMemo(() => {
    const byDate = new Map<
      string,
      { rawDate: string; threats: number; cumulative: number; score: number | null }
    >();

    // 1) Aggregate score_history by date
    if (history && history.length > 0) {
      for (const entry of history) {
        if (!entry.calculated_at) continue;
        const d = new Date(entry.calculated_at);
        const dateKey = d.toLocaleDateString("ko-KR", {
          month: "2-digit",
          day: "2-digit",
        });
        const existing = byDate.get(dateKey);
        if (existing) {
          existing.threats += entry.threat_count;
          existing.score =
            existing.score !== null
              ? Math.min(existing.score, entry.score)
              : entry.score;
        } else {
          byDate.set(dateKey, {
            rawDate: d.toISOString().slice(0, 10),
            threats: entry.threat_count,
            cumulative: 0,
            score: entry.score,
          });
        }
      }
    }

    // 2) Count threats by detected_at date (secondary data source)
    const threatsByDate = new Map<string, number>();
    if (threatsData?.items) {
      for (const t of threatsData.items) {
        if (!t.detected_at) continue;
        const d = new Date(t.detected_at);
        const dateKey = d.toLocaleDateString("ko-KR", {
          month: "2-digit",
          day: "2-digit",
        });
        threatsByDate.set(dateKey, (threatsByDate.get(dateKey) || 0) + 1);
      }
    }

    // 3) Merge threat counts into byDate, adding any dates that only exist in threats
    for (const [dateKey, count] of threatsByDate) {
      const existing = byDate.get(dateKey);
      if (existing) {
        // If score_history had no threat count, use the threats API count
        if (existing.threats === 0) existing.threats = count;
      } else {
        byDate.set(dateKey, {
          rawDate: dateKey,
          threats: count,
          cumulative: 0,
          score: null,
        });
      }
    }

    // 4) Sort by date and compute cumulative threat count
    const sorted = Array.from(byDate.entries()).sort((a, b) =>
      a[1].rawDate.localeCompare(b[1].rawDate)
    );

    let cumulative = 0;
    return sorted.map(([date, data]) => {
      cumulative += data.threats;
      return {
        date,
        threats: data.threats,
        cumulative,
        score: data.score,
      };
    });
  }, [history, threatsData]);

  const hasScoreData = chartData.some((d) => d.score !== null);
  const hasThreatData = chartData.some((d) => d.threats > 0);
  const totalThreats = chartData.reduce((sum, d) => sum + d.threats, 0);

  return (
    <div
      className="p-5 ghost-border"
      style={{ background: "var(--color-surface)" }}
    >
      {/* Panel header */}
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <TrendingUp size={14} style={{ color: "var(--color-primary)", opacity: 0.7 }} />
          <h3
            className="text-xs font-semibold tracking-widest uppercase"
            style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
          >
            VULNERABILITY TREND (7D)
          </h3>
        </div>
        {totalThreats > 0 && (
          <div className="flex items-center gap-2">
            <span className="metric-label">TOTAL</span>
            <span
              className="metric-value text-sm"
              style={{ color: "var(--color-critical)" }}
            >
              {totalThreats}
            </span>
          </div>
        )}
      </div>

      {loading ? (
        <Skeleton height="200px" />
      ) : chartData.length === 0 ? (
        <div className="flex flex-col items-center justify-center h-[200px] gap-3">
          <RefreshCw size={20} style={{ color: "var(--color-text-muted)" }} />
          <div className="text-center">
            <p className="metric-label mb-1">NO TREND DATA AVAILABLE</p>
            <p className="text-[10px] text-[var(--color-text-muted)] leading-relaxed max-w-[280px]">
              보안 점수 히스토리가 아직 생성되지 않았습니다.
              <br />
              대시보드에서 RECALCULATE를 실행하거나 수집기를 가동하세요.
            </p>
          </div>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={200}>
          <ComposedChart data={chartData}>
            <defs>
              <linearGradient id="threatGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--color-critical)" stopOpacity={0.3} />
                <stop offset="50%" stopColor="var(--color-high)" stopOpacity={0.15} />
                <stop offset="100%" stopColor="var(--color-primary)" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--color-primary)" stopOpacity={0.2} />
                <stop offset="100%" stopColor="var(--color-primary)" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid
              stroke="var(--color-border)"
              strokeDasharray="3 3"
              vertical={false}
            />
            <XAxis
              dataKey="date"
              tick={{ fill: "var(--color-text-muted)", fontSize: 10, fontFamily: "var(--font-body)" }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              yAxisId="threats"
              tick={{ fill: "var(--color-text-muted)", fontSize: 10, fontFamily: "var(--font-body)" }}
              axisLine={false}
              tickLine={false}
              width={35}
            />
            <YAxis
              yAxisId="score"
              orientation="right"
              domain={[0, 100]}
              tick={{ fill: "var(--color-text-muted)", fontSize: 10, fontFamily: "var(--font-body)" }}
              axisLine={false}
              tickLine={false}
              width={30}
              hide={!hasScoreData}
            />
            <Tooltip
              contentStyle={{
                background: "var(--color-surface-elevated)",
                border: "1px solid rgba(68, 71, 77, 0.15)",
                borderRadius: 0,
                color: "var(--color-text)",
                fontFamily: "var(--font-body)",
                fontSize: 12,
              }}
              formatter={(value: number, name: string) => {
                if (name === "cumulative") return [`${value}건`, "누적 위협"];
                if (name === "threats") return [`${value}건`, "일별 위협"];
                if (name === "score") return [`${value}점`, "보안 점수"];
                return [value, name];
              }}
              cursor={{ fill: "rgba(0, 218, 243, 0.05)" }}
            />

            {/* Area: cumulative threat count */}
            {hasThreatData && (
              <Area
                yAxisId="threats"
                type="monotone"
                dataKey="cumulative"
                stroke="transparent"
                fill="url(#threatGradient)"
              />
            )}

            {/* Line: daily threat count */}
            {hasThreatData && (
              <Line
                yAxisId="threats"
                type="monotone"
                dataKey="threats"
                stroke="#ff6b6b"
                strokeWidth={2}
                dot={{ r: 2, fill: "#ff6b6b" }}
                activeDot={{ r: 4 }}
              />
            )}

            {/* Line: security score trend (dashed) */}
            {hasScoreData && (
              <Line
                yAxisId="score"
                type="monotone"
                dataKey="score"
                stroke="var(--color-primary)"
                strokeWidth={1.5}
                strokeDasharray="4 4"
                dot={{ r: 2, fill: "var(--color-primary)" }}
                activeDot={{ r: 4 }}
                connectNulls
              />
            )}
          </ComposedChart>
        </ResponsiveContainer>
      )}

      {/* Legend */}
      <div className="flex items-center justify-center gap-6 mt-2">
        {hasThreatData && (
          <>
            <div className="flex items-center gap-1.5">
              <div className="w-3 h-0.5" style={{ background: "#ff6b6b" }} />
              <span className="text-[9px] text-[var(--color-text-muted)]">DAILY THREATS</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div
                className="w-3 h-3"
                style={{
                  background: "linear-gradient(to bottom, rgba(255,107,107,0.3), rgba(0,218,243,0.02))",
                }}
              />
              <span className="text-[9px] text-[var(--color-text-muted)]">CUMULATIVE</span>
            </div>
          </>
        )}
        {hasScoreData && (
          <div className="flex items-center gap-1.5">
            <div
              className="w-3 h-0.5"
              style={{
                background: "var(--color-primary)",
                opacity: 0.6,
                borderTop: "1px dashed var(--color-primary)",
              }}
            />
            <span className="text-[9px] text-[var(--color-text-muted)]">SECURITY SCORE</span>
          </div>
        )}
      </div>
    </div>
  );
}
