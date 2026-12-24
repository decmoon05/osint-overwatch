import { useCallback, useState } from "react";
import { useAccessMode } from "../hooks/useAccessMode";
import SecurityScoreGauge from "../components/tier1/SecurityScoreGauge";
import SecurityTrafficLight from "../components/tier1/SecurityTrafficLight";
import KeyMetrics from "../components/tier1/KeyMetrics";
import ThreatMap from "../components/tier2/ThreatMap";
import LiveThreatFeed from "../components/tier3/LiveThreatFeed";
import WeeklyTrendChart from "../components/tier3/WeeklyTrendChart";
import TopVulnerableAssets from "../components/tier3/TopVulnerableAssets";
import { useApi } from "../hooks/useApi";
import { getDashboardSummary } from "../api/endpoints";
import { useToast } from "../components/shared/ToastContext";
import apiClient from "../api/client";
import { Shield, RefreshCw } from "lucide-react";

const DEFAULT_SEVERITY = { critical: 0, high: 0, medium: 0 };

export default function Dashboard() {
  const { isAdmin } = useAccessMode();
  const summaryFetcher = useCallback(() => getDashboardSummary(), []);
  const { data: summary, loading, refetch } = useApi(summaryFetcher);
  const { toast } = useToast();
  const [recalculating, setRecalculating] = useState(false);

  const handleRecalculate = async () => {
    setRecalculating(true);
    try {
      await apiClient.post("/dashboard/recalculate");
      toast("Score recalculated", "success");
      refetch();
    } catch {
      toast("Recalculation failed", "error");
    } finally {
      setRecalculating(false);
    }
  };

  if (loading || !summary) {
    return (
      <div className="flex items-center justify-center h-64 text-[var(--color-text-dim)]">
        <div className="flex flex-col items-center gap-3">
          <div
            className="w-8 h-8"
            style={{
              border: "2px solid var(--color-primary-dim)",
              borderTopColor: "var(--color-primary)",
              animation: "spin 0.8s linear infinite",
            }}
          />
          <span className="metric-label">INITIALIZING SYSTEMS...</span>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {/* Page header — GLOBAL SECURITY STATUS */}
      <header className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Shield size={20} style={{ color: "var(--color-primary)" }} />
          <h1
            className="text-lg font-semibold tracking-wide uppercase"
            style={{ fontFamily: "var(--font-display)", color: "var(--color-text)" }}
          >
            GLOBAL SECURITY STATUS
          </h1>
        </div>
        <div className="flex items-center gap-3">
          {isAdmin && (
            <button
              onClick={handleRecalculate}
              disabled={recalculating}
              className="flex items-center gap-1.5 px-3 py-1.5 text-[10px] tracking-wider uppercase"
              style={{
                fontFamily: "var(--font-display)",
                border: "1px solid rgba(68, 71, 77, 0.15)",
                background: "var(--color-surface)",
                color: recalculating ? "var(--color-text-muted)" : "var(--color-primary)",
                cursor: recalculating ? "not-allowed" : "pointer",
              }}
            >
              <RefreshCw size={12} style={recalculating ? { animation: "spin 1s linear infinite" } : undefined} />
              {recalculating ? "CALCULATING..." : "RECALCULATE"}
            </button>
          )}
          <SecurityTrafficLight light={summary.traffic_light} />
        </div>
      </header>

      {/* Tier 1: Score gauge + Key metrics row */}
      <section className="grid grid-cols-4 gap-4">
        <SecurityScoreGauge score={summary.overall_score} grade={summary.grade} />
        <KeyMetrics
          totalAssets={summary.total_assets}
          unresolvedThreats={summary.unresolved_threats}
          newSubdomains24h={summary.new_subdomains_24h}
          threatsBySeverity={summary.threat_count_by_severity ?? DEFAULT_SEVERITY}
        />
      </section>

      {/* Tier 2: Threat Map (full width) */}
      <section className="min-h-[400px]">
        <ThreatMap />
      </section>

      {/* Tier 3: Trend chart + Live feed */}
      <section className="grid grid-cols-2 gap-4">
        <WeeklyTrendChart />
        <LiveThreatFeed />
      </section>

      {/* Tier 3: Critical Asset Risk Matrix (full width) */}
      <section>
        <TopVulnerableAssets />
      </section>
    </div>
  );
}
