import { useCallback } from "react";
import { useApi } from "../../hooks/useApi";
import { listThreats } from "../../api/endpoints";
import { Activity, AlertTriangle, AlertCircle, Info } from "lucide-react";
import Skeleton from "../shared/Skeleton";

const SEVERITY_ICONS: Record<string, typeof AlertTriangle> = {
  critical: AlertTriangle,
  high: AlertCircle,
  medium: Info,
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-high)",
  medium: "var(--color-medium)",
};

export default function LiveThreatFeed() {
  const fetcher = useCallback(() => listThreats({ size: 10 }), []);
  const { data, loading } = useApi(fetcher);

  const threats = data?.items ?? [];

  return (
    <div
      className="p-5 ghost-border flex flex-col"
      style={{ background: "var(--color-surface)" }}
    >
      {/* Panel header */}
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <Activity size={14} style={{ color: "var(--color-primary)", opacity: 0.7 }} />
          <h3
            className="text-xs font-semibold tracking-widest uppercase"
            style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
          >
            LIVE THREAT FEED
          </h3>
        </div>
        {threats.length > 0 && (
          <span
            className="text-[10px] px-2 py-0.5 font-semibold tracking-wider"
            style={{
              color: "var(--color-primary)",
              background: "var(--color-primary-glow)",
              fontFamily: "var(--font-display)",
            }}
          >
            LIVE
          </span>
        )}
      </div>

      {/* Feed entries */}
      <div className="flex flex-col gap-1 max-h-[240px] overflow-y-auto">
        {loading ? (
          Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} height="48px" />
          ))
        ) : threats.length === 0 ? (
          <div className="flex items-center justify-center py-8">
            <span className="metric-label">NO THREATS DETECTED</span>
          </div>
        ) : (
          threats.map((t) => {
            const Icon = SEVERITY_ICONS[t.severity] ?? Info;
            const color = SEVERITY_COLORS[t.severity] ?? "var(--color-text-dim)";
            const isNew =
              Date.now() - new Date(t.detected_at).getTime() < 3600_000;

            return (
              <div
                key={t.id}
                className="flex items-start gap-3 px-3 py-2.5 transition-colors"
                style={{
                  background: "var(--color-bg)",
                  borderLeft: `2px solid ${color}`,
                  transitionDuration: "var(--transition-fast)",
                }}
                onMouseEnter={(e) =>
                  (e.currentTarget.style.background = "var(--color-surface-hover)")
                }
                onMouseLeave={(e) =>
                  (e.currentTarget.style.background = "var(--color-bg)")
                }
              >
                <Icon
                  size={12}
                  className="shrink-0 mt-0.5"
                  style={{ color }}
                />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <p
                      className="text-xs font-medium truncate"
                      style={{ color: "var(--color-text)" }}
                    >
                      {t.title}
                    </p>
                    {isNew && (
                      <span
                        className="text-[9px] px-1 py-0.5 font-semibold tracking-wider shrink-0"
                        style={{
                          color: "var(--color-primary)",
                          background: "var(--color-primary-glow)",
                        }}
                      >
                        NEW
                      </span>
                    )}
                  </div>
                  <p
                    className="text-[10px] mt-0.5"
                    style={{ color: "var(--color-text-muted)" }}
                  >
                    {t.source} &middot;{" "}
                    {new Date(t.detected_at).toLocaleString("ko-KR")}
                  </p>
                </div>
                <span
                  className="text-[9px] font-semibold tracking-wider uppercase shrink-0 mt-0.5 px-1.5 py-0.5"
                  style={{
                    color,
                    background: `color-mix(in srgb, ${color} 12%, transparent)`,
                  }}
                >
                  {t.severity.toUpperCase()}
                </span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
