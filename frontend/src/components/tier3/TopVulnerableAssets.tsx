import { useCallback } from "react";
import { useApi } from "../../hooks/useApi";
import { getTopVulnerableAssets } from "../../api/endpoints";
import { Target } from "lucide-react";
import Skeleton from "../shared/Skeleton";

function scoreColor(score: number): string {
  if (score < 40) return "var(--color-critical)";
  if (score < 65) return "var(--color-high)";
  if (score < 85) return "var(--color-medium)";
  return "var(--color-low)";
}

function scoreSeverity(score: number): string {
  if (score < 40) return "CRITICAL";
  if (score < 65) return "HIGH";
  if (score < 85) return "MEDIUM";
  return "LOW";
}

export default function TopVulnerableAssets() {
  const fetcher = useCallback(() => getTopVulnerableAssets(5), []);
  const { data: assets, loading } = useApi(fetcher);

  return (
    <div
      className="p-5 ghost-border"
      style={{ background: "var(--color-surface)" }}
    >
      {/* Panel header */}
      <div className="flex items-center gap-2 mb-4">
        <Target size={14} style={{ color: "var(--color-primary)", opacity: 0.7 }} />
        <h3
          className="text-xs font-semibold tracking-widest uppercase"
          style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
        >
          CRITICAL ASSET RISK MATRIX
        </h3>
      </div>

      {loading ? (
        <div className="flex flex-col gap-2">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} height="40px" />
          ))}
        </div>
      ) : !assets || assets.length === 0 ? (
        <div className="flex items-center justify-center py-8">
          <span className="metric-label">NO ASSETS AT RISK</span>
        </div>
      ) : (
        <table className="table-sentinel w-full">
          <thead>
            <tr>
              <th className="text-left">RANK</th>
              <th className="text-left">ASSET</th>
              <th className="text-right">THREATS</th>
              <th className="text-right">SCORE</th>
              <th className="text-right">RISK LEVEL</th>
            </tr>
          </thead>
          <tbody>
            {assets.map((a) => {
              const color = scoreColor(a.score);
              const severity = scoreSeverity(a.score);
              return (
                <tr key={a.rank}>
                  <td style={{ color: "var(--color-text-muted)", width: "3rem" }}>
                    <span className="metric-value text-sm" style={{ color: "var(--color-text-dim)" }}>
                      {String(a.rank).padStart(2, "0")}
                    </span>
                  </td>
                  <td>
                    <span
                      className="font-mono text-xs"
                      style={{ color: "var(--color-text)" }}
                    >
                      {a.asset}
                    </span>
                  </td>
                  <td className="text-right">
                    <span className="metric-value text-sm" style={{ color: "var(--color-text-dim)" }}>
                      {a.threats}
                    </span>
                  </td>
                  <td className="text-right" style={{ width: "6rem" }}>
                    <div className="flex flex-col items-end gap-1">
                      <span className="metric-value text-sm" style={{ color }}>
                        {a.score}
                      </span>
                      <div
                        className="w-full h-1 overflow-hidden"
                        style={{ background: "var(--color-bg)" }}
                      >
                        <div
                          className="h-full transition-all"
                          style={{
                            width: `${a.score}%`,
                            backgroundColor: color,
                            transitionDuration: "500ms",
                          }}
                        />
                      </div>
                    </div>
                  </td>
                  <td className="text-right">
                    <span
                      className="text-[9px] font-semibold tracking-wider px-2 py-0.5 inline-block"
                      style={{
                        color,
                        background: `color-mix(in srgb, ${color} 12%, transparent)`,
                      }}
                    >
                      {severity}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}
