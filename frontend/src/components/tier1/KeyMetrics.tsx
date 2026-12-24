import { Server, ShieldAlert, Globe } from "lucide-react";
import type { LucideIcon } from "lucide-react";

interface Props {
  totalAssets: number;
  unresolvedThreats: number;
  newSubdomains24h: number;
  threatsBySeverity: Record<string, number>;
}

interface Metric {
  label: string;
  value: number;
  color: string;
  icon: LucideIcon;
}

export default function KeyMetrics({
  totalAssets,
  unresolvedThreats,
  newSubdomains24h,
  threatsBySeverity,
}: Props) {
  const mainMetrics: Metric[] = [
    { label: "TOTAL ASSETS INDEXED", value: totalAssets, color: "var(--color-primary)", icon: Server },
    { label: "UNRESOLVED THREATS", value: unresolvedThreats, color: "var(--color-critical)", icon: ShieldAlert },
    { label: "NEW SUBDOMAINS 24H", value: newSubdomains24h, color: "var(--color-medium)", icon: Globe },
  ];

  const severityCounts = [
    { label: "CRITICAL", value: threatsBySeverity.critical ?? 0, color: "var(--color-critical)" },
    { label: "HIGH", value: threatsBySeverity.high ?? 0, color: "var(--color-high)" },
    { label: "MEDIUM", value: threatsBySeverity.medium ?? 0, color: "var(--color-medium)" },
  ];

  return (
    <>
      {/* 3 primary metric cards (rendered as fragment children in grid) */}
      {mainMetrics.map((m) => {
        const Icon = m.icon;
        return (
          <div
            key={m.label}
            className="p-5 flex flex-col justify-between ghost-border"
            style={{ background: "var(--color-surface)" }}
          >
            <div className="flex items-center gap-2 mb-3">
              <Icon size={14} style={{ color: m.color, opacity: 0.7 }} />
              <span className="metric-label">{m.label}</span>
            </div>
            <span className="metric-value text-3xl" style={{ color: m.color }}>
              {m.value}
            </span>
          </div>
        );
      })}

      {/* Severity breakdown — spans full width as a sub-row */}
      <div
        className="col-span-4 flex gap-4"
      >
        {severityCounts.map((s) => (
          <div
            key={s.label}
            className="flex-1 p-3 flex items-center gap-3 ghost-border"
            style={{ background: "var(--color-surface)" }}
          >
            <span
              className="w-2 h-full min-h-[1.5rem]"
              style={{ background: s.color, opacity: 0.6 }}
            />
            <div className="flex flex-col">
              <span className="metric-value text-xl" style={{ color: s.color }}>
                {s.value}
              </span>
              <span className="metric-label">{s.label} THREATS</span>
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
