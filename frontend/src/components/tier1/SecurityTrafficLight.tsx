import { ShieldCheck, ShieldAlert, ShieldX, AlertTriangle } from "lucide-react";
import type { LucideIcon } from "lucide-react";

interface Props {
  light: string; // "green" | "yellow" | "orange" | "red"
}

interface StatusConfig {
  label: string;
  color: string;
  bgColor: string;
  icon: LucideIcon;
}

const STATUS_MAP: Record<string, StatusConfig> = {
  green: {
    label: "OPERATIONAL",
    color: "var(--color-low)",
    bgColor: "var(--color-low-bg)",
    icon: ShieldCheck,
  },
  yellow: {
    label: "ADVISORY",
    color: "var(--color-medium)",
    bgColor: "var(--color-medium-bg)",
    icon: AlertTriangle,
  },
  orange: {
    label: "ELEVATED",
    color: "var(--color-high)",
    bgColor: "var(--color-high-bg)",
    icon: ShieldAlert,
  },
  red: {
    label: "CRITICAL",
    color: "var(--color-critical)",
    bgColor: "var(--color-critical-bg)",
    icon: ShieldX,
  },
};

export default function SecurityTrafficLight({ light }: Props) {
  const config = STATUS_MAP[light] ?? STATUS_MAP.green;
  const Icon = config.icon;

  return (
    <div
      className="inline-flex items-center gap-2 px-4 py-2"
      style={{
        background: config.bgColor,
        border: `1px solid color-mix(in srgb, ${config.color} 25%, transparent)`,
      }}
    >
      {/* Pulsing dot */}
      <span
        className="w-2 h-2 inline-block"
        style={{
          background: config.color,
          boxShadow: `0 0 6px ${config.color}`,
          animation: light === "red" ? "pulse-glow 1.5s ease-in-out infinite" : "none",
        }}
      />
      <Icon size={14} style={{ color: config.color }} />
      <span
        className="text-xs font-semibold tracking-widest uppercase"
        style={{ color: config.color, fontFamily: "var(--font-display)" }}
      >
        {config.label}
      </span>
    </div>
  );
}
