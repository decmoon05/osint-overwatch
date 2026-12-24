import { AlertTriangle, AlertCircle, Info, CheckCircle } from "lucide-react";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-high)",
  medium: "var(--color-medium)",
  low: "var(--color-low)",
};

const SEVERITY_OPACITY: Record<string, number> = {
  critical: 25,
  high: 20,
  medium: 15,
  low: 10,
};

const SEVERITY_ICONS: Record<string, typeof AlertTriangle> = {
  critical: AlertTriangle,
  high: AlertCircle,
  medium: Info,
  low: CheckCircle,
};

const STATUS_COLORS: Record<string, string> = {
  identified: "var(--color-text-dim)",
  pending: "var(--color-medium)",
  analyzed: "var(--color-low)",
  verified: "var(--color-low)",
  stale: "var(--color-critical)",
  confirmed: "var(--color-low)",
  unconfirmed: "var(--color-text-dim)",
};

interface Props {
  label: string;
  variant?: "severity" | "status";
  showIcon?: boolean;
  size?: "sm" | "md";
}

export default function Badge({
  label,
  variant = "severity",
  showIcon = false,
  size = "sm",
}: Props) {
  const key = label.toLowerCase();
  const colorMap = variant === "severity" ? SEVERITY_COLORS : STATUS_COLORS;
  const color = colorMap[key] ?? "var(--color-text-dim)";
  const opacity = variant === "severity" ? (SEVERITY_OPACITY[key] ?? 15) : 15;
  const Icon = variant === "severity" ? SEVERITY_ICONS[key] : undefined;

  const sizeClasses =
    size === "md" ? "px-3 py-1 text-sm" : "px-2 py-0.5 text-xs";

  return (
    <span
      className={`
        ${sizeClasses} font-medium whitespace-nowrap
        inline-flex items-center gap-1 uppercase tracking-wider
      `}
      style={{
        color,
        background: `color-mix(in srgb, ${color} ${opacity}%, transparent)`,
        border: `1px solid color-mix(in srgb, ${color} 30%, transparent)`,
        borderRadius: 0,
        fontFamily: "var(--font-display)",
        letterSpacing: "0.05em",
      }}
    >
      {showIcon && Icon && <Icon size={size === "md" ? 14 : 12} />}
      {label.toUpperCase()}
    </span>
  );
}
