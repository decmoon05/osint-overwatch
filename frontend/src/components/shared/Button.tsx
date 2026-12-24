import { Loader2 } from "lucide-react";
import type { ReactNode, ButtonHTMLAttributes } from "react";

type Variant = "primary" | "secondary" | "danger" | "ghost";
type Size = "sm" | "md" | "lg";

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
  icon?: ReactNode;
  children: ReactNode;
}

const VARIANT_CLASSES: Record<Variant, string> = {
  primary: "btn-primary-gradient",
  secondary:
    "bg-transparent text-[var(--color-text)] ghost-border hover:bg-[var(--color-surface-hover)] hover:border-[var(--color-text-muted)]",
  danger:
    "bg-[var(--color-critical)] text-white hover:brightness-110 border-transparent",
  ghost:
    "bg-transparent text-[var(--color-text-dim)] border-transparent hover:text-[var(--color-text)] hover:bg-[var(--color-surface-hover)]",
};

const SIZE_CLASSES: Record<Size, string> = {
  sm: "px-3 py-1.5 text-xs gap-1.5",
  md: "px-4 py-2 text-sm gap-2",
  lg: "px-5 py-2.5 text-base gap-2",
};

export default function Button({
  variant = "secondary",
  size = "md",
  loading = false,
  icon,
  children,
  disabled,
  className = "",
  ...rest
}: Props) {
  return (
    <button
      className={`
        inline-flex items-center justify-center font-semibold
        border transition-all duration-[var(--transition-fast)]
        focus-visible:ring-2 focus-visible:ring-[var(--color-primary)]/30 focus-visible:outline-none
        disabled:opacity-40 disabled:cursor-not-allowed
        tracking-wide uppercase
        ${VARIANT_CLASSES[variant]}
        ${SIZE_CLASSES[size]}
        ${className}
      `}
      style={{
        borderRadius: 0,
        fontFamily: "var(--font-display)",
        letterSpacing: "0.05em",
      }}
      disabled={disabled || loading}
      {...rest}
    >
      {loading ? (
        <Loader2 size={size === "sm" ? 14 : 16} style={{ animation: "spin 1s linear infinite" }} />
      ) : (
        icon
      )}
      {children}
    </button>
  );
}
