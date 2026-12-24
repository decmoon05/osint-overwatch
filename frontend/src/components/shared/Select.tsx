import { ChevronDown } from "lucide-react";
import type { SelectHTMLAttributes } from "react";

interface Props extends SelectHTMLAttributes<HTMLSelectElement> {
  className?: string;
}

export default function Select({ className = "", children, ...rest }: Props) {
  return (
    <div className="relative inline-block">
      <select
        className={`
          appearance-none
          bg-[var(--color-bg)] border border-[var(--color-border)]
          px-3 py-2 pr-8 text-sm text-[var(--color-text)]
          tracking-wide uppercase
          transition-all duration-[var(--transition-fast)]
          focus:ring-1 focus:ring-[var(--color-primary)]/30 focus:border-[var(--color-primary)] outline-none
          hover:border-[var(--color-text-muted)]
          ${className}
        `}
        style={{
          borderRadius: 0,
          fontFamily: "var(--font-display)",
          fontSize: "0.75rem",
          letterSpacing: "0.05em",
        }}
        {...rest}
      >
        {children}
      </select>
      <ChevronDown
        size={14}
        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--color-text-dim)] pointer-events-none"
      />
    </div>
  );
}
