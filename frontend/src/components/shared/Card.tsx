import type { ReactNode } from "react";

interface Props {
  title?: string;
  icon?: ReactNode;
  children: ReactNode;
  className?: string;
  hoverable?: boolean;
}

export default function Card({
  title,
  icon,
  children,
  className = "",
  hoverable = false,
}: Props) {
  return (
    <div
      className={`
        bg-[var(--color-surface)] p-6
        border border-[var(--color-border)]
        transition-all duration-[250ms]
        ${hoverable
          ? "hover:border-[var(--color-text-muted)] hover:bg-[var(--color-surface-hover)] cursor-pointer"
          : ""
        }
        ${className}
      `}
      style={{ borderRadius: 0, boxShadow: "var(--shadow-sm)" }}
    >
      {title && (
        <div className="flex items-center gap-2 mb-4">
          {icon && (
            <span className="text-[var(--color-text-dim)]">{icon}</span>
          )}
          <h3
            className="text-xs font-semibold tracking-widest uppercase text-[var(--color-text-dim)]"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {title}
          </h3>
        </div>
      )}
      {children}
    </div>
  );
}
