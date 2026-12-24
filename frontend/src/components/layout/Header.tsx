import { useCallback } from "react";
import { useApi } from "../../hooks/useApi";
import { getHealth } from "../../api/endpoints";
import { ShieldCheck } from "lucide-react";

export default function Header() {
  const fetcher = useCallback(() => getHealth(), []);
  const { data: health } = useApi(fetcher);

  const isHealthy = health?.status === "healthy";

  return (
    <header
      className="flex items-center justify-between px-6 py-4 border-b border-[var(--color-border)]"
      style={{ background: "var(--color-surface)" }}
    >
      <div className="flex items-center gap-3">
        <ShieldCheck
          size={22}
          className="text-[var(--color-primary)]"
          strokeWidth={2}
        />
        <div
          className="text-lg font-bold tracking-widest text-[var(--color-text)]"
          style={{ fontFamily: "'Space Grotesk', sans-serif" }}
        >
          OSINT_OVERWATCH
        </div>
        <span
          className="text-[10px] tracking-wider uppercase text-[var(--color-text-muted)]"
          style={{ fontFamily: "'Inter', sans-serif" }}
        >
          SYSTEM CORE
        </span>
      </div>
      <div className="flex items-center gap-2 text-xs tracking-wider">
        <div
          className="w-1.5 h-1.5"
          style={{
            background: isHealthy
              ? "var(--color-primary)"
              : "var(--color-critical)",
            boxShadow: isHealthy
              ? "0 0 6px var(--color-primary)"
              : "0 0 6px var(--color-critical)",
          }}
        />
        <span
          className="text-[var(--color-text-muted)] uppercase"
          style={{ fontFamily: "'Inter', sans-serif" }}
        >
          {isHealthy ? "ALL SYSTEMS OPERATIONAL" : "CHECKING STATUS..."}
        </span>
      </div>
    </header>
  );
}
