import { NavLink, useLocation } from "react-router-dom";
import { useCallback } from "react";
import { useApi } from "../../hooks/useApi";
import { getHealth } from "../../api/endpoints";
import { useDomain } from "../../contexts/DomainContext";
import {
  LayoutDashboard,
  Server,
  Shield,
  Settings,
  FileText,
  ShieldCheck,
  BookOpen,
  Globe,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

interface NavItemDef {
  to: string;
  label: string;
  icon: LucideIcon;
}

const NAV_ITEMS: NavItemDef[] = [
  { to: "/", label: "DASHBOARD", icon: LayoutDashboard },
  { to: "/domains", label: "DOMAINS", icon: Globe },
  { to: "/assets", label: "ASSET MANAGEMENT", icon: Server },
  { to: "/threats", label: "THREAT DETECTION", icon: Shield },
  { to: "/reports", label: "REPORTS", icon: FileText },
  { to: "/operations", label: "OPERATIONS", icon: Settings },
];

const BOTTOM_ITEMS: NavItemDef[] = [
  { to: "/docs", label: "DOCUMENTATION", icon: BookOpen },
];

function SidebarNavItem({ item }: { item: NavItemDef }) {
  const location = useLocation();
  const isActive =
    item.to === "/"
      ? location.pathname === "/"
      : location.pathname.startsWith(item.to);
  const Icon = item.icon;

  return (
    <NavLink
      to={item.to}
      className={`group relative flex items-center gap-3 px-4 py-2.5 text-xs tracking-wider
        transition-all duration-[var(--transition-fast)]
        ${
          isActive
            ? "text-[var(--color-primary)] bg-[var(--color-primary-glow)]"
            : "text-[var(--color-text-dim)] hover:text-[var(--color-text)] hover:bg-[var(--color-surface-hover)]"
        }`}
    >
      {/* Cyan active indicator bar */}
      {isActive && (
        <div
          className="absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-5"
          style={{ background: "var(--color-primary)" }}
        />
      )}
      <Icon
        size={16}
        strokeWidth={1.5}
        className={`transition-colors duration-[var(--transition-fast)] ${
          isActive
            ? "text-[var(--color-primary)]"
            : "text-[var(--color-text-muted)] group-hover:text-[var(--color-text-dim)]"
        }`}
      />
      <span className="font-medium" style={{ fontFamily: "'Inter', sans-serif" }}>
        {item.label}
      </span>
    </NavLink>
  );
}

export default function Sidebar() {
  const fetcher = useCallback(() => getHealth(), []);
  const { data: health } = useApi(fetcher);
  const isHealthy = health?.status === "healthy";
  const { domains, activeDomain, setActiveDomain } = useDomain();

  return (
    <aside
      className="w-60 flex-shrink-0 flex flex-col border-r border-[var(--color-border)]"
      style={{ background: "var(--color-bg)" }}
    >
      {/* Title Block */}
      <div className="px-5 py-5 border-b border-[var(--color-border)]">
        <div className="flex items-center gap-2.5">
          <ShieldCheck
            size={24}
            className="text-[var(--color-primary)]"
            strokeWidth={2}
          />
          <div>
            <div
              className="text-base font-bold tracking-widest text-[var(--color-text)]"
              style={{ fontFamily: "'Space Grotesk', sans-serif" }}
            >
              OSINT_OVERWATCH
            </div>
            <div
              className="text-[9px] tracking-wider uppercase text-[var(--color-text-muted)]"
              style={{ fontFamily: "'Inter', sans-serif" }}
            >
              SYSTEM CORE /{" "}
              <span
                className={
                  isHealthy
                    ? "text-[var(--color-primary)]"
                    : "text-[var(--color-critical)]"
                }
              >
                {isHealthy ? "ALL SYSTEMS OPERATIONAL" : "CHECKING STATUS..."}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Domain Selector */}
      {domains.length > 0 && (
        <div className="px-4 py-2 border-b border-[var(--color-border)]">
          <select
            value={activeDomain?.id || ""}
            onChange={(e) => {
              const d = domains.find((dom) => dom.id === Number(e.target.value));
              if (d) setActiveDomain(d);
            }}
            className="w-full text-xs px-2 py-1.5 bg-[var(--color-surface)] border border-[var(--color-border)] text-[var(--color-text)]"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {domains.map((d) => (
              <option key={d.id} value={d.id}>{d.display_name || d.name}</option>
            ))}
          </select>
        </div>
      )}

      {/* Section label */}
      <div className="px-5 pt-5 pb-2">
        <span
          className="text-[9px] tracking-[0.2em] uppercase text-[var(--color-text-muted)]"
          style={{ fontFamily: "'Inter', sans-serif" }}
        >
          MAIN NAVIGATION
        </span>
      </div>

      {/* Primary Navigation */}
      <nav className="flex-1 flex flex-col">
        <div className="flex flex-col">
          {NAV_ITEMS.map((item) => (
            <SidebarNavItem key={item.to} item={item} />
          ))}
        </div>

        {/* Spacer */}
        <div className="flex-1" />

        {/* Bottom Navigation */}
        <div className="border-t border-[var(--color-border)]">
          {BOTTOM_ITEMS.map((item) => (
            <SidebarNavItem key={item.to} item={item} />
          ))}
        </div>
      </nav>

      {/* Creator Credit */}
      <div className="border-t border-[var(--color-border)] px-5 py-4">
        <div className="text-[9px] text-[var(--color-text-muted)] space-y-0.5" style={{ fontFamily: "'Inter', sans-serif" }}>
          <div>OSINT Overwatch</div>
          <div>Multi-domain Security Monitor</div>
        </div>

        {/* System status */}
        <div className="flex items-center gap-2 text-[10px] tracking-wider uppercase mt-3 pt-3 border-t border-[var(--color-border)]">
          <div
            className="w-1.5 h-1.5"
            style={{
              background: isHealthy
                ? "var(--color-primary)"
                : "var(--color-critical)",
              boxShadow: isHealthy
                ? "0 0 6px var(--color-primary)"
                : "0 0 6px var(--color-critical)",
              animation: isHealthy ? "pulse-glow 2s ease-in-out infinite" : undefined,
            }}
          />
          <span
            className="text-[var(--color-text-muted)]"
            style={{ fontFamily: "'Inter', sans-serif" }}
          >
            {isHealthy ? "SYSTEM ONLINE" : "CONNECTING..."}
          </span>
        </div>
      </div>
    </aside>
  );
}
