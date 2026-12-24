import { useLocation, useNavigate } from "react-router-dom";
import { useState, useEffect, useCallback, useRef } from "react";
import {
  Search,
  Bell,
  Settings,
  User,
  RefreshCw,
  AlertTriangle,
  Shield,
  Database,
  Server,
  Clock,
  ExternalLink,
  CheckCircle,
  XCircle,
  Globe,
  Loader2,
  Moon,
  Languages,
  Play,
  Calculator,
  Lock,
  Unlock,
  Eye,
  EyeOff,
} from "lucide-react";
import { useApi } from "../../hooks/useApi";
import { listThreats, getHealth, searchAll, getDashboardSummary } from "../../api/endpoints";
import apiClient from "../../api/client";
import type { Threat, HealthResponse, SearchResponse, DashboardSummary } from "../../api/types";
import { useAccessMode } from "../../hooks/useAccessMode";

const PAGE_LABELS: Record<string, string> = {
  "/": "DASHBOARD",
  "/assets": "ASSET MANAGEMENT",
  "/threats": "THREAT DETECTION",
  "/operations": "OPERATIONS",
  "/reports": "REPORTS",
};

type DropdownType = "notifications" | "settings" | "profile" | "admin" | null;

/* ─── Severity helpers ─── */
const severityColor: Record<string, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-high)",
  medium: "var(--color-medium)",
  low: "var(--color-low)",
};

function timeAgo(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return "방금";
  if (m < 60) return `${m}분 전`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}시간 전`;
  return `${Math.floor(h / 24)}일 전`;
}

/* ═══════════════════════════════════════════
   Notification Dropdown
   ═══════════════════════════════════════════ */
function NotificationDropdown({ threats }: { threats: Threat[] }) {
  const navigate = useNavigate();
  return (
    <div
      className="absolute right-0 top-full mt-2 w-80 glass border border-[var(--color-border)] z-50"
      style={{ boxShadow: "var(--shadow-lg)" }}
    >
      <div className="px-4 py-3 border-b border-[var(--color-border)] flex items-center justify-between">
        <span
          className="text-[10px] uppercase tracking-widest text-[var(--color-text-dim)] font-semibold"
          style={{ fontFamily: "var(--font-display)" }}
        >
          RECENT ALERTS
        </span>
        <span className="text-[9px] text-[var(--color-text-muted)]">
          {threats.length}건
        </span>
      </div>
      <div className="max-h-72 overflow-y-auto">
        {threats.length === 0 ? (
          <div className="px-4 py-6 text-center text-[var(--color-text-muted)] text-xs">
            <Shield size={20} className="mx-auto mb-2 opacity-40" />
            NO ALERTS
          </div>
        ) : (
          threats.map((t) => (
            <button
              key={t.id}
              onClick={() => navigate("/threats")}
              className="w-full text-left px-4 py-2.5 hover:bg-[var(--color-surface-hover)] transition-colors border-b border-[var(--color-border)] last:border-b-0"
            >
              <div className="flex items-start gap-2.5">
                <div
                  className="w-1.5 h-1.5 mt-1.5 flex-shrink-0"
                  style={{
                    background: severityColor[t.severity] ?? "var(--color-text-muted)",
                    boxShadow: `0 0 4px ${severityColor[t.severity] ?? "transparent"}`,
                  }}
                />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className="text-[9px] uppercase tracking-wider font-semibold"
                      style={{
                        color: severityColor[t.severity],
                        fontFamily: "var(--font-display)",
                      }}
                    >
                      {t.severity}
                    </span>
                    <span className="text-[9px] text-[var(--color-text-muted)]">
                      {timeAgo(t.detected_at)}
                    </span>
                  </div>
                  <p className="text-[11px] text-[var(--color-text)] truncate mt-0.5">
                    {t.title}
                  </p>
                  <span className="text-[9px] text-[var(--color-text-muted)]">
                    {t.source}
                  </span>
                </div>
              </div>
            </button>
          ))
        )}
      </div>
      <button
        onClick={() => navigate("/threats")}
        className="w-full px-4 py-2.5 text-[10px] text-[var(--color-primary)] uppercase tracking-wider hover:bg-[var(--color-surface-hover)] transition-colors border-t border-[var(--color-border)] text-center"
        style={{ fontFamily: "var(--font-display)" }}
      >
        VIEW ALL THREATS <ExternalLink size={10} className="inline ml-1" />
      </button>
    </div>
  );
}

/* ═══════════════════════════════════════════
   Settings Dropdown
   ═══════════════════════════════════════════ */
function SettingsDropdown({
  health,
  dashboard,
}: {
  health: HealthResponse | null;
  dashboard: DashboardSummary | null;
}) {
  const navigate = useNavigate();
  const [recalculating, setRecalculating] = useState(false);

  const handleRecalculate = async () => {
    setRecalculating(true);
    try {
      await apiClient.post("/dashboard/recalculate");
    } finally {
      setRecalculating(false);
    }
  };

  const scoreColor =
    (dashboard?.overall_score ?? 0) < 40
      ? "var(--color-critical)"
      : (dashboard?.overall_score ?? 0) < 65
        ? "var(--color-high)"
        : (dashboard?.overall_score ?? 0) < 85
          ? "var(--color-medium)"
          : "var(--color-low)";

  return (
    <div
      className="absolute right-0 top-full mt-2 w-80 glass border border-[var(--color-border)] z-50"
      style={{ boxShadow: "var(--shadow-lg)" }}
    >
      {/* Header */}
      <div className="px-4 py-3 border-b border-[var(--color-border)]">
        <span
          className="text-[10px] uppercase tracking-widest text-[var(--color-text-dim)] font-semibold"
          style={{ fontFamily: "var(--font-display)" }}
        >
          SETTINGS
        </span>
      </div>

      {/* System Info */}
      <div className="px-4 py-3 space-y-2 border-b border-[var(--color-border)]">
        <div className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] mb-2" style={{ fontFamily: "var(--font-display)" }}>
          SYSTEM INFO
        </div>
        <StatusRow
          label="BACKEND"
          ok={health?.status === "healthy"}
          icon={<CheckCircle size={12} />}
        />
        <StatusRow
          label="DATABASE"
          ok={health?.database === "ok"}
          icon={<Database size={12} />}
        />
        <StatusRow
          label="REDIS"
          ok={health?.redis === "ok"}
          icon={<Server size={12} />}
        />
        {dashboard && (
          <div className="flex items-center justify-between text-[10px] pt-1">
            <div className="flex items-center gap-2 text-[var(--color-text-dim)]">
              <Shield size={12} />
              <span className="uppercase tracking-wider">SCORE</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span
                className="font-bold tracking-wider"
                style={{ color: scoreColor, fontFamily: "var(--font-display)" }}
              >
                {dashboard.overall_score}
              </span>
              <span
                className="text-[9px] uppercase tracking-wider px-1 py-px"
                style={{
                  color: scoreColor,
                  border: `1px solid ${scoreColor}`,
                  fontFamily: "var(--font-display)",
                }}
              >
                {dashboard.grade}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Display Settings */}
      <div className="px-4 py-3 space-y-2.5 border-b border-[var(--color-border)]">
        <div className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] mb-2" style={{ fontFamily: "var(--font-display)" }}>
          DISPLAY
        </div>
        <div className="flex items-center justify-between text-[10px]">
          <div className="flex items-center gap-2 text-[var(--color-text-dim)]">
            <Moon size={12} />
            <span className="uppercase tracking-wider">DARK MODE</span>
          </div>
          <div
            className="w-8 h-4 flex items-center px-0.5"
            style={{ background: "var(--color-primary)", border: "1px solid var(--color-primary)" }}
            title="Dark mode active"
          >
            <div
              className="w-3 h-3 ml-auto"
              style={{ background: "var(--color-bg)" }}
            />
          </div>
        </div>
        <div className="flex items-center justify-between text-[10px]">
          <div className="flex items-center gap-2 text-[var(--color-text-dim)]">
            <Languages size={12} />
            <span className="uppercase tracking-wider">LANGUAGE</span>
          </div>
          <span
            className="text-[9px] uppercase tracking-wider text-[var(--color-primary)]"
            style={{ fontFamily: "var(--font-display)" }}
          >
            한국어
          </span>
        </div>
      </div>

      {/* Quick Links */}
      <div className="px-4 py-3 space-y-2 border-b border-[var(--color-border)]">
        <div className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] mb-2" style={{ fontFamily: "var(--font-display)" }}>
          QUICK ACTIONS
        </div>
        <button
          onClick={handleRecalculate}
          disabled={recalculating}
          className="w-full flex items-center gap-2 px-3 py-2 text-[10px] uppercase tracking-wider text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-colors text-left"
          style={{ border: "1px solid var(--color-border)", fontFamily: "var(--font-display)" }}
        >
          {recalculating ? (
            <Loader2 size={12} className="animate-spin" />
          ) : (
            <Calculator size={12} />
          )}
          {recalculating ? "RECALCULATING..." : "RECALCULATE SCORES"}
        </button>
        <button
          onClick={() => navigate("/operations")}
          className="w-full flex items-center gap-2 px-3 py-2 text-[10px] uppercase tracking-wider text-[var(--color-text-dim)] hover:text-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-colors text-left"
          style={{ border: "1px solid var(--color-border)", fontFamily: "var(--font-display)" }}
        >
          <Play size={12} />
          RUN ALL COLLECTORS
        </button>
      </div>

      {/* Version */}
      <div className="px-4 py-2.5 flex items-center justify-between">
        <span className="text-[9px] text-[var(--color-text-muted)] uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>
          OSINT_OVERWATCH v1.0.0
        </span>
        <span className="text-[9px] text-[var(--color-text-muted)] uppercase tracking-wider">
          Security Monitor
        </span>
      </div>
    </div>
  );
}

function StatusRow({
  label,
  ok,
  icon,
}: {
  label: string;
  ok: boolean;
  icon: React.ReactNode;
}) {
  return (
    <div className="flex items-center justify-between text-[10px]">
      <div className="flex items-center gap-2 text-[var(--color-text-dim)]">
        {icon}
        <span className="uppercase tracking-wider">{label}</span>
      </div>
      <div className="flex items-center gap-1.5">
        {ok ? (
          <CheckCircle size={11} className="text-[var(--color-success)]" />
        ) : (
          <XCircle size={11} className="text-[var(--color-critical)]" />
        )}
        <span
          className="uppercase tracking-wider"
          style={{ color: ok ? "var(--color-success)" : "var(--color-critical)" }}
        >
          {ok ? "OK" : "DOWN"}
        </span>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════
   Profile Dropdown
   ═══════════════════════════════════════════ */
function ProfileDropdown({ uptime }: { uptime: string }) {
  return (
    <div
      className="absolute right-0 top-full mt-2 w-64 glass border border-[var(--color-border)] z-50"
      style={{ boxShadow: "var(--shadow-lg)" }}
    >
      <div className="px-4 py-3 border-b border-[var(--color-border)]">
        <span
          className="text-[10px] uppercase tracking-widest text-[var(--color-text-dim)] font-semibold"
          style={{ fontFamily: "var(--font-display)" }}
        >
          PROFILE
        </span>
      </div>

      <div className="px-4 py-3 space-y-3">
        {/* Project */}
        <div>
          <div className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] mb-1">
            PROJECT
          </div>
          <div
            className="text-sm font-bold text-[var(--color-text)] tracking-wider"
            style={{ fontFamily: "var(--font-display)" }}
          >
            OSINT_OVERWATCH
          </div>
          <div className="text-[10px] text-[var(--color-text-muted)]">v1.0 · OSINT Security Monitor</div>
        </div>

        {/* Organization */}
        <div className="border-t border-[var(--color-border)] pt-3">
          <div className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] mb-1">
            PLATFORM
          </div>
          <div className="flex items-center gap-2">
            <Shield size={16} className="text-[var(--color-primary)]" />
            <div>
              <div className="text-[11px] font-semibold text-[var(--color-text)]">OSINT Overwatch</div>
              <div className="text-[9px] text-[var(--color-text-muted)]">Multi-domain Security Monitor</div>
            </div>
          </div>
        </div>

        {/* Creator */}
        <div className="border-t border-[var(--color-border)] pt-3">
          <div className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] mb-1">
            DEVELOPER
          </div>
          <div className="text-[11px] text-[var(--color-text)]">김영석</div>
          <div className="text-[9px] text-[var(--color-text-muted)]">
            충남대학교 컴퓨터융합학부
          </div>
        </div>

        {/* Uptime */}
        <div className="border-t border-[var(--color-border)] pt-3 flex items-center gap-2 text-[10px] text-[var(--color-text-muted)]">
          <Clock size={11} />
          <span className="uppercase tracking-wider">UPTIME: {uptime}</span>
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════
   Search Results Dropdown
   ═══════════════════════════════════════════ */
function SearchDropdown({
  results,
  loading,
  query: _query,
  onClose,
}: {
  results: SearchResponse | null;
  loading: boolean;
  query: string;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const hasThreats = (results?.threats.length ?? 0) > 0;
  const hasAssets = (results?.assets.length ?? 0) > 0;
  const hasResults = hasThreats || hasAssets;

  return (
    <div
      className="absolute left-0 top-full mt-1 w-full border border-[var(--color-border)] z-50"
      style={{
        background: "var(--color-surface-elevated, var(--color-surface))",
        boxShadow: "var(--shadow-lg)",
        minWidth: 320,
      }}
    >
      {loading ? (
        <div className="px-4 py-6 flex items-center justify-center gap-2 text-[var(--color-text-muted)]">
          <Loader2 size={14} className="animate-spin" />
          <span className="text-[10px] uppercase tracking-widest" style={{ fontFamily: "var(--font-display)" }}>
            SEARCHING...
          </span>
        </div>
      ) : !hasResults ? (
        <div className="px-4 py-6 text-center">
          <Search size={18} className="mx-auto mb-2 text-[var(--color-text-muted)] opacity-40" />
          <span className="text-[10px] uppercase tracking-widest text-[var(--color-text-muted)]" style={{ fontFamily: "var(--font-display)" }}>
            NO RESULTS
          </span>
        </div>
      ) : (
        <div className="max-h-80 overflow-y-auto">
          {/* Threats section */}
          {hasThreats && (
            <>
              <div className="px-3 py-2 border-b border-[var(--color-border)]">
                <span
                  className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] font-semibold"
                  style={{ fontFamily: "var(--font-display)" }}
                >
                  THREATS
                </span>
              </div>
              {results!.threats.map((t) => (
                <button
                  key={`threat-${t.id}`}
                  onClick={() => { navigate("/threats"); onClose(); }}
                  className="w-full text-left px-3 py-2 hover:bg-[var(--color-surface-hover)] transition-colors border-b border-[var(--color-border)] last:border-b-0"
                >
                  <div className="flex items-center gap-2">
                    <AlertTriangle size={12} className="flex-shrink-0 text-[var(--color-text-muted)]" />
                    <div className="flex-1 min-w-0">
                      <p className="text-[11px] text-[var(--color-text)] truncate">{t.title}</p>
                      <div className="flex items-center gap-2 mt-0.5">
                        <span
                          className="text-[8px] uppercase tracking-wider font-semibold px-1 py-px"
                          style={{
                            color: severityColor[t.severity],
                            border: `1px solid ${severityColor[t.severity]}`,
                            fontFamily: "var(--font-display)",
                          }}
                        >
                          {t.severity}
                        </span>
                        {t.cve_id && (
                          <span className="text-[9px] text-[var(--color-primary)] font-mono">{t.cve_id}</span>
                        )}
                      </div>
                    </div>
                  </div>
                </button>
              ))}
            </>
          )}

          {/* Assets section */}
          {hasAssets && (
            <>
              <div className="px-3 py-2 border-b border-[var(--color-border)]">
                <span
                  className="text-[9px] uppercase tracking-widest text-[var(--color-text-muted)] font-semibold"
                  style={{ fontFamily: "var(--font-display)" }}
                >
                  ASSETS
                </span>
              </div>
              {results!.assets.map((a) => (
                <button
                  key={`asset-${a.id}`}
                  onClick={() => { navigate("/assets"); onClose(); }}
                  className="w-full text-left px-3 py-2 hover:bg-[var(--color-surface-hover)] transition-colors border-b border-[var(--color-border)] last:border-b-0"
                >
                  <div className="flex items-center gap-2">
                    <Globe size={12} className="flex-shrink-0 text-[var(--color-text-muted)]" />
                    <div className="flex-1 min-w-0">
                      <p className="text-[11px] text-[var(--color-text)] truncate font-mono">{a.value}</p>
                      <span className="text-[9px] text-[var(--color-text-muted)] uppercase tracking-wider">
                        {a.asset_type} · {a.source}
                      </span>
                    </div>
                  </div>
                </button>
              ))}
            </>
          )}
        </div>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════
   Admin Dropdown
   ═══════════════════════════════════════════ */
function AdminDropdown({ onClose }: { onClose: () => void }) {
  const { isAdmin, unlock, lock } = useAccessMode();
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLock, setConfirmLock] = useState(false);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password.trim() || loading) return;
    setLoading(true);
    setError("");
    try {
      const result = await unlock(password);
      if (result.success) {
        onClose();
      } else {
        setError(result.message || "비밀번호가 올바르지 않습니다");
        setPassword("");
      }
    } catch {
      setError("인증 중 오류가 발생했습니다");
    } finally {
      setLoading(false);
    }
  };

  const handleLock = () => {
    if (!confirmLock) {
      setConfirmLock(true);
      return;
    }
    lock();
    onClose();
  };

  return (
    <div
      className="absolute right-0 top-full mt-2 w-64 glass border border-[var(--color-border)] z-50"
      style={{ boxShadow: "var(--shadow-lg)" }}
    >
      <div className="px-4 py-3 border-b border-[var(--color-border)]">
        <span
          className="text-[10px] uppercase tracking-widest text-[var(--color-text-dim)] font-semibold"
          style={{ fontFamily: "var(--font-display)" }}
        >
          {isAdmin ? "ADMIN MODE" : "ADMIN LOGIN"}
        </span>
      </div>

      {isAdmin ? (
        /* ── Admin: lock button ── */
        <div className="px-4 py-3 space-y-2">
          <div className="flex items-center gap-2 text-[10px] text-[var(--color-text-dim)] mb-2">
            <Unlock size={12} className="text-[var(--color-primary)]" />
            <span className="uppercase tracking-wider">인증됨</span>
          </div>
          <button
            onClick={handleLock}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 text-[10px] uppercase tracking-wider transition-colors"
            style={{
              fontFamily: "var(--font-display)",
              border: confirmLock
                ? "1px solid var(--color-critical)"
                : "1px solid var(--color-border)",
              color: confirmLock ? "var(--color-critical)" : "var(--color-text-dim)",
              background: confirmLock ? "rgba(255, 69, 58, 0.08)" : "transparent",
            }}
          >
            <Lock size={12} />
            {confirmLock ? "CONFIRM LOCK?" : "LOCK SESSION"}
          </button>
          {confirmLock && (
            <button
              onClick={() => setConfirmLock(false)}
              className="w-full text-[9px] text-[var(--color-text-muted)] uppercase tracking-wider hover:text-[var(--color-text)] transition-colors py-1"
            >
              CANCEL
            </button>
          )}
        </div>
      ) : (
        /* ── Not admin: password form ── */
        <form onSubmit={handleUnlock} className="px-4 py-3 space-y-3">
          <div className="relative">
            <input
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                setError("");
              }}
              placeholder="Password"
              autoFocus
              className="w-full px-3 py-2 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
              style={{
                background: "var(--color-bg)",
                border: "1px solid var(--color-border)",
                borderRadius: "0px",
              }}
            />
            <button
              type="button"
              onClick={() => setShowPassword((v) => !v)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors"
            >
              {showPassword ? <EyeOff size={12} /> : <Eye size={12} />}
            </button>
          </div>
          {error && (
            <p className="text-[10px]" style={{ color: "var(--color-critical)" }}>
              {error}
            </p>
          )}
          <button
            type="submit"
            disabled={loading || !password.trim()}
            className="btn-primary-gradient w-full py-2 text-[10px] uppercase tracking-widest font-semibold transition-all disabled:opacity-40"
            style={{ fontFamily: "var(--font-display)", borderRadius: "0px" }}
          >
            {loading ? "VERIFYING..." : "UNLOCK"}
          </button>
        </form>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════
   TopBar Main Component
   ═══════════════════════════════════════════ */
export default function TopBar() {
  const location = useLocation();
  const pageLabel = PAGE_LABELS[location.pathname] ?? "";
  const [time, setTime] = useState(new Date());
  const [spinning, setSpinning] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchResults, setSearchResults] = useState<SearchResponse | null>(null);
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [openDropdown, setOpenDropdown] = useState<DropdownType>(null);
  const [startTime] = useState(Date.now());
  const [uptime, setUptime] = useState("0m");
  const dropdownRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLDivElement>(null);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Clock
  useEffect(() => {
    const id = setInterval(() => {
      setTime(new Date());
      const elapsed = Math.floor((Date.now() - startTime) / 1000);
      const h = Math.floor(elapsed / 3600);
      const m = Math.floor((elapsed % 3600) / 60);
      setUptime(h > 0 ? `${h}h ${m}m` : `${m}m`);
    }, 1000);
    return () => clearInterval(id);
  }, [startTime]);

  // Close on outside click
  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setOpenDropdown(null);
      }
      if (searchRef.current && !searchRef.current.contains(e.target as Node)) {
        setSearchOpen(false);
      }
    }
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  // Search with debounce
  const executeSearch = useCallback(async (query: string) => {
    if (!query.trim()) {
      setSearchResults(null);
      setSearchOpen(false);
      return;
    }
    setSearchLoading(true);
    setSearchOpen(true);
    try {
      const data = await searchAll(query.trim());
      setSearchResults(data);
    } catch {
      setSearchResults({ threats: [], assets: [] });
    } finally {
      setSearchLoading(false);
    }
  }, []);

  const handleSearchChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const value = e.target.value;
      setSearchQuery(value);
      if (debounceRef.current) clearTimeout(debounceRef.current);
      if (!value.trim()) {
        setSearchOpen(false);
        setSearchResults(null);
        return;
      }
      debounceRef.current = setTimeout(() => executeSearch(value), 300);
    },
    [executeSearch],
  );

  const handleSearchKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (e.key === "Enter") {
        if (debounceRef.current) clearTimeout(debounceRef.current);
        executeSearch(searchQuery);
      }
      if (e.key === "Escape") {
        setSearchOpen(false);
      }
    },
    [executeSearch, searchQuery],
  );

  const closeSearch = useCallback(() => {
    setSearchOpen(false);
    setSearchQuery("");
    setSearchResults(null);
  }, []);

  // Data fetchers
  const threatFetcher = useCallback(
    () => listThreats({ size: 5, unresolved_only: true }),
    []
  );
  const healthFetcher = useCallback(() => getHealth(), []);
  const dashboardFetcher = useCallback(() => getDashboardSummary(), []);

  const { data: threatData } = useApi(threatFetcher);
  const { data: healthData } = useApi(healthFetcher);
  const { data: dashboardData } = useApi(dashboardFetcher);

  const { isAdmin } = useAccessMode();

  const threats = threatData?.items ?? [];
  const unresolvedCount = threatData?.total ?? 0;

  const handleRefresh = useCallback(() => {
    setSpinning(true);
    window.location.reload();
  }, []);

  const toggleDropdown = (type: DropdownType) => {
    setOpenDropdown((prev) => (prev === type ? null : type));
  };

  return (
    <header
      className="h-12 px-5 flex items-center justify-between border-b border-[var(--color-border)] flex-shrink-0"
      style={{ background: "var(--color-surface)" }}
    >
      {/* Left: Breadcrumb */}
      <div className="flex items-center gap-2 text-xs tracking-wider">
        <span
          className="text-[var(--color-text-muted)] uppercase"
          style={{ fontFamily: "'Inter', sans-serif" }}
        >
          OSINT_OVERWATCH
        </span>
        <span className="text-[var(--color-text-muted)]">/</span>
        <span
          className="text-[var(--color-primary)] font-medium uppercase"
          style={{ fontFamily: "'Inter', sans-serif" }}
        >
          {pageLabel}
        </span>
      </div>

      {/* Right: Search + Icons */}
      <div className="flex items-center gap-3" ref={dropdownRef}>
        {/* Search Bar */}
        <div className="relative" ref={searchRef}>
          <div
            className="flex items-center gap-2 px-3 py-1.5 border border-[var(--color-border)]"
            style={{ background: "var(--color-bg)", minWidth: 200 }}
          >
            <Search size={13} className="text-[var(--color-text-muted)]" strokeWidth={1.5} />
            <input
              type="text"
              placeholder="Search threats & assets..."
              value={searchQuery}
              onChange={handleSearchChange}
              onKeyDown={handleSearchKeyDown}
              onFocus={() => { if (searchQuery.trim() && searchResults) setSearchOpen(true); }}
              className="bg-transparent text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none w-full"
              style={{ fontFamily: "'Inter', sans-serif" }}
            />
          </div>
          {searchOpen && (
            <SearchDropdown
              results={searchResults}
              loading={searchLoading}
              query={searchQuery}
              onClose={closeSearch}
            />
          )}
        </div>

        {/* Clock */}
        <span className="text-[10px] text-[var(--color-text-muted)] font-mono tabular-nums tracking-wider">
          {time.toLocaleTimeString("ko-KR", {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
            hour12: false,
          })}
        </span>

        {/* Divider */}
        <div className="w-px h-4 bg-[var(--color-border)]" />

        {/* Bell — Notifications */}
        <div className="relative">
          <button
            onClick={() => toggleDropdown("notifications")}
            className={`p-1.5 transition-colors duration-[var(--transition-fast)] ${
              openDropdown === "notifications"
                ? "text-[var(--color-primary)]"
                : "text-[var(--color-text-muted)] hover:text-[var(--color-primary)]"
            }`}
            title="Notifications"
          >
            <Bell size={15} strokeWidth={1.5} />
            {unresolvedCount > 0 && (
              <span
                className="absolute -top-0.5 -right-0.5 min-w-[14px] h-[14px] flex items-center justify-center text-[8px] font-bold text-[var(--color-bg)]"
                style={{
                  background: "var(--color-critical)",
                  fontSize: "8px",
                  lineHeight: 1,
                  padding: "0 3px",
                }}
              >
                {unresolvedCount > 99 ? "99+" : unresolvedCount}
              </span>
            )}
          </button>
          {openDropdown === "notifications" && (
            <NotificationDropdown threats={threats} />
          )}
        </div>

        {/* Settings */}
        <div className="relative">
          <button
            onClick={() => toggleDropdown("settings")}
            className={`p-1.5 transition-colors duration-[var(--transition-fast)] ${
              openDropdown === "settings"
                ? "text-[var(--color-primary)]"
                : "text-[var(--color-text-muted)] hover:text-[var(--color-primary)]"
            }`}
            title="Settings"
          >
            <Settings size={15} strokeWidth={1.5} />
          </button>
          {openDropdown === "settings" && (
            <SettingsDropdown health={healthData} dashboard={dashboardData} />
          )}
        </div>

        {/* Refresh */}
        <button
          onClick={handleRefresh}
          className="p-1.5 text-[var(--color-text-muted)] hover:text-[var(--color-primary)] transition-colors duration-[var(--transition-fast)]"
          title="Refresh"
        >
          <RefreshCw
            size={14}
            strokeWidth={1.5}
            style={spinning ? { animation: "spin 1s linear infinite" } : undefined}
          />
        </button>

        {/* Admin Toggle */}
        <div className="relative">
          <button
            onClick={() => toggleDropdown("admin")}
            className={`p-1.5 transition-colors duration-[var(--transition-fast)] flex items-center gap-1.5 ${
              openDropdown === "admin"
                ? "text-[var(--color-primary)]"
                : isAdmin
                  ? "text-[var(--color-primary)]"
                  : "text-[var(--color-text-muted)] hover:text-[var(--color-primary)]"
            }`}
            title={isAdmin ? "Admin Mode Active" : "Admin Login"}
          >
            {isAdmin ? (
              <>
                <Unlock size={14} strokeWidth={1.5} />
                <span
                  className="text-[8px] uppercase tracking-wider font-bold px-1 py-px"
                  style={{
                    color: "var(--color-primary)",
                    border: "1px solid var(--color-primary)",
                    fontFamily: "var(--font-display)",
                    lineHeight: 1.2,
                  }}
                >
                  ADMIN
                </span>
              </>
            ) : (
              <Lock size={14} strokeWidth={1.5} />
            )}
          </button>
          {openDropdown === "admin" && (
            <AdminDropdown onClose={() => setOpenDropdown(null)} />
          )}
        </div>

        {/* Divider */}
        <div className="w-px h-4 bg-[var(--color-border)]" />

        {/* Profile */}
        <div className="relative">
          <button
            onClick={() => toggleDropdown("profile")}
            className={`p-1 border transition-colors duration-[var(--transition-fast)] ${
              openDropdown === "profile"
                ? "text-[var(--color-primary)] border-[var(--color-primary-dim)]"
                : "text-[var(--color-text-muted)] border-[var(--color-border)] hover:text-[var(--color-primary)] hover:border-[var(--color-primary-dim)]"
            }`}
            title="Profile"
          >
            <User size={16} strokeWidth={1.5} />
          </button>
          {openDropdown === "profile" && <ProfileDropdown uptime={uptime} />}
        </div>
      </div>
    </header>
  );
}
