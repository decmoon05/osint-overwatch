import { useState } from "react";
import { AlertTriangle, X, Lock } from "lucide-react";
import { useAccessMode } from "../../hooks/useAccessMode";

export default function LegalBanner() {
  const { isAdmin, setShowLoginModal } = useAccessMode();
  const [dismissed, setDismissed] = useState(false);

  if (dismissed) return null;

  /* ── Admin mode: compact single-line banner ── */
  if (isAdmin) {
    return (
      <div
        className="flex items-center justify-between px-4 py-2 mt-4"
        style={{
          background: "rgba(255, 180, 162, 0.05)",
          borderLeft: "3px solid var(--color-warning)",
          borderRadius: "0px",
        }}
      >
        <div className="flex items-center gap-2">
          <AlertTriangle size={12} className="text-[var(--color-warning)] flex-shrink-0" />
          <span
            className="text-[var(--color-text-dim)]"
            style={{ fontSize: "0.7rem" }}
          >
            법적 고지: OSINT 패시브 모니터링만 수행
          </span>
        </div>
        <button
          onClick={() => setDismissed(true)}
          className="text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors flex-shrink-0 ml-3"
        >
          <X size={12} />
        </button>
      </div>
    );
  }

  /* ── Basic mode: full legal banner ── */
  return (
    <div
      className="flex gap-3 px-4 py-3 mt-4"
      style={{
        background: "rgba(255, 180, 162, 0.08)",
        borderLeft: "3px solid var(--color-warning)",
        borderRadius: "0px",
      }}
    >
      <AlertTriangle
        size={16}
        className="text-[var(--color-warning)] flex-shrink-0 mt-0.5"
      />
      <div className="flex-1 min-w-0">
        <div
          className="text-[11px] font-semibold uppercase tracking-wider text-[var(--color-warning)] mb-1.5"
          style={{ fontFamily: "var(--font-display)" }}
        >
          법적 주의사항
        </div>
        <div
          className="space-y-1 text-[var(--color-text-dim)]"
          style={{ fontSize: "0.75rem", lineHeight: 1.6 }}
        >
          <p>
            본 시스템은 공개된 정보(OSINT)만을 수집하며, 능동적 스캔이나 직접 접근은
            수행하지 않습니다.
          </p>
          <p>
            정보통신망법 제48조에 의거, 허가 없이 정보통신망에 침입하는 행위는 3년
            이하의 징역 또는 3천만원 이하의 벌금에 처합니다.
          </p>
          <p>
            수집기 실행 등 관리 기능은 관리자 인증 후 사용할 수 있습니다.
          </p>
        </div>
      </div>
      <div className="flex items-center gap-2 flex-shrink-0 self-start">
        <button
          onClick={() => setShowLoginModal(true)}
          className="flex items-center gap-1.5 px-3 py-1.5 text-[10px] uppercase tracking-wider"
          style={{
            background: "transparent",
            color: "var(--color-primary)",
            border: "1px solid rgba(0, 218, 243, 0.3)",
            fontFamily: "'Inter', sans-serif",
            cursor: "pointer",
          }}
        >
          <Lock size={12} />
          ADMIN LOGIN
        </button>
        <button
          onClick={() => setDismissed(true)}
          className="text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors p-1"
        >
          <X size={14} />
        </button>
      </div>
    </div>
  );
}
