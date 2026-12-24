import { useState } from "react";
import { Lock, X, AlertTriangle } from "lucide-react";
import { useAccessMode } from "../../hooks/useAccessMode";

export default function LoginModal() {
  const { showLoginModal, setShowLoginModal, unlock: login } = useAccessMode();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  if (!showLoginModal) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password.trim()) return;
    setLoading(true);
    setError("");
    const result = await login(password);
    setLoading(false);
    if (!result.success) {
      setError(result.message || "인증 실패");
      setPassword("");
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center"
      style={{ background: "rgba(16, 20, 26, 0.85)", backdropFilter: "blur(8px)" }}
    >
      <div
        className="w-full max-w-md p-6"
        style={{ background: "var(--color-surface)", border: "1px solid rgba(68, 71, 77, 0.15)" }}
      >
        {/* Header */}
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <Lock size={20} className="text-[var(--color-primary)]" />
            <h2
              className="text-lg font-bold tracking-widest text-[var(--color-text)]"
              style={{ fontFamily: "'Space Grotesk', sans-serif" }}
            >
              ADMIN ACCESS
            </h2>
          </div>
          <button
            onClick={() => { setShowLoginModal(false); setError(""); setPassword(""); }}
            className="text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
          >
            <X size={18} />
          </button>
        </div>

        {/* Warning */}
        <div
          className="flex gap-3 p-3 mb-5"
          style={{ background: "rgba(255, 180, 162, 0.08)", border: "1px solid rgba(255, 180, 162, 0.2)" }}
        >
          <AlertTriangle size={16} className="text-[var(--color-warning)] flex-shrink-0 mt-0.5" />
          <div className="text-xs text-[var(--color-text-dim)]" style={{ fontFamily: "'Inter', sans-serif", lineHeight: "1.6" }}>
            관리자 모드에서는 수집기 실행, 위협 상태 변경 등
            시스템 전체 기능에 접근할 수 있습니다.
            모든 액션은 <span className="text-[var(--color-primary)]">감사 로그</span>에 기록됩니다.
          </div>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit}>
          <label
            className="block text-[10px] uppercase tracking-widest text-[var(--color-text-muted)] mb-2"
            style={{ fontFamily: "'Inter', sans-serif" }}
          >
            PASSWORD
          </label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="관리자 비밀번호 입력"
            autoFocus
            className="w-full px-4 py-2.5 text-sm text-[var(--color-text)] outline-none"
            style={{
              background: "var(--color-bg)",
              border: "1px solid rgba(68, 71, 77, 0.15)",
              fontFamily: "'Inter', sans-serif",
            }}
          />

          {error && (
            <div className="mt-2 text-xs text-[var(--color-critical)]" style={{ fontFamily: "'Inter', sans-serif" }}>
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !password.trim()}
            className="w-full mt-4 py-2.5 text-sm font-semibold uppercase tracking-wider btn-primary-gradient disabled:opacity-40"
          >
            {loading ? "AUTHENTICATING..." : "AUTHENTICATE"}
          </button>
        </form>
      </div>
    </div>
  );
}
