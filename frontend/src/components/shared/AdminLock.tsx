import { useState } from "react";
import { Lock, Eye, EyeOff } from "lucide-react";
import { useAccessMode } from "../../hooks/useAccessMode";

export default function AdminLock() {
  const { unlock } = useAccessMode();
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password.trim() || loading) return;

    setLoading(true);
    setError("");

    try {
      const result = await unlock(password);
      if (!result.success) {
        setError(result.message || "비밀번호가 올바르지 않습니다");
        setPassword("");
      }
    } catch {
      setError("인증 중 오류가 발생했습니다");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center"
      style={{ background: "var(--color-bg)" }}
    >
      <div className="flex flex-col items-center gap-6 w-full max-w-sm px-6">
        <div
          className="w-16 h-16 flex items-center justify-center border border-[var(--color-border)]"
          style={{ background: "var(--color-surface)" }}
        >
          <Lock size={28} className="text-[var(--color-text-muted)]" strokeWidth={1.5} />
        </div>

        <div className="text-center">
          <h1
            className="text-sm uppercase tracking-widest text-[var(--color-text)] font-semibold mb-2"
            style={{ fontFamily: "var(--font-display)" }}
          >
            ADMIN ACCESS REQUIRED
          </h1>
          <p className="text-xs text-[var(--color-text-dim)]">
            관리자 인증이 필요한 페이지입니다
          </p>
        </div>

        <form onSubmit={handleSubmit} className="w-full space-y-4">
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
              className="w-full px-3 py-2.5 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
              style={{
                background: "var(--color-surface)",
                border: "1px solid var(--color-border)",
                borderRadius: "0px",
                fontFamily: "'Inter', sans-serif",
              }}
            />
            <button
              type="button"
              onClick={() => setShowPassword((v) => !v)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors"
            >
              {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </div>

          {error && (
            <p
              className="text-[11px] text-center"
              style={{ color: "var(--color-critical)" }}
            >
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={loading || !password.trim()}
            className="btn-primary-gradient w-full py-2.5 text-[10px] uppercase tracking-widest font-semibold transition-all disabled:opacity-40"
            style={{
              fontFamily: "var(--font-display)",
              borderRadius: "0px",
            }}
          >
            {loading ? "VERIFYING..." : "UNLOCK"}
          </button>
        </form>
      </div>
    </div>
  );
}
