import { createContext, useContext, useState, useEffect, useCallback, type ReactNode } from "react";
import { login as apiLogin, logout as apiLogout, getAuthStatus } from "../../api/endpoints";

interface AuthContextType {
  isAdmin: boolean;
  isLoading: boolean;
  login: (password: string) => Promise<{ success: boolean; message?: string }>;
  logout: () => Promise<void>;
  showLoginModal: boolean;
  setShowLoginModal: (v: boolean) => void;
}

const AuthContext = createContext<AuthContextType>({
  isAdmin: false,
  isLoading: true,
  login: async () => ({ success: false }),
  logout: async () => {},
  showLoginModal: false,
  setShowLoginModal: () => {},
});

export function AuthProvider({ children }: { children: ReactNode }) {
  const [isAdmin, setIsAdmin] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [showLoginModal, setShowLoginModal] = useState(false);

  // Check auth status on mount
  useEffect(() => {
    const token = localStorage.getItem("admin_token");
    if (!token) {
      setIsAdmin(false);
      setIsLoading(false);
      return;
    }
    getAuthStatus()
      .then((status) => {
        setIsAdmin(status.authenticated);
        if (!status.authenticated) {
          localStorage.removeItem("admin_token");
        }
      })
      .catch(() => {
        setIsAdmin(false);
        localStorage.removeItem("admin_token");
      })
      .finally(() => setIsLoading(false));
  }, []);

  const login = useCallback(async (password: string) => {
    try {
      const result = await apiLogin(password);
      if (result.success && result.token) {
        localStorage.setItem("admin_token", result.token);
        setIsAdmin(true);
        setShowLoginModal(false);
        return { success: true };
      }
      return { success: false, message: result.message };
    } catch (err: any) {
      const msg = err?.response?.data?.detail || "인증 실패";
      return { success: false, message: msg };
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiLogout();
    } catch {
      // ignore
    }
    localStorage.removeItem("admin_token");
    setIsAdmin(false);
  }, []);

  return (
    <AuthContext.Provider value={{ isAdmin, isLoading, login, logout, showLoginModal, setShowLoginModal }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}

/**
 * Require admin access. If not admin, shows lock icon + prompt.
 */
export function AdminOnly({ children, fallback }: { children: ReactNode; fallback?: ReactNode }) {
  const { isAdmin, setShowLoginModal } = useAuth();

  if (isAdmin) return <>{children}</>;

  if (fallback) return <>{fallback}</>;

  return (
    <button
      onClick={() => setShowLoginModal(true)}
      className="flex items-center gap-2 px-3 py-1.5 text-xs uppercase tracking-wider"
      style={{
        background: "var(--color-surface-hover)",
        color: "var(--color-text-muted)",
        border: "1px solid rgba(68, 71, 77, 0.15)",
        fontFamily: "'Inter', sans-serif",
        cursor: "pointer",
      }}
    >
      <span>🔒</span>
      <span>ADMIN REQUIRED</span>
    </button>
  );
}
