import { createContext, useContext, useState, useEffect, useCallback, type ReactNode } from "react";
import { login as apiLogin, logout as apiLogout, getAuthStatus } from "../api/endpoints";

interface AccessModeContextType {
  isAdmin: boolean;
  isLoading: boolean;
  unlock: (password: string) => Promise<{ success: boolean; message?: string }>;
  lock: () => void;
  showLoginModal: boolean;
  setShowLoginModal: (v: boolean) => void;
}

const AccessModeContext = createContext<AccessModeContextType>({
  isAdmin: false,
  isLoading: true,
  unlock: async () => ({ success: false }),
  lock: () => {},
  showLoginModal: false,
  setShowLoginModal: () => {},
});

export function AccessModeProvider({ children }: { children: ReactNode }) {
  const [isAdmin, setIsAdmin] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [showLoginModal, setShowLoginModal] = useState(false);

  // Check auth status on mount (validate stored token)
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

  const unlock = useCallback(async (password: string) => {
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

  const lock = useCallback(() => {
    apiLogout().catch(() => {});
    localStorage.removeItem("admin_token");
    setIsAdmin(false);
  }, []);

  return (
    <AccessModeContext.Provider value={{ isAdmin, isLoading, unlock, lock, showLoginModal, setShowLoginModal }}>
      {children}
    </AccessModeContext.Provider>
  );
}

export function useAccessMode() {
  return useContext(AccessModeContext);
}
