import { useState, useCallback } from "react";

interface UseActionResult<T> {
  execute: (...args: unknown[]) => Promise<T | null>;
  data: T | null;
  loading: boolean;
  error: string | null;
}

export function useAction<T>(
  action: (...args: unknown[]) => Promise<T>
): UseActionResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const execute = useCallback(
    async (...args: unknown[]) => {
      setLoading(true);
      setError(null);
      try {
        const result = await action(...args);
        setData(result);
        return result;
      } catch (err: unknown) {
        const axiosErr = err as { response?: { data?: { detail?: string } }; message?: string };
        const detail = axiosErr?.response?.data?.detail;
        setError(detail ?? axiosErr?.message ?? "Unknown error");
        return null;
      } finally {
        setLoading(false);
      }
    },
    [action]
  );

  return { execute, data, loading, error };
}
