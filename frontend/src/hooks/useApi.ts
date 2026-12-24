import { useCallback, useEffect, useState } from "react";
import { useDomain } from "../contexts/DomainContext";

interface UseApiResult<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

export function useApi<T>(fetcher: () => Promise<T>): UseApiResult<T> {
  const { activeDomain } = useDomain();
  const domainId = activeDomain?.id;

  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refetch = useCallback(() => {
    setLoading(true);
    setError(null);
    fetcher()
      .then(setData)
      .catch((err) => {
        const detail = err?.response?.data?.detail;
        setError(detail ?? err.message ?? "Unknown error");
      })
      .finally(() => setLoading(false));
  }, [fetcher]);

  // refetch when fetcher changes
  useEffect(() => {
    refetch();
  }, [refetch]);

  // refetch when active domain changes
  useEffect(() => {
    refetch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domainId]);

  return { data, loading, error, refetch };
}
