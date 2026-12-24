import { createContext, useContext, useState, useEffect, type ReactNode } from "react";
import { listDomains, type Domain } from "../api/endpoints";

interface DomainContextType {
  domains: Domain[];
  activeDomain: Domain | null;
  setActiveDomain: (d: Domain) => void;
  loading: boolean;
  refetch: () => void;
}

const DomainContext = createContext<DomainContextType>({
  domains: [],
  activeDomain: null,
  setActiveDomain: () => {},
  loading: true,
  refetch: () => {},
});

export function DomainProvider({ children }: { children: ReactNode }) {
  const [domains, setDomains] = useState<Domain[]>([]);
  const [activeDomain, setActiveDomain] = useState<Domain | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchDomains = () => {
    listDomains()
      .then((d) => {
        setDomains(d);
        const savedId = localStorage.getItem("active_domain_id");
        const match = d.find((dom) => dom.id === Number(savedId));
        if (!activeDomain || !d.find((dom) => dom.id === activeDomain.id)) {
          setActiveDomain(match || d[0] || null);
        }
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { fetchDomains(); }, []);

  useEffect(() => {
    if (activeDomain) localStorage.setItem("active_domain_id", String(activeDomain.id));
  }, [activeDomain]);

  return (
    <DomainContext.Provider value={{ domains, activeDomain, setActiveDomain, loading, refetch: fetchDomains }}>
      {children}
    </DomainContext.Provider>
  );
}

export function useDomain() {
  return useContext(DomainContext);
}
