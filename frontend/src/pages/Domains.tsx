import { useState } from "react";
import { useAccessMode } from "../hooks/useAccessMode";
import AdminLock from "../components/shared/AdminLock";
import Card from "../components/shared/Card";
import Button from "../components/shared/Button";
import { useToast } from "../components/shared/ToastContext";
import { useDomain } from "../contexts/DomainContext";
import { createDomain, deleteDomain } from "../api/endpoints";
import type { Domain } from "../api/endpoints";
import { Globe, Plus, Trash2 } from "lucide-react";

export default function Domains() {
  const { isAdmin } = useAccessMode();
  if (!isAdmin) return <AdminLock />;

  const { domains, refetch } = useDomain();
  const { toast } = useToast();
  const { setShowLoginModal } = useAccessMode();

  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<number | null>(null);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    try {
      await createDomain(name.trim(), displayName.trim());
      toast(`${name} 도메인 추가 완료`, "success");
      setName("");
      setDisplayName("");
      setShowForm(false);
      refetch();
    } catch (err: any) {
      const status = err?.response?.status;
      if (status === 401) {
        toast("관리자 인증이 필요합니다", "error");
        localStorage.removeItem("admin_token");
        setShowLoginModal(true);
      } else {
        toast("도메인 추가 실패", "error");
      }
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (domain: Domain) => {
    if (!confirm(`${domain.name} 도메인을 삭제하시겠습니까?`)) return;
    setDeleting(domain.id);
    try {
      await deleteDomain(domain.id);
      toast(`${domain.name} 삭제 완료`, "success");
      refetch();
    } catch (err: any) {
      const status = err?.response?.status;
      if (status === 401) {
        toast("관리자 인증이 필요합니다", "error");
        localStorage.removeItem("admin_token");
        setShowLoginModal(true);
      } else {
        toast("도메인 삭제 실패", "error");
      }
    } finally {
      setDeleting(null);
    }
  };

  const statusColor = (status: string): string => {
    const s = status.toLowerCase();
    if (s === "active") return "var(--color-low)";
    if (s === "paused") return "var(--color-medium)";
    return "var(--color-text-dim)";
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1
            className="text-xl font-bold tracking-wider uppercase"
            style={{ fontFamily: "var(--font-display)" }}
          >
            DOMAIN MANAGEMENT
          </h1>
          <p className="text-xs text-[var(--color-text-dim)] mt-1 tracking-wide">
            모니터링 대상 도메인 관리
          </p>
        </div>
        <Button
          variant="primary"
          size="md"
          icon={<Plus size={16} />}
          onClick={() => setShowForm((v) => !v)}
        >
          ADD DOMAIN
        </Button>
      </div>

      {/* Add Domain Form */}
      {showForm && (
        <Card>
          <form onSubmit={handleCreate} className="flex items-end gap-4">
            <div className="flex-1">
              <label
                className="block text-[10px] tracking-widest uppercase text-[var(--color-text-dim)] mb-1.5"
                style={{ fontFamily: "var(--font-display)" }}
              >
                DOMAIN NAME
              </label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="example.ac.kr"
                autoFocus
                className="w-full px-3 py-2 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
                style={{
                  background: "var(--color-bg)",
                  border: "1px solid var(--color-border)",
                  borderRadius: 0,
                }}
              />
            </div>
            <div className="flex-1">
              <label
                className="block text-[10px] tracking-widest uppercase text-[var(--color-text-dim)] mb-1.5"
                style={{ fontFamily: "var(--font-display)" }}
              >
                DISPLAY NAME
              </label>
              <input
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Example University"
                className="w-full px-3 py-2 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
                style={{
                  background: "var(--color-bg)",
                  border: "1px solid var(--color-border)",
                  borderRadius: 0,
                }}
              />
            </div>
            <Button variant="primary" size="md" loading={creating} type="submit">
              {creating ? "CREATING..." : "CREATE"}
            </Button>
            <Button variant="ghost" size="md" onClick={() => setShowForm(false)} type="button">
              CANCEL
            </Button>
          </form>
        </Card>
      )}

      {/* Domain List */}
      <Card>
        {domains.length === 0 ? (
          <div className="text-center py-12">
            <Globe size={32} className="mx-auto text-[var(--color-text-muted)] mb-3" />
            <p className="metric-label">NO DOMAINS REGISTERED</p>
            <p className="text-xs text-[var(--color-text-dim)] mt-1">
              Add a domain to start monitoring
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-sentinel w-full text-sm">
              <thead>
                <tr>
                  <th className="text-left">DOMAIN</th>
                  <th className="text-left">DISPLAY NAME</th>
                  <th className="text-left">STATUS</th>
                  <th className="text-left">CREATED</th>
                  <th className="text-right">ACTIONS</th>
                </tr>
              </thead>
              <tbody>
                {domains.map((domain) => (
                  <tr key={domain.id}>
                    <td>
                      <div className="flex items-center gap-2">
                        <Globe size={14} className="text-[var(--color-primary)]" />
                        <span className="font-mono text-xs">{domain.name}</span>
                      </div>
                    </td>
                    <td className="text-xs text-[var(--color-text-dim)]">
                      {domain.display_name || "—"}
                    </td>
                    <td>
                      <span
                        className="px-2 py-0.5 text-xs font-medium uppercase tracking-wider inline-block"
                        style={{
                          color: statusColor(domain.status),
                          background: `color-mix(in srgb, ${statusColor(domain.status)} 15%, transparent)`,
                          border: `1px solid color-mix(in srgb, ${statusColor(domain.status)} 30%, transparent)`,
                          fontFamily: "var(--font-display)",
                        }}
                      >
                        {domain.status.toUpperCase()}
                      </span>
                    </td>
                    <td className="text-xs text-[var(--color-text-dim)]">
                      {new Date(domain.created_at).toLocaleDateString("ko-KR")}
                    </td>
                    <td className="text-right">
                      <Button
                        variant="danger"
                        size="sm"
                        icon={<Trash2 size={12} />}
                        loading={deleting === domain.id}
                        onClick={() => handleDelete(domain)}
                      >
                        {deleting === domain.id ? "..." : "DELETE"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
