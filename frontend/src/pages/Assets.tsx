import { useState, useCallback, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import { listAssets, getAssetStats, listThreats } from "../api/endpoints";
import type { Asset, Threat } from "../api/types";
import Card from "../components/shared/Card";
import Badge from "../components/shared/Badge";
import Pagination from "../components/shared/Pagination";
import Select from "../components/shared/Select";
import Skeleton from "../components/shared/Skeleton";
import {
  Globe,
  Network,
  MapPin,
  Code2,
  FileText,
  Search,
  Server,
  Activity,
  BarChart3,
  Layers,
  ChevronDown,
  ChevronUp,
  Clock,
  CheckCircle,
  XCircle,
  Loader2,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

const ASSET_TYPES = [
  { value: "", label: "전체 유형" },
  { value: "domain", label: "도메인" },
  { value: "ip_range", label: "IP 범위" },
  { value: "ip_address", label: "IP 주소" },
  { value: "code_repo", label: "코드 저장소" },
  { value: "document", label: "문서" },
];

const STATUSES = [
  { value: "", label: "전체 상태" },
  { value: "identified", label: "식별됨" },
  { value: "pending", label: "분석 대기" },
  { value: "analyzed", label: "분석 완료" },
  { value: "verified", label: "검증됨" },
  { value: "stale", label: "만료" },
];

const SOURCES = [
  { value: "", label: "전체 소스" },
  { value: "crtsh", label: "crt.sh" },
  { value: "whois_krnic", label: "WHOIS/KRNIC" },
  { value: "shodan", label: "Shodan" },
  { value: "censys", label: "Censys" },
  { value: "github_search", label: "GitHub" },
  { value: "google_dork", label: "Google Dork" },
  { value: "abuseipdb", label: "AbuseIPDB" },
];

const TYPE_LABELS: Record<string, string> = {
  domain: "도메인",
  ip_range: "IP 범위",
  ip_address: "IP 주소",
  code_repo: "코드 저장소",
  document: "문서",
};

const TYPE_ICONS: Record<string, LucideIcon> = {
  domain: Globe,
  ip_range: Network,
  ip_address: MapPin,
  code_repo: Code2,
  document: FileText,
};

const STATUS_LABELS: Record<string, string> = {
  identified: "식별됨",
  pending: "분석 대기",
  analyzed: "분석 완료",
  verified: "검증됨",
  stale: "만료",
};

/* ── Asset Detail Expandable Panel ── */
function AssetDetailPanel({ asset }: { asset: Asset }) {
  const navigate = useNavigate();
  const [threats, setThreats] = useState<Threat[]>([]);
  const [threatsLoading, setThreatsLoading] = useState(true);

  useEffect(() => {
    setThreatsLoading(true);
    listThreats({ asset_id: asset.id, unresolved_only: false, size: 50 })
      .then((res) => setThreats(res.items))
      .catch(() => setThreats([]))
      .finally(() => setThreatsLoading(false));
  }, [asset.id]);

  // Parse metadata_ into displayable key-value pairs
  const metadataEntries = Object.entries(asset.metadata_ ?? {}).filter(
    ([, v]) => v !== null && v !== undefined && v !== ""
  );

  return (
    <tr>
      <td colSpan={7} className="p-0">
        <div
          className="p-5 mx-2 mb-2"
          style={{
            background: "var(--color-surface)",
            border: "1px solid rgba(68, 71, 77, 0.15)",
            borderTop: "2px solid var(--color-primary)",
          }}
        >
          <div className="grid grid-cols-3 gap-6">
            {/* Column 1: Asset Metadata */}
            <div>
              <h4
                className="text-[10px] font-semibold tracking-widest uppercase mb-3"
                style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
              >
                ASSET METADATA
              </h4>
              <div className="flex flex-col gap-2">
                <MetaRow label="TYPE" value={TYPE_LABELS[asset.asset_type] ?? asset.asset_type} />
                <MetaRow label="SOURCE" value={asset.source} />
                <MetaRow label="STATUS" value={STATUS_LABELS[asset.status] ?? asset.status} />
                <MetaRow
                  label="FIRST SEEN"
                  value={new Date(asset.first_seen_at).toLocaleString("ko-KR")}
                />
                <MetaRow
                  label="LAST SEEN"
                  value={new Date(asset.last_seen_at).toLocaleString("ko-KR")}
                />
              </div>
            </div>

            {/* Column 2: Extended Metadata */}
            <div>
              <h4
                className="text-[10px] font-semibold tracking-widest uppercase mb-3"
                style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
              >
                EXTENDED PROPERTIES
              </h4>
              {metadataEntries.length === 0 ? (
                <p className="text-xs text-[var(--color-text-muted)]">확장 속성 없음</p>
              ) : (
                <div className="flex flex-col gap-2 max-h-[200px] overflow-y-auto pr-2">
                  {metadataEntries.map(([key, value]) => (
                    <MetaRow
                      key={key}
                      label={key.toUpperCase().replace(/_/g, " ")}
                      value={formatMetaValue(value)}
                    />
                  ))}
                </div>
              )}
            </div>

            {/* Column 3: Related Threats */}
            <div>
              <h4
                className="text-[10px] font-semibold tracking-widest uppercase mb-3"
                style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
              >
                RELATED THREATS
                {!threatsLoading && threats.length > 0 && (
                  <span
                    className="ml-2 text-[10px] metric-value"
                    style={{ color: "var(--color-critical)" }}
                  >
                    {threats.length}
                  </span>
                )}
              </h4>
              {threatsLoading ? (
                <div className="flex items-center gap-2 text-xs text-[var(--color-text-dim)]">
                  <Loader2 size={12} className="animate-spin" />
                  위협 정보 로딩...
                </div>
              ) : threats.length === 0 ? (
                <div className="flex items-center gap-2 text-xs text-[var(--color-text-muted)]">
                  <CheckCircle size={12} className="text-[var(--color-low)]" />
                  연관된 위협 없음
                </div>
              ) : (
                <div className="flex flex-col gap-1.5 max-h-[200px] overflow-y-auto pr-2">
                  {threats.map((threat) => (
                    <button
                      key={threat.id}
                      onClick={() => navigate("/threats")}
                      className="flex items-start gap-2 p-2 text-left w-full transition-colors duration-150 hover:bg-[var(--color-bg)]"
                      style={{ border: "1px solid rgba(68, 71, 77, 0.1)" }}
                    >
                      <Badge label={threat.severity} variant="severity" size="sm" />
                      <div className="flex-1 min-w-0">
                        <p className="text-xs text-[var(--color-text)] truncate leading-tight">
                          {threat.title}
                        </p>
                        <div className="flex items-center gap-2 mt-0.5">
                          <span className="text-[10px] text-[var(--color-text-muted)] flex items-center gap-1">
                            <Clock size={9} />
                            {new Date(threat.detected_at).toLocaleDateString("ko-KR")}
                          </span>
                          {threat.resolved_at ? (
                            <span className="text-[10px] text-[var(--color-low)] flex items-center gap-1">
                              <CheckCircle size={9} />
                              해결됨
                            </span>
                          ) : (
                            <span className="text-[10px] text-[var(--color-critical)] flex items-center gap-1">
                              <XCircle size={9} />
                              미해결
                            </span>
                          )}
                        </div>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </td>
    </tr>
  );
}

/* ── Helper: metadata key-value row ── */
function MetaRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-start gap-2">
      <span
        className="text-[10px] tracking-wider uppercase shrink-0 mt-0.5"
        style={{ fontFamily: "var(--font-display)", color: "var(--color-text-muted)", minWidth: "80px" }}
      >
        {label}
      </span>
      <span className="text-xs text-[var(--color-text)] font-mono break-all">{value}</span>
    </div>
  );
}

/* ── Helper: format metadata value for display ── */
function formatMetaValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "object" && value !== null) {
    try {
      return JSON.stringify(value, null, 0);
    } catch {
      return "[object]";
    }
  }
  return String(value);
}

export default function Assets() {
  const [page, setPage] = useState(1);
  const [typeFilter, setTypeFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const statsFetcher = useCallback(() => getAssetStats(), []);
  const { data: stats } = useApi(statsFetcher);

  const assetsFetcher = useCallback(
    () =>
      listAssets({
        page,
        size: 20,
        asset_type: typeFilter || undefined,
        status: statusFilter || undefined,
        source: sourceFilter || undefined,
        search: search || undefined,
      }),
    [page, typeFilter, statusFilter, sourceFilter, search]
  );
  const { data: assetsData, loading } = useApi(assetsFetcher);

  const assets = assetsData?.items ?? [];

  // Compute operational health percentage from stats
  const healthPct = stats
    ? Math.round(
        ((stats.by_status?.verified ?? 0) + (stats.by_status?.analyzed ?? 0)) /
          Math.max(stats.total, 1) *
          100
      )
    : 0;

  const toggleExpand = (id: number) => {
    setExpandedId((prev) => (prev === id ? null : id));
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Page Header */}
      <div>
        <h1
          className="text-xl font-bold tracking-wider uppercase"
          style={{ fontFamily: "var(--font-display)" }}
        >
          ASSET INVENTORY
        </h1>
        <p className="text-xs text-[var(--color-text-dim)] mt-1 tracking-wide">
          OSINT 기반 자산 식별 및 추적 현황
        </p>
      </div>

      {/* Top Metrics Row */}
      {stats && (
        <div className="grid grid-cols-4 gap-4">
          <Card hoverable icon={<Server size={14} />} title="TOTAL ASSETS MANAGED">
            <div className="metric-value text-3xl text-[var(--color-primary)]">
              {stats.total}
            </div>
          </Card>
          <Card hoverable icon={<Layers size={14} />} title="DISTRIBUTION BY TYPE">
            <div className="flex flex-wrap gap-2 mt-1">
              {Object.entries(stats.by_type).map(([type, count]) => {
                const Icon = TYPE_ICONS[type] ?? Globe;
                return (
                  <div
                    key={type}
                    className="flex items-center gap-1.5 text-xs px-2 py-1"
                    style={{
                      background: "var(--color-bg)",
                      border: "1px solid rgba(68, 71, 77, 0.15)",
                    }}
                  >
                    <Icon size={11} className="text-[var(--color-primary-dim)]" />
                    <span className="text-[var(--color-text-dim)]">
                      {TYPE_LABELS[type] ?? type}
                    </span>
                    <span className="metric-value text-[var(--color-text)]">
                      {count as number}
                    </span>
                  </div>
                );
              })}
            </div>
          </Card>
          <Card hoverable icon={<Activity size={14} />} title="OPERATIONAL HEALTH">
            <div className="flex items-end gap-2">
              <span
                className="metric-value text-3xl"
                style={{
                  color:
                    healthPct >= 80
                      ? "var(--color-low)"
                      : healthPct >= 50
                        ? "var(--color-medium)"
                        : "var(--color-critical)",
                }}
              >
                {healthPct}%
              </span>
              <span className="text-xs text-[var(--color-text-dim)] mb-1">
                verified + analyzed
              </span>
            </div>
          </Card>
          <Card hoverable icon={<BarChart3 size={14} />} title="INGESTION RATE">
            <div className="flex flex-wrap gap-2 mt-1">
              {Object.entries(stats.by_source).map(([source, count]) => (
                <div
                  key={source}
                  className="flex items-center gap-1.5 text-xs px-2 py-1"
                  style={{
                    background: "var(--color-bg)",
                    border: "1px solid rgba(68, 71, 77, 0.15)",
                  }}
                >
                  <span className="text-[var(--color-text-dim)]">{source}</span>
                  <span className="metric-value text-[var(--color-text)]">
                    {count as number}
                  </span>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {/* Filter Row */}
      <div
        className="flex gap-3 flex-wrap items-center p-3"
        style={{
          background: "var(--color-surface)",
          border: "1px solid rgba(68, 71, 77, 0.15)",
        }}
      >
        <div className="relative flex-1 min-w-[200px]">
          <Search
            size={14}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-text-dim)]"
          />
          <input
            type="text"
            placeholder="자산 검색..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="w-full bg-[var(--color-bg)] pl-9 pr-3 py-2 text-sm text-[var(--color-text)] transition-all duration-[var(--transition-fast)] focus:ring-1 focus:ring-[var(--color-primary)]/30 outline-none"
            style={{
              border: "1px solid rgba(68, 71, 77, 0.15)",
              borderRadius: 0,
            }}
          />
        </div>
        <Select
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value);
            setPage(1);
          }}
        >
          {ASSET_TYPES.map((t) => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </Select>
        <Select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
        >
          {STATUSES.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </Select>
        <Select
          value={sourceFilter}
          onChange={(e) => {
            setSourceFilter(e.target.value);
            setPage(1);
          }}
        >
          {SOURCES.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </Select>
        <button
          className="btn-primary-gradient px-4 py-2 text-xs font-semibold tracking-wider uppercase"
          style={{ borderRadius: 0, fontFamily: "var(--font-display)" }}
          onClick={() => {
            setTypeFilter("");
            setStatusFilter("");
            setSourceFilter("");
            setSearch("");
            setPage(1);
          }}
        >
          GLOBAL VIEW
        </button>
      </div>

      {/* Asset Table */}
      <Card>
        {loading ? (
          <div className="flex flex-col gap-2">
            {Array.from({ length: 8 }).map((_, i) => (
              <Skeleton key={i} height="40px" />
            ))}
          </div>
        ) : assets.length === 0 ? (
          <p className="text-sm text-[var(--color-text-dim)] text-center py-12">
            데이터 없음
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="table-sentinel w-full text-sm">
                <thead>
                  <tr>
                    <th className="text-left">ASSET TYPE</th>
                    <th className="text-left">IDENTIFIER / IP</th>
                    <th className="text-left">SOURCE</th>
                    <th className="text-left">STATUS</th>
                    <th className="text-left">FIRST SEEN</th>
                    <th className="text-left">LAST SEEN</th>
                    <th className="text-right w-10"></th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((asset) => {
                    const TypeIcon = TYPE_ICONS[asset.asset_type] ?? Globe;
                    const isExpanded = expandedId === asset.id;
                    return (
                      <>
                        <tr
                          key={asset.id}
                          onClick={() => toggleExpand(asset.id)}
                          className="cursor-pointer"
                          style={
                            isExpanded
                              ? { background: "color-mix(in srgb, var(--color-primary) 5%, transparent)" }
                              : undefined
                          }
                        >
                          <td>
                            <div className="flex items-center gap-2">
                              <TypeIcon
                                size={14}
                                className="text-[var(--color-primary-dim)]"
                              />
                              <Badge
                                label={TYPE_LABELS[asset.asset_type] ?? asset.asset_type}
                                variant="status"
                              />
                            </div>
                          </td>
                          <td className="font-mono text-xs max-w-[300px] truncate">
                            {asset.value}
                          </td>
                          <td className="text-xs text-[var(--color-text-dim)]">
                            {asset.source}
                          </td>
                          <td>
                            <Badge label={asset.status} variant="status" />
                          </td>
                          <td className="text-xs text-[var(--color-text-dim)]">
                            {new Date(asset.first_seen_at).toLocaleDateString("ko-KR")}
                          </td>
                          <td className="text-xs text-[var(--color-text-dim)]">
                            {new Date(asset.last_seen_at).toLocaleDateString("ko-KR")}
                          </td>
                          <td className="text-right">
                            <button
                              className="p-1.5 text-[var(--color-text-muted)] hover:text-[var(--color-primary)] transition-colors duration-[var(--transition-fast)]"
                              title={isExpanded ? "접기" : "펼치기"}
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleExpand(asset.id);
                              }}
                            >
                              {isExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                            </button>
                          </td>
                        </tr>
                        {isExpanded && (
                          <AssetDetailPanel key={`detail-${asset.id}`} asset={asset} />
                        )}
                      </>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between mt-4 pt-4 ghost-border-bottom">
              <span className="metric-label">
                TOTAL{" "}
                <span className="metric-value text-sm text-[var(--color-text)]">
                  {assetsData?.total ?? 0}
                </span>{" "}
                RECORDS
              </span>
              <Pagination
                page={page}
                pages={assetsData?.pages ?? 1}
                onPageChange={setPage}
              />
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
