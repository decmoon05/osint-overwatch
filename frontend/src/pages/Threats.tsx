import { useState, useCallback, useEffect } from "react";
import { useAccessMode } from "../hooks/useAccessMode";
import { useApi } from "../hooks/useApi";
import {
  listThreats,
  getDashboardSummary,
  resolveThreat,
  unresolveThreat,
  markFalsePositive,
  changeSeverity,
  escalateThreat,
  listNotes,
  addNote,
  deleteNote,
  getThreatAuditLog,
  getCVEDetail,
} from "../api/endpoints";
import type { IncidentNote, AuditLogEntry } from "../api/endpoints";
import Badge from "../components/shared/Badge";
import Pagination from "../components/shared/Pagination";
import Select from "../components/shared/Select";
import Checkbox from "../components/shared/Checkbox";
import Skeleton from "../components/shared/Skeleton";
import { useToast } from "../components/shared/ToastContext";
import type { Threat } from "../api/types";
import {
  AlertTriangle,
  AlertCircle,
  Info,
  ChevronDown,
  ChevronUp,
  FileText,
  Crosshair,
  ShieldCheck,
  Calculator,
  Database,
  Radar,
  Download,
  Activity,
  Shield,
  CheckCircle,
  XCircle,
  ArrowUpCircle,
  Clock,
  MessageSquare,
  Trash2,
  Send,
  Loader2,
  ExternalLink,
  Server,
} from "lucide-react";

/** Validate URLs to prevent javascript: and data: XSS */
function safeHref(url: unknown): string {
  const s = String(url ?? "");
  return /^https?:\/\//i.test(s) ? s : "#";
}

/** Validate GitHub repo name format */
function safeGitHubRepo(repo: unknown): string | null {
  const s = String(repo ?? "");
  return /^[\w.\-]+\/[\w.\-]+$/.test(s) ? s : null;
}

const SEVERITY_OPTIONS = [
  { value: "", label: "THREAT SEVERITY" },
  { value: "critical", label: "CRITICAL" },
  { value: "high", label: "HIGH" },
  { value: "medium", label: "MEDIUM" },
];

const SEVERITY_COLORS: Record<string, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-high)",
  medium: "var(--color-medium)",
};


const SEVERITY_GLOW: Record<string, string> = {
  critical: "var(--shadow-glow-critical)",
  high: "var(--shadow-glow-high)",
  medium: "0 0 20px rgba(255, 214, 102, 0.10)",
};

const CONFIDENCE_CRITERIA: Record<string, { label: string; desc: string; sources: string }> = {
  confirmed: {
    label: "CONFIRMED",
    desc: "제3자 플랫폼이 이미 검증한 데이터로, 우리 시스템의 추가 접근 없이 위협 존재가 확인된 상태",
    sources: "GitHub (공개 코드 존재 확인) · Shodan/Censys (공개 배너 데이터 검색) · AbuseIPDB 교차 검증 · crt.sh (인증서 발급 기록)",
  },
  unconfirmed: {
    label: "UNCONFIRMED",
    desc: "검색 결과에 노출된 것만 확인되었으며, 실제 접근 가능 여부는 직접 확인이 필요한 상태 (패시브 모니터링 원칙상 능동 스캔 불가)",
    sources: "Google Dork (검색 인덱싱만 확인, 실제 파일 존재 미검증) · 단독 AbuseIPDB (신고 기반 데이터)",
  },
};

/* ── Confidence badge with tooltip ── */
function ConfidenceBadge({ confidence }: { confidence: string }) {
  const [showTooltip, setShowTooltip] = useState(false);
  const info = CONFIDENCE_CRITERIA[confidence.toLowerCase()];

  return (
    <span
      className="relative inline-flex"
      onMouseEnter={() => setShowTooltip(true)}
      onMouseLeave={() => setShowTooltip(false)}
    >
      <span
        className="px-2 py-0.5 text-[10px] font-bold cursor-help flex items-center gap-1 uppercase tracking-wider"
        style={{
          color: confidence.toLowerCase() === "confirmed" ? "var(--color-low)" : "var(--color-medium)",
          background: confidence.toLowerCase() === "confirmed"
            ? "color-mix(in srgb, var(--color-low) 15%, transparent)"
            : "color-mix(in srgb, var(--color-medium) 15%, transparent)",
          border: `1px solid ${confidence.toLowerCase() === "confirmed"
            ? "color-mix(in srgb, var(--color-low) 30%, transparent)"
            : "color-mix(in srgb, var(--color-medium) 30%, transparent)"}`,
          borderRadius: 0,
          fontFamily: "var(--font-display)",
        }}
      >
        {confidence.toUpperCase()}
        <Info size={10} className="opacity-60" />
      </span>
      {showTooltip && info && (
        <div
          className="absolute z-50 bottom-full left-1/2 -translate-x-1/2 mb-2 w-80 p-3 border border-[var(--color-border)]"
          style={{ background: "var(--color-surface)", boxShadow: "var(--shadow-lg)", pointerEvents: "none", borderRadius: 0 }}
        >
          <div className="font-bold mb-1 text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>
            {info.label} 판정 기준
          </div>
          <p className="text-[var(--color-text-dim)] leading-relaxed mb-2 text-xs">{info.desc}</p>
          <div className="text-[10px] text-[var(--color-text-dim)] border-t border-[var(--color-border)] pt-1.5">
            해당 소스: {info.sources}
          </div>
          <div
            className="absolute top-full left-1/2 -translate-x-1/2 w-2 h-2 rotate-45 border-r border-b border-[var(--color-border)] bg-[var(--color-surface)]"
          />
        </div>
      )}
    </span>
  );
}

interface ThreatAnalysis {
  risk: string;
  attack: string;
  action: string;
}

function analyzeThreat(threat: Threat): ThreatAnalysis {
  const sd = threat.source_data || {};
  const desc = threat.description || "";
  const source = threat.source;

  // description에서 enriched 데이터 파싱
  const parseDesc = (key: string): string => {
    const match = desc.match(new RegExp(`■ ${key}:\\s*(.+?)(?=\\n■|$)`, "s"));
    return match ? match[1].trim() : "";
  };
  const descProduct = parseDesc("영향받는 소프트웨어");
  const descAction = parseDesc("권고 조치");
  const descImpact = parseDesc("영향") || parseDesc("설명");

  // 공통 데이터
  const ip = (sd.ip as string) || "";
  const repo = (sd.repo as string) || "";
  const filePath = (sd.file_path as string) || (sd.file as string) || "";
  const url = (sd.url as string) || "";
  const snippet = (sd.snippet as string) || "";
  const matchedPattern = (sd.matched_pattern as string) || "";
  const dorkQuery = (sd.dork_query as string) || "";

  // ═══ Google Dork ═══
  if (source === "google_dork") {
    const fileName = url.split("/").pop() || "";
    const ext = fileName.includes(".") ? fileName.split(".").pop()?.toLowerCase() : "";

    if (threat.title.includes("민감 파일 노출")) {
      return {
        risk: `${url} — ${ext ? `.${ext}` : "민감"} 파일이 Google 검색으로 외부에서 직접 접근 가능합니다.${snippet ? ` 노출된 내용에 ${snippet.includes("$") || snippet.includes("function") ? "PHP 소스코드" : snippet.includes("SELECT") ? "SQL 쿼리" : "서버 로직"}이 포함되어 있습니다.` : ""}`,
        attack: `1. 공격자가 "${dorkQuery || `site:대상도메인 ext:${ext}`}" 검색으로 파일 발견\n2. ${ext === "bak" || ext === "php" ? "소스코드 분석 → DB 쿼리/인증 로직 역공학 → SQL Injection 또는 인증 우회 포인트 발견" : ext === "env" ? ".env 파일에서 DB 비밀번호, API 키 직접 탈취 → 서버 장악" : ext === "sql" ? "SQL 덤프에서 관리자 계정 해시 추출 → 크래킹 후 로그인" : "파일 내용 분석 → 내부 구조 파악 → 2차 공격 준비"}`,
        action: `1. ${url} 즉시 접근 차단:\n   Apache: <FilesMatch "\\.(${ext}|bak|sql|env|log|conf)$"> Require all denied </FilesMatch>\n   Nginx: location ~* \\.(${ext}|bak|sql|env)$ { deny all; return 404; }\n2. 해당 파일을 웹 루트 외부로 이동 또는 삭제\n3. ${ext === "env" || snippet.includes("password") ? "파일에 포함된 자격증명 즉시 변경 (비밀번호 로테이션)" : "서버 전체에서 동일 확장자 파일 점검"}\n4. Google Search Console에서 캐시 삭제 요청`,
      };
    }
    if (threat.title.includes("관리자 페이지")) {
      return {
        risk: `${url} — 관리자/로그인 페이지가 Google에 인덱싱되어 외부에서 발견 가능합니다.`,
        attack: `1. 공격자가 "${dorkQuery || "site:대상도메인 inurl:admin"}" 검색으로 관리 페이지 발견\n2. 기본 계정(admin/admin) 또는 크레덴셜 스터핑으로 로그인 시도\n3. 로그인 성공 시 관리 기능으로 데이터 탈취, 설정 변경, 웹셸 업로드`,
        action: `1. 해당 페이지가 정상 인증 페이지인지 확인 (정상이면 오탐 — false-positive 처리)\n2. 관리자 페이지는 IP 화이트리스트 또는 VPN 접근만 허용\n3. robots.txt에 관리 경로 차단: Disallow: /admin/\n4. 2FA(이중 인증) 적용\n5. 로그인 시도 제한 (fail2ban, rate limit)`,
      };
    }
    if (threat.title.includes("디렉토리 리스팅")) {
      return {
        risk: `${url} — 웹서버 디렉토리 목록이 노출되어 파일 구조가 외부에서 탐색 가능합니다.`,
        attack: `1. 공격자가 디렉토리 목록에서 백업 파일, 설정 파일, 업로드된 파일 탐색\n2. 숨겨진 관리 스크립트나 테스트 파일 발견\n3. 파일 다운로드 → 소스코드/자격증명 추출`,
        action: `1. 웹서버에서 디렉토리 리스팅 비활성화:\n   Apache: Options -Indexes\n   Nginx: autoindex off;\n2. 해당 디렉토리에 index.html 파일 생성\n3. 불필요한 파일(테스트, 백업) 정리`,
      };
    }
    if (threat.title.includes("에러") || threat.title.includes("디버그")) {
      return {
        risk: `${url} — 에러 메시지, 스택 트레이스, 또는 디버그 정보가 외부에 노출되어 있습니다.`,
        attack: `1. 노출된 프레임워크/언어 버전에서 알려진 CVE 검색\n2. 파일 경로 정보로 디렉토리 트래버설 시도\n3. DB 연결 정보가 스택 트레이스에 포함된 경우 직접 접근`,
        action: `1. 프로덕션 환경에서 디버그 모드 비활성화 (display_errors=Off, DEBUG=False)\n2. 커스텀 에러 페이지 설정 (500, 404)\n3. phpinfo(), debug 엔드포인트 삭제\n4. 에러 로그는 서버 내부 파일로만 기록`,
      };
    }
    // 기밀 문서 + 기타
    return {
      risk: `${url} — ${threat.title}. Google 검색으로 해당 페이지/문서에 접근 가능합니다.${dorkQuery ? ` (탐지 쿼리: ${dorkQuery})` : ""}`,
      attack: `공격자가 문서에서 내부 조직 구조, 담당자 연락처, 시스템 정보를 수집하여 사회공학 공격(스피어 피싱)에 활용할 수 있습니다.`,
      action: `1. 해당 문서/페이지가 공개 의도인지 확인\n2. 비공개 문서라면 인증 필요 경로로 이동\n3. robots.txt로 크롤링 차단\n4. 오탐인 경우 false-positive 처리`,
    };
  }

  // ═══ GitHub Search ═══
  if (source === "github_search") {
    const repoUrl = repo ? `https://github.com/${repo}` : "";
    const isEnvExample = /\.example|\.sample|\.template/i.test(filePath);

    if (threat.severity === "critical") {
      return {
        risk: `GitHub 레포 ${repo}의 ${filePath}에서 실제 크레덴셜(비밀번호, API 키, DB 접속정보)이 탐지되었습니다.${matchedPattern ? ` 매칭된 패턴: "${matchedPattern}"` : ""}${snippet ? `\n노출 내용: ${snippet.slice(0, 150)}...` : ""}`,
        attack: `1. 공격자가 GitHub에서 "${matchedPattern || "password"}" 키워드로 레포 검색\n2. ${snippet.includes("password") || snippet.includes("PASSWORD") ? "비밀번호 추출 → 서비스 직접 로그인" : snippet.includes("api_key") || snippet.includes("API_KEY") ? "API 키 추출 → 외부 서비스(클라우드, 결제 등) 장악" : "자격증명 추출 → DB/서버 직접 접근"}\n3. git 히스토리에도 잔존하므로 파일 삭제만으로는 불충분`,
        action: `1. 노출된 자격증명 즉시 변경 (비밀번호 로테이션)\n2. ${repoUrl ? `레포 확인: ${repoUrl}` : "해당 레포"}에서 민감 파일 제거\n3. git 히스토리 정리: BFG Repo-Cleaner 또는 git filter-branch 사용\n4. GitHub Secret Scanning 활성화\n5. 비정상 접근 로그 확인 (이미 악용되었을 수 있음)`,
      };
    }
    if (isEnvExample) {
      return {
        risk: `${repo}/${filePath} — 환경변수 예시 파일이 공개 레포에 존재합니다.${matchedPattern ? ` 매칭 패턴: "${matchedPattern}"` : ""} 실제 키는 아니지만 설정 구조(DB URL, 인증 방식, 내부 서비스 주소)가 노출됩니다.`,
        attack: `1. 공격자가 설정 구조에서 DB 종류(MySQL/PostgreSQL), 인증 방식(OAuth/Keycloak), 내부 포트 파악\n2. 이 정보로 표적화된 공격 준비 (알려진 Keycloak CVE, DB 기본 포트 스캔 등)\n3. prod 환경에서 SSL=false, cookie_secure=false 같은 보안 미설정 발견 시 직접 악용`,
        action: `1. 예시 파일이므로 실제 키 유출은 아님 — 심각도 낮음\n2. 다만 prod 설정에서 SSL/TLS, Secure 쿠키, 시크릿 매니저 사용 여부 점검\n3. ${repoUrl ? `레포 확인: ${repoUrl}` : ""}\n4. 설정 구조 노출이 불편하면 .env.example 대신 README에 변수 목록만 문서화`,
      };
    }
    return {
      risk: `GitHub 레포 ${repo}의 ${filePath}에서 대상 도메인 관련 코드/문서가 발견되었습니다.${matchedPattern ? ` 매칭 패턴: "${matchedPattern}"` : ""}${snippet ? `\n내용: ${snippet.slice(0, 150)}` : ""}`,
      attack: `1. 공격자가 코드에서 내부 URL 패턴, API 엔드포인트, 기술 스택 파악\n2. 개발자 이메일/이름으로 사회공학 공격 (스피어 피싱) 준비\n3. 코드 로직 분석으로 비즈니스 로직 취약점 발견`,
      action: `1. ${repoUrl ? `레포 확인: ${repoUrl}` : "해당 레포"}에서 실제 민감 정보 포함 여부 수동 확인\n2. 단순 도메인 언급(이메일, URL 참조)이면 오탐 — false-positive 처리\n3. 실제 내부 코드/설정이면 레포 소유자에게 삭제 요청`,
    };
  }

  // ═══ Shodan ═══
  if (source === "shodan") {
    const cveId = sd.cve_id || threat.cve_id || "";
    const cvss = (sd.cvss as number) || 0;
    const product = descProduct || (sd.product as string) || "";
    const patchAction = descAction || "";

    if (threat.title.includes("추가 취약점") || threat.title.includes("추가 고위험")) {
      const cveCount = (sd.cve_count as number) || 0;
      const maxCvss = (sd.max_cvss as number) || 0;
      const cveSample = (sd.cve_sample as string[]) || [];
      return {
        risk: `IP ${ip}에서 CVSS 7.0+ 취약점 ${cveCount}건이 발견되었습니다 (최고 CVSS ${maxCvss.toFixed(1)}).${product ? ` 영향 소프트웨어: ${product}` : ""} Shodan이 배너를 분석하여 매핑한 결과입니다.${cveSample.length > 0 ? `\n주요 CVE: ${cveSample.slice(0, 5).join(", ")}` : ""}`,
        attack: `1. 공격자가 Shodan에서 IP ${ip} 검색 → 전체 CVE 목록 확인\n2. CVSS 9.0+ CVE에 대해 Metasploit/Nuclei 자동 익스플로잇 실행\n3. RCE 성공 시 서버 장악 → 내부 네트워크 피봇 → 데이터 탈취`,
        action: `1. ${product ? `${product}를 최신 안정 버전으로 업데이트` : "서버 소프트웨어 전체 업데이트"}\n2. Critical CVE부터 우선 패치 (CVSS ${maxCvss.toFixed(1)})\n3. WAF/IPS 시그니처 업데이트\n4. 불필요한 서비스 중지\n5. 패치 불가 시 네트워크 격리`,
      };
    }
    if (cveId) {
      let cvssLevel = "";
      let attackChain = "";
      if (cvss >= 9.0) {
        cvssLevel = "최고 위험 — 원격에서 인증 없이 시스템 완전 장악 가능";
        attackChain = `${cveId} 익스플로잇 → RCE/인증 우회 → 서버 장악 → 내부 네트워크 피봇 → 데이터 탈취`;
      } else if (cvss >= 7.0) {
        cvssLevel = "높은 위험 — 원격 공격자가 심각한 영향을 미칠 수 있음";
        attackChain = `${cveId} 익스플로잇 → 서비스 거부/정보 유출 → 2차 공격 준비`;
      } else {
        cvssLevel = "중간 위험 — 특정 조건에서 악용 가능";
        attackChain = `${cveId}를 공격 체인 일부로 활용 → 권한 상승 또는 정보 수집`;
      }
      return {
        risk: `IP ${ip}에서 ${cveId} (CVSS ${cvss.toFixed(1)}) 취약점 발견.${product ? ` 영향: ${product}.` : ""} ${cvssLevel}.${descImpact ? `\n${descImpact}` : ""}`,
        attack: `1. 공격자가 Shodan에서 "${cveId}" 필터로 취약 서버 목록 확보\n2. ${attackChain}\n3. 자동화 도구(Metasploit, Nuclei)로 대량 공격 가능`,
        action: patchAction
          ? `1. ${patchAction}\n2. NVD에서 ${cveId} 상세 정보 확인: https://nvd.nist.gov/vuln/detail/${cveId}\n3. 패치 전 WAF/IPS 시그니처 차단\n4. 외부 노출 필요성 재검토`
          : `1. ${product ? `${product}를` : "해당 서비스를"} 최신 버전으로 업데이트\n2. NVD에서 ${cveId} 패치 가이드 확인: https://nvd.nist.gov/vuln/detail/${cveId}\n3. WAF/IPS에서 ${cveId} 시그니처 차단\n4. 외부 노출 불필요 시 방화벽 차단`,
      };
    }
    // 포트/서비스 노출
    const port = sd.port || "";
    const portRisks: Record<number, string> = {
      22: "SSH — 브루트포스 공격 대상. 봇넷이 24시간 자동 스캔",
      23: "Telnet — 평문 전송, 인증 취약. 즉시 비활성화 필요",
      21: "FTP — 평문 전송. SFTP로 교체 필요",
      3306: "MySQL — DB 직접 접근 가능. 데이터 전체 탈취 위험",
      5432: "PostgreSQL — DB 직접 접근 가능",
      6379: "Redis — 기본 인증 없음. 메모리 데이터 전체 노출",
      27017: "MongoDB — 무인증 접근 시 전체 DB 덤프 가능",
      3389: "RDP — 원격 데스크톱. 랜섬웨어 감염 경로 1위",
    };
    const portDetail = portRisks[Number(port)] || `포트 ${port} 노출`;
    return {
      risk: `IP ${ip}에서 ${portDetail}가 외부에 노출되어 있습니다.${product ? ` (${product})` : ""}`,
      attack: `1. 공격자가 Shodan/Censys에서 "port:${port}" 필터로 대상 발견\n2. ${Number(port) === 3306 || Number(port) === 5432 || Number(port) === 27017 ? `DB 클라이언트로 직접 연결 시도 → 기본 계정/약한 비밀번호로 로그인 → 데이터 덤프` : Number(port) === 6379 ? `redis-cli로 무인증 연결 → KEYS * → 전체 데이터 탈취 또는 config set으로 웹셸 작성` : Number(port) === 22 || Number(port) === 3389 ? `자동화 브루트포스(Hydra, Medusa) → 약한 비밀번호 크래킹 → 서버 장악` : `서비스 버전 확인 → 알려진 CVE 익스플로잇 시도`}`,
      action: `1. 포트 ${port}가 외부 노출 필수인지 검토 — 불필요하면 방화벽에서 차단\n2. ${Number(port) === 22 ? "SSH: 패스워드 로그인 비활성화, 키 인증만 허용, fail2ban 적용" : Number(port) === 3389 ? "RDP: VPN 뒤로 이동, NLA(Network Level Authentication) 활성화" : Number(port) === 3306 || Number(port) === 5432 ? "DB: bind-address를 127.0.0.1로 제한, 원격 접근은 SSH 터널로만" : Number(port) === 6379 ? "Redis: requirepass 설정, bind 127.0.0.1, rename-command으로 위험 명령 비활성화" : "해당 서비스를 최신 버전으로 업데이트 + 접근 제한"}\n3. 기본 계정 비밀번호 변경\n4. 접근 로그 모니터링 설정`,
    };
  }

  // ═══ Fallback ═══
  return {
    risk: `${threat.title}${desc ? `. ${desc.slice(0, 200)}` : ""}`,
    attack: "위협 유형에 따른 구체적 시나리오는 상세 데이터를 확인해주세요.",
    action: "1. 탐지된 내용의 실제 위험도를 수동으로 검토\n2. 오탐인 경우 false-positive 처리\n3. 실제 위협인 경우 담당 부서에 보고",
  };
}

function SectionHeader({
  icon: Icon,
  label,
  color,
}: {
  icon: typeof AlertTriangle;
  label: string;
  color: string;
}) {
  return (
    <div className="flex items-center gap-2 mb-2">
      <Icon size={14} style={{ color }} />
      <span
        className="text-[11px] font-semibold uppercase tracking-widest"
        style={{ color, fontFamily: "var(--font-display)" }}
      >
        {label}
      </span>
    </div>
  );
}

/* ── Action Labels (Korean) ── */
const ACTION_LABELS: Record<string, string> = {
  threat_resolve: "해결 처리",
  threat_unresolve: "해결 취소",
  threat_false_positive: "오탐 처리",
  threat_escalate: "에스컬레이션",
  threat_severity_change: "심각도 변경",
  incident_note_add: "노트 추가",
};

const ACTION_ICONS: Record<string, typeof CheckCircle> = {
  threat_resolve: CheckCircle,
  threat_unresolve: XCircle,
  threat_false_positive: AlertTriangle,
  threat_escalate: ArrowUpCircle,
  threat_severity_change: AlertCircle,
  incident_note_add: MessageSquare,
};

const NOTE_TYPE_OPTIONS = [
  { value: "analysis", label: "분석" },
  { value: "remediation", label: "대응" },
  { value: "escalation", label: "에스컬레이션" },
  { value: "observation", label: "관찰" },
];

const NOTE_TYPE_COLORS: Record<string, string> = {
  analysis: "var(--color-info)",
  remediation: "var(--color-low)",
  escalation: "var(--color-critical)",
  observation: "var(--color-medium)",
};

/* ── Management Action Buttons ── */
function ThreatActions({ threat, onRefresh, isAdmin }: { threat: Threat; onRefresh: () => void; isAdmin: boolean }) {
  const { toast } = useToast();
  const [activeForm, setActiveForm] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [escalateTo, setEscalateTo] = useState("");
  const [newSeverity, setNewSeverity] = useState("high");
  const [loading, setLoading] = useState(false);

  const resetForm = () => {
    setActiveForm(null);
    setReason("");
    setEscalateTo("");
    setNewSeverity("high");
  };

  const handleAction = async (action: () => Promise<unknown>, successMsg: string) => {
    if (!reason.trim()) {
      toast("사유를 입력해주세요.", "warning");
      return;
    }
    setLoading(true);
    try {
      await action();
      toast(successMsg, "success");
      resetForm();
      onRefresh();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "작업 실패";
      toast(msg, "error");
    } finally {
      setLoading(false);
    }
  };

  const btnBase =
    "px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider border transition-all duration-150 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5";
  const btnStyle = { borderRadius: 0, fontFamily: "var(--font-display)" };

  if (!isAdmin) return null;

  return (
    <div className="border-t border-[var(--color-border)] pt-4">
      <SectionHeader icon={Shield} label="MANAGEMENT ACTIONS" color="var(--color-text-dim)" />

      {/* Button Row */}
      <div className="flex flex-wrap gap-2 mb-3">
        {threat.resolved_at ? (
          <button
            className={btnBase}
            style={{
              ...btnStyle,
              borderColor: "var(--color-high)",
              color: "var(--color-high)",
              background: activeForm === "unresolve" ? "color-mix(in srgb, var(--color-high) 10%, transparent)" : "transparent",
            }}
            onClick={() => setActiveForm(activeForm === "unresolve" ? null : "unresolve")}
          >
            <XCircle size={13} /> UNRESOLVE
          </button>
        ) : (
          <button
            className={btnBase}
            style={{
              ...btnStyle,
              borderColor: "var(--color-low)",
              color: "var(--color-low)",
              background: activeForm === "resolve" ? "color-mix(in srgb, var(--color-low) 10%, transparent)" : "transparent",
            }}
            onClick={() => setActiveForm(activeForm === "resolve" ? null : "resolve")}
          >
            <CheckCircle size={13} /> RESOLVE
          </button>
        )}
        <button
          className={btnBase}
          style={{
            ...btnStyle,
            borderColor: "var(--color-medium)",
            color: "var(--color-medium)",
            background: activeForm === "false_positive" ? "color-mix(in srgb, var(--color-medium) 10%, transparent)" : "transparent",
          }}
          onClick={() => setActiveForm(activeForm === "false_positive" ? null : "false_positive")}
        >
          <AlertTriangle size={13} /> FALSE POSITIVE
        </button>
        <button
          className={btnBase}
          style={{
            ...btnStyle,
            borderColor: "var(--color-critical)",
            color: "var(--color-critical)",
            background: activeForm === "escalate" ? "color-mix(in srgb, var(--color-critical) 10%, transparent)" : "transparent",
          }}
          onClick={() => setActiveForm(activeForm === "escalate" ? null : "escalate")}
        >
          <ArrowUpCircle size={13} /> ESCALATE
        </button>
        <button
          className={btnBase}
          style={{
            ...btnStyle,
            borderColor: "var(--color-info)",
            color: "var(--color-info)",
            background: activeForm === "severity" ? "color-mix(in srgb, var(--color-info) 10%, transparent)" : "transparent",
          }}
          onClick={() => setActiveForm(activeForm === "severity" ? null : "severity")}
        >
          <Activity size={13} /> CHANGE SEVERITY
        </button>
      </div>

      {/* Inline Forms */}
      {activeForm && (
        <div
          className="p-3 border border-[var(--color-border)] space-y-2"
          style={{ borderRadius: 0, background: "var(--color-bg)" }}
        >
          <textarea
            className="w-full px-3 py-2 text-sm border border-[var(--color-border)] bg-[var(--color-surface)] text-[var(--color-text)] placeholder-[var(--color-text-muted)] resize-none focus:outline-none focus:border-[var(--color-primary)]"
            style={{ borderRadius: 0, fontFamily: "var(--font-body)" }}
            rows={2}
            placeholder="사유 입력..."
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          {activeForm === "escalate" && (
            <input
              className="w-full px-3 py-2 text-sm border border-[var(--color-border)] bg-[var(--color-surface)] text-[var(--color-text)] placeholder-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-primary)]"
              style={{ borderRadius: 0, fontFamily: "var(--font-body)" }}
              placeholder="에스컬레이트 대상 (예: CERT팀, 보안팀장)"
              value={escalateTo}
              onChange={(e) => setEscalateTo(e.target.value)}
            />
          )}
          {activeForm === "severity" && (
            <select
              className="px-3 py-2 text-sm border border-[var(--color-border)] bg-[var(--color-surface)] text-[var(--color-text)] focus:outline-none focus:border-[var(--color-primary)]"
              style={{ borderRadius: 0, fontFamily: "var(--font-display)" }}
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value)}
            >
              <option value="critical">CRITICAL</option>
              <option value="high">HIGH</option>
              <option value="medium">MEDIUM</option>
            </select>
          )}
          <div className="flex gap-2">
            <button
              className={btnBase}
              style={{ ...btnStyle, borderColor: "var(--color-primary)", color: "var(--color-primary)" }}
              disabled={loading}
              onClick={() => {
                if (activeForm === "resolve") handleAction(() => resolveThreat(threat.id, reason), "위협이 해결 처리되었습니다.");
                else if (activeForm === "unresolve") handleAction(() => unresolveThreat(threat.id, reason), "해결이 취소되었습니다.");
                else if (activeForm === "false_positive") handleAction(() => markFalsePositive(threat.id, reason), "오탐으로 처리되었습니다.");
                else if (activeForm === "escalate") handleAction(() => escalateThreat(threat.id, reason, "admin", escalateTo || undefined), "에스컬레이션되었습니다.");
                else if (activeForm === "severity") handleAction(() => changeSeverity(threat.id, newSeverity, reason), "심각도가 변경되었습니다.");
              }}
            >
              {loading && <Loader2 size={13} className="animate-spin" />}
              {loading ? "처리 중..." : "확인"}
            </button>
            <button
              className={btnBase}
              style={{ ...btnStyle, borderColor: "var(--color-border)", color: "var(--color-text-dim)" }}
              onClick={resetForm}
              disabled={loading}
            >
              취소
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

/* ── Incident Notes Section ── */
function IncidentNotesSection({ threatId, isAdmin }: { threatId: number; isAdmin: boolean }) {
  const { toast } = useToast();
  const [expanded, setExpanded] = useState(false);
  const [notes, setNotes] = useState<IncidentNote[]>([]);
  const [loadingNotes, setLoadingNotes] = useState(false);
  const [content, setContent] = useState("");
  const [noteType, setNoteType] = useState("analysis");
  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<number | null>(null);

  const fetchNotes = useCallback(async () => {
    setLoadingNotes(true);
    try {
      const data = await listNotes(threatId);
      setNotes(data);
    } catch {
      toast("노트 로드 실패", "error");
    } finally {
      setLoadingNotes(false);
    }
  }, [threatId, toast]);

  useEffect(() => {
    if (expanded) fetchNotes();
  }, [expanded, fetchNotes]);

  const handleAddNote = async () => {
    if (!content.trim()) {
      toast("내용을 입력해주세요.", "warning");
      return;
    }
    setSubmitting(true);
    try {
      await addNote(threatId, content, noteType);
      toast("노트가 추가되었습니다.", "success");
      setContent("");
      await fetchNotes();
    } catch {
      toast("노트 추가 실패", "error");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteNote = async (noteId: number) => {
    setDeletingId(noteId);
    try {
      await deleteNote(threatId, noteId);
      toast("노트가 삭제되었습니다.", "success");
      setNotes((prev) => prev.filter((n) => n.id !== noteId));
    } catch {
      toast("노트 삭제 실패", "error");
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="border-t border-[var(--color-border)] pt-4">
      <button
        className="flex items-center gap-2 w-full text-left group"
        onClick={() => setExpanded(!expanded)}
      >
        <MessageSquare size={14} style={{ color: "var(--color-info)" }} />
        <span
          className="text-[11px] font-semibold uppercase tracking-widest"
          style={{ color: "var(--color-info)", fontFamily: "var(--font-display)" }}
        >
          INCIDENT NOTES
        </span>
        <span
          className="px-1.5 py-0.5 text-[10px] font-bold"
          style={{
            color: "var(--color-info)",
            background: "color-mix(in srgb, var(--color-info) 15%, transparent)",
            border: "1px solid color-mix(in srgb, var(--color-info) 30%, transparent)",
            borderRadius: 0,
            fontFamily: "var(--font-display)",
          }}
        >
          {notes.length}
        </span>
        <span className="ml-auto">
          {expanded ? (
            <ChevronUp size={14} className="text-[var(--color-text-dim)]" />
          ) : (
            <ChevronDown size={14} className="text-[var(--color-text-dim)]" />
          )}
        </span>
      </button>

      {expanded && (
        <div className="mt-3 space-y-3 animate-fade-in">
          {loadingNotes ? (
            <div className="flex items-center gap-2 text-xs text-[var(--color-text-dim)]">
              <Loader2 size={14} className="animate-spin" /> 로딩 중...
            </div>
          ) : (
            <>
              {notes.length === 0 && (
                <p className="text-xs text-[var(--color-text-dim)]">등록된 노트가 없습니다.</p>
              )}
              {notes.map((note) => (
                <div
                  key={note.id}
                  className="p-3 border border-[var(--color-border)] group/note"
                  style={{ borderRadius: 0, background: "var(--color-bg)" }}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-medium text-[var(--color-text)]">{note.author}</span>
                      <span
                        className="px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider"
                        style={{
                          color: NOTE_TYPE_COLORS[note.note_type] ?? "var(--color-text-dim)",
                          background: `color-mix(in srgb, ${NOTE_TYPE_COLORS[note.note_type] ?? "var(--color-text-dim)"} 12%, transparent)`,
                          border: `1px solid color-mix(in srgb, ${NOTE_TYPE_COLORS[note.note_type] ?? "var(--color-text-dim)"} 25%, transparent)`,
                          borderRadius: 0,
                          fontFamily: "var(--font-display)",
                        }}
                      >
                        {NOTE_TYPE_OPTIONS.find((o) => o.value === note.note_type)?.label ?? note.note_type}
                      </span>
                      <span className="text-[10px] text-[var(--color-text-muted)] font-mono">
                        {new Date(note.created_at).toLocaleString("ko-KR")}
                      </span>
                    </div>
                    {isAdmin && (
                      <button
                        className="opacity-0 group-hover/note:opacity-100 transition-opacity text-[var(--color-text-muted)] hover:text-[var(--color-critical)]"
                        onClick={() => handleDeleteNote(note.id)}
                        disabled={deletingId === note.id}
                        title="삭제"
                      >
                        {deletingId === note.id ? (
                          <Loader2 size={13} className="animate-spin" />
                        ) : (
                          <Trash2 size={13} />
                        )}
                      </button>
                    )}
                  </div>
                  <p className="text-sm text-[var(--color-text)] leading-relaxed whitespace-pre-wrap">{note.content}</p>
                </div>
              ))}
            </>
          )}

          {/* Add Note Form */}
          {isAdmin && (
            <div
              className="p-3 border border-[var(--color-border)] space-y-2"
              style={{ borderRadius: 0, background: "var(--color-bg)" }}
            >
              <div
                className="text-[10px] font-semibold uppercase tracking-widest text-[var(--color-text-muted)] mb-1"
                style={{ fontFamily: "var(--font-display)" }}
              >
                ADD NOTE
              </div>
              <textarea
                className="w-full px-3 py-2 text-sm border border-[var(--color-border)] bg-[var(--color-surface)] text-[var(--color-text)] placeholder-[var(--color-text-muted)] resize-none focus:outline-none focus:border-[var(--color-primary)]"
                style={{ borderRadius: 0, fontFamily: "var(--font-body)" }}
                rows={2}
                placeholder="노트 내용 입력..."
                value={content}
                onChange={(e) => setContent(e.target.value)}
              />
              <div className="flex gap-2 items-center">
                <select
                  className="px-2 py-1.5 text-xs border border-[var(--color-border)] bg-[var(--color-surface)] text-[var(--color-text)] focus:outline-none focus:border-[var(--color-primary)]"
                  style={{ borderRadius: 0, fontFamily: "var(--font-display)" }}
                  value={noteType}
                  onChange={(e) => setNoteType(e.target.value)}
                >
                  {NOTE_TYPE_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>{o.label.toUpperCase()}</option>
                  ))}
                </select>
                <button
                  className="px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider border border-[var(--color-primary)] text-[var(--color-primary)] flex items-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed transition-all duration-150"
                  style={{ borderRadius: 0, fontFamily: "var(--font-display)" }}
                  disabled={submitting || !content.trim()}
                  onClick={handleAddNote}
                >
                  {submitting ? <Loader2 size={13} className="animate-spin" /> : <Send size={13} />}
                  {submitting ? "저장 중..." : "저장"}
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ── Audit Trail Section ── */
function AuditTrailSection({ threatId }: { threatId: number }) {
  const { toast } = useToast();
  const [expanded, setExpanded] = useState(false);
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(false);

  const fetchAudit = useCallback(async () => {
    setLoading(true);
    try {
      const data = await getThreatAuditLog(threatId);
      setEntries(data);
    } catch {
      toast("감사 로그 로드 실패", "error");
    } finally {
      setLoading(false);
    }
  }, [threatId, toast]);

  useEffect(() => {
    if (expanded) fetchAudit();
  }, [expanded, fetchAudit]);

  return (
    <div className="border-t border-[var(--color-border)] pt-4">
      <button
        className="flex items-center gap-2 w-full text-left group"
        onClick={() => setExpanded(!expanded)}
      >
        <Clock size={14} style={{ color: "var(--color-text-muted)" }} />
        <span
          className="text-[11px] font-semibold uppercase tracking-widest"
          style={{ color: "var(--color-text-muted)", fontFamily: "var(--font-display)" }}
        >
          AUDIT TRAIL
        </span>
        <span
          className="px-1.5 py-0.5 text-[10px] font-bold"
          style={{
            color: "var(--color-text-muted)",
            background: "color-mix(in srgb, var(--color-text-muted) 15%, transparent)",
            border: "1px solid color-mix(in srgb, var(--color-text-muted) 30%, transparent)",
            borderRadius: 0,
            fontFamily: "var(--font-display)",
          }}
        >
          {entries.length}
        </span>
        <span className="ml-auto">
          {expanded ? (
            <ChevronUp size={14} className="text-[var(--color-text-dim)]" />
          ) : (
            <ChevronDown size={14} className="text-[var(--color-text-dim)]" />
          )}
        </span>
      </button>

      {expanded && (
        <div className="mt-3 animate-fade-in">
          {loading ? (
            <div className="flex items-center gap-2 text-xs text-[var(--color-text-dim)]">
              <Loader2 size={14} className="animate-spin" /> 로딩 중...
            </div>
          ) : entries.length === 0 ? (
            <p className="text-xs text-[var(--color-text-dim)]">감사 로그가 없습니다.</p>
          ) : (
            <div className="space-y-0">
              {entries.map((entry, idx) => {
                const ActionIcon = ACTION_ICONS[entry.action] ?? Clock;
                const label = ACTION_LABELS[entry.action] ?? entry.action;
                return (
                  <div
                    key={entry.id}
                    className="flex items-start gap-3 py-2.5 relative"
                    style={{
                      borderBottom: idx < entries.length - 1 ? "1px solid rgba(68, 71, 77, 0.15)" : "none",
                    }}
                  >
                    {/* Timeline dot */}
                    <div
                      className="flex-shrink-0 w-6 h-6 flex items-center justify-center border border-[var(--color-border)]"
                      style={{ borderRadius: 0, background: "var(--color-bg)" }}
                    >
                      <ActionIcon size={12} style={{ color: "var(--color-text-muted)" }} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-0.5">
                        <span
                          className="text-xs font-semibold uppercase tracking-wider"
                          style={{ fontFamily: "var(--font-display)", color: "var(--color-text)" }}
                        >
                          {label}
                        </span>
                        <span className="text-[10px] text-[var(--color-text-muted)]">by</span>
                        <span className="text-xs font-medium text-[var(--color-text)]">{entry.actor}</span>
                      </div>
                      {entry.detail && (
                        <p className="text-xs text-[var(--color-text-dim)] leading-relaxed">{entry.detail}</p>
                      )}
                      <span className="text-[10px] text-[var(--color-text-muted)] font-mono mt-0.5 inline-block">
                        {new Date(entry.created_at).toLocaleString("ko-KR")}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function CVEEnrichment({ cveId }: { cveId: string }) {
  const [cveData, setCveData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    getCVEDetail(cveId)
      .then(setCveData)
      .catch((e) => setError(e?.response?.status === 429 ? "NVD API 요청 제한 초과" : "CVE 정보 로드 실패"))
      .finally(() => setLoading(false));
  }, [cveId]);

  if (loading) return (
    <div className="text-xs text-[var(--color-text-muted)] py-2">NVD에서 CVE 상세 정보 로딩 중...</div>
  );
  if (error || !cveData) return null;

  const impactLabels: Record<string, string> = {
    NETWORK: "네트워크 (원격)",
    ADJACENT_NETWORK: "인접 네트워크",
    LOCAL: "로컬",
    PHYSICAL: "물리적",
    LOW: "낮음",
    HIGH: "높음",
    NONE: "없음",
    REQUIRED: "필요",
    UNCHANGED: "변경 없음",
    CHANGED: "변경됨",
  };
  const t = (v: string) => impactLabels[v] || v || "—";

  return (
    <div className="space-y-4">
      {/* CVE Description */}
      <div
        className="p-4 border border-[var(--color-border)]"
        style={{ borderRadius: 0, borderLeft: "2px solid var(--color-info)", background: "rgba(0, 218, 243, 0.04)" }}
      >
        <SectionHeader icon={Info} label="CVE DESCRIPTION (NVD)" color="var(--color-info)" />
        <p className="text-sm leading-relaxed text-[var(--color-text)]">{cveData.description}</p>
        <div className="flex gap-4 mt-3 text-xs text-[var(--color-text-muted)]">
          <span>공개: {cveData.published ? new Date(cveData.published).toLocaleDateString("ko-KR") : "—"}</span>
          <span>수정: {cveData.last_modified ? new Date(cveData.last_modified).toLocaleDateString("ko-KR") : "—"}</span>
        </div>
      </div>

      {/* CVSS Vector Breakdown */}
      {cveData.cvss_score != null && (
        <div className="p-4 border border-[var(--color-border)]" style={{ borderRadius: 0, background: "var(--color-bg)" }}>
          <SectionHeader icon={Shield} label="CVSS VECTOR BREAKDOWN" color="var(--color-text-dim)" />
          <div className="grid grid-cols-4 gap-3 mt-2">
            {[
              { label: "ATTACK VECTOR", value: t(cveData.attack_vector) },
              { label: "COMPLEXITY", value: t(cveData.attack_complexity) },
              { label: "PRIVILEGES", value: t(cveData.privileges_required) },
              { label: "USER INTERACTION", value: t(cveData.user_interaction) },
            ].map((item) => (
              <div key={item.label} className="p-2 border border-[var(--color-border)]" style={{ borderRadius: 0, background: "var(--color-surface)" }}>
                <div className="text-xs font-medium text-[var(--color-text)]">{item.value}</div>
                <div className="text-[9px] text-[var(--color-text-muted)] uppercase tracking-wider mt-0.5" style={{ fontFamily: "var(--font-display)" }}>{item.label}</div>
              </div>
            ))}
          </div>
          <div className="grid grid-cols-3 gap-3 mt-3">
            {[
              { label: "CONFIDENTIALITY", value: t(cveData.confidentiality_impact), color: cveData.confidentiality_impact === "HIGH" ? "var(--color-critical)" : "var(--color-text)" },
              { label: "INTEGRITY", value: t(cveData.integrity_impact), color: cveData.integrity_impact === "HIGH" ? "var(--color-critical)" : "var(--color-text)" },
              { label: "AVAILABILITY", value: t(cveData.availability_impact), color: cveData.availability_impact === "HIGH" ? "var(--color-critical)" : "var(--color-text)" },
            ].map((item) => (
              <div key={item.label} className="p-2 border border-[var(--color-border)]" style={{ borderRadius: 0, background: "var(--color-surface)" }}>
                <div className="text-xs font-medium" style={{ color: item.color }}>{item.value}</div>
                <div className="text-[9px] text-[var(--color-text-muted)] uppercase tracking-wider mt-0.5" style={{ fontFamily: "var(--font-display)" }}>{item.label}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Affected Software */}
      {cveData.affected_software?.length > 0 && (
        <div className="p-4 border border-[var(--color-border)]" style={{ borderRadius: 0, background: "var(--color-bg)" }}>
          <SectionHeader icon={Server} label="AFFECTED SOFTWARE" color="var(--color-text-dim)" />
          <div className="space-y-1 mt-2">
            {cveData.affected_software.map((sw: any, i: number) => (
              <div key={i} className="flex gap-3 text-xs py-1 border-b border-[var(--color-border)] last:border-0">
                <span className="text-[var(--color-primary)] font-medium w-28">{sw.vendor}</span>
                <span className="text-[var(--color-text)] font-mono">{sw.product}</span>
                <span className="text-[var(--color-text-muted)]">{sw.version_range}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* References */}
      {cveData.references?.length > 0 && (
        <div className="p-4 border border-[var(--color-border)]" style={{ borderRadius: 0, background: "var(--color-bg)" }}>
          <SectionHeader icon={ExternalLink} label="REFERENCES" color="var(--color-text-dim)" />
          <div className="space-y-1 mt-2">
            {cveData.references.map((ref: any, i: number) => (
              <a key={i} href={safeHref(ref.url)} target="_blank" rel="noreferrer"
                className="block text-xs text-[var(--color-info)] hover:underline truncate font-mono py-0.5">
                {ref.url}
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function ThreatDetail({ threat, onRefresh, isAdmin }: { threat: Threat; onRefresh: () => void; isAdmin: boolean }) {
  const analysis = analyzeThreat(threat);
  const cveId = threat.cve_id || (threat.source_data?.cve_id as string | undefined);

  return (
    <div className="p-5 border-t border-[var(--color-border)] space-y-5 animate-fade-in">
      {/* CVE Enrichment from NVD — shown first if CVE exists */}
      {cveId && <CVEEnrichment cveId={cveId} />}

      {/* Risk Analysis + Mitigation side by side */}
      <div className="grid grid-cols-2 gap-4">
        <div
          className="p-4 border border-[var(--color-border)]"
          style={{
            borderRadius: 0,
            borderLeft: "2px solid var(--color-critical)",
            background: "var(--color-critical-bg)",
          }}
        >
          <SectionHeader icon={AlertTriangle} label="RISK ANALYSIS" color="var(--color-critical)" />
          <p className="text-sm leading-relaxed text-[var(--color-text)]">{analysis.risk}</p>
        </div>
        <div
          className="p-4 border border-[var(--color-border)]"
          style={{
            borderRadius: 0,
            borderLeft: "2px solid var(--color-low)",
            background: "var(--color-low-bg)",
          }}
        >
          <SectionHeader icon={ShieldCheck} label="MITIGATION PLAN" color="var(--color-low)" />
          <div className="text-sm leading-relaxed whitespace-pre-line text-[var(--color-text)]">{analysis.action}</div>
        </div>
      </div>

      {/* Attack Scenario */}
      <div
        className="p-4 border border-[var(--color-border)]"
        style={{
          borderRadius: 0,
          borderLeft: "2px solid var(--color-high)",
          background: "var(--color-high-bg)",
        }}
      >
        <SectionHeader icon={Crosshair} label="ATTACK SCENARIO" color="var(--color-high)" />
        <p className="text-sm leading-relaxed text-[var(--color-text)]">{analysis.attack}</p>
      </div>

      {/* Detection Source (Raw Data) */}
      <div
        className="p-4 border border-[var(--color-border)]"
        style={{ borderRadius: 0, background: "var(--color-bg)" }}
      >
        <SectionHeader icon={FileText} label="RAW DETECTION DATA" color="var(--color-text-dim)" />
        <p className="text-sm mb-3">{threat.description || "설명 없음"}</p>
        {threat.source_data && (
          <div className="space-y-2 pt-3 border-t border-[var(--color-border)]">
            {!!threat.source_data.url && (
              <div className="flex gap-2 text-xs">
                <span className="text-[var(--color-text-muted)] flex-shrink-0 uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>URL:</span>
                <a href={safeHref(threat.source_data.url)} target="_blank" rel="noreferrer"
                  className="text-[var(--color-info)] hover:underline break-all font-mono">
                  {String(threat.source_data.url)}
                </a>
              </div>
            )}
            {!!threat.source_data.snippet && (
              <div className="text-xs">
                <span className="text-[var(--color-text-muted)] uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>CONTENT:</span>
                <div
                  className="mt-1 p-3 font-mono text-[var(--color-text)] overflow-auto whitespace-pre-wrap break-all border border-[var(--color-border)]"
                  style={{ borderRadius: 0, background: "var(--color-surface)", minHeight: "3rem", maxHeight: "12rem", resize: "vertical" }}
                >
                  {String(threat.source_data.snippet)}
                </div>
              </div>
            )}
            {!!threat.source_data.dork_query && (
              <div className="flex gap-2 text-xs">
                <span className="text-[var(--color-text-muted)] flex-shrink-0 uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>QUERY:</span>
                <code
                  className="text-[var(--color-high)] font-mono bg-[var(--color-surface)] px-1.5 py-0.5 border border-[var(--color-border)]"
                  style={{ borderRadius: 0 }}
                >
                  {String(threat.source_data.dork_query)}
                </code>
              </div>
            )}
            {!!threat.source_data.repo && (
              <div className="flex gap-2 text-xs">
                <span className="text-[var(--color-text-muted)] flex-shrink-0 uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>REPO:</span>
                {safeGitHubRepo(threat.source_data.repo) ? (
                  <a href={`https://github.com/${safeGitHubRepo(threat.source_data.repo)}`} target="_blank" rel="noreferrer"
                    className="text-[var(--color-info)] hover:underline font-mono">
                    {String(threat.source_data.repo)}
                  </a>
                ) : (
                  <span className="font-mono">{String(threat.source_data.repo)}</span>
                )}
              </div>
            )}
            {!!threat.source_data.file_path && (
              <div className="flex gap-2 text-xs">
                <span className="text-[var(--color-text-muted)] flex-shrink-0 uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>FILE:</span>
                <span className="font-mono">{String(threat.source_data.file_path)}</span>
              </div>
            )}
            {!!threat.source_data.matched_pattern && (
              <div className="flex gap-2 text-xs">
                <span className="text-[var(--color-text-muted)] flex-shrink-0 uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>PATTERN:</span>
                <code
                  className="text-[var(--color-critical)] font-mono bg-[var(--color-surface)] px-1.5 py-0.5 border border-[var(--color-border)]"
                  style={{ borderRadius: 0 }}
                >
                  {String(threat.source_data.matched_pattern)}
                </code>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Scoring Breakdown */}
      <div>
        <SectionHeader icon={Calculator} label="SCORING BREAKDOWN" color="var(--color-text-dim)" />
        <div className="grid grid-cols-4 gap-3">
          {[
            { label: "BASE SCORE", value: String(threat.base_deduction) },
            { label: "EXPLOIT MULT", value: `x${threat.exploit_multiplier}` },
            { label: "STALENESS MULT", value: `x${threat.staleness_multiplier}` },
            { label: "FINAL DEDUCTION", value: `-${threat.final_deduction}`, highlight: true },
          ].map((item) => (
            <div
              key={item.label}
              className="p-3 border"
              style={{
                borderRadius: 0,
                background: item.highlight ? "var(--color-surface-elevated)" : "var(--color-bg)",
                borderColor: item.highlight ? SEVERITY_COLORS[threat.severity] ?? "var(--color-border)" : "var(--color-border)",
              }}
            >
              <div
                className="text-lg font-bold metric-value"
                style={item.highlight ? { color: SEVERITY_COLORS[threat.severity] } : undefined}
              >
                {item.value}
              </div>
              <div className="text-[10px] text-[var(--color-text-muted)] uppercase tracking-wider mt-1" style={{ fontFamily: "var(--font-display)" }}>
                {item.label}
              </div>
            </div>
          ))}
        </div>
        <div
          className="mt-2 px-3 py-1.5 bg-[var(--color-bg)] border border-[var(--color-border)] font-mono text-xs text-[var(--color-text-dim)] inline-block"
          style={{ borderRadius: 0 }}
        >
          {threat.base_deduction} x {threat.exploit_multiplier} x {threat.staleness_multiplier} = {threat.final_deduction}
        </div>
      </div>

      {/* Detection Metadata */}
      <div>
        <SectionHeader icon={Database} label="DETECTION METADATA" color="var(--color-text-dim)" />
        <div className="grid grid-cols-3 gap-3">
          <div
            className="p-3 bg-[var(--color-bg)] border border-[var(--color-border)] space-y-2 text-sm"
            style={{ borderRadius: 0 }}
          >
            <div className="flex justify-between">
              <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>SOURCE</span>
              <span className="font-medium font-mono">{threat.source}</span>
            </div>
            <div className="flex justify-between items-center">
              <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>CONFIDENCE</span>
              <ConfidenceBadge confidence={threat.confidence} />
            </div>
          </div>
          <div
            className="p-3 bg-[var(--color-bg)] border border-[var(--color-border)] space-y-2 text-sm"
            style={{ borderRadius: 0 }}
          >
            <div className="flex justify-between">
              <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>DETECTED</span>
              <span className="text-xs font-mono">{new Date(threat.detected_at).toLocaleString("ko-KR")}</span>
            </div>
            {threat.resolved_at ? (
              <div className="flex justify-between">
                <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>RESOLVED</span>
                <span className="text-xs font-mono">{new Date(threat.resolved_at).toLocaleString("ko-KR")}</span>
              </div>
            ) : (
              <div className="flex justify-between">
                <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>STATUS</span>
                <span className="text-xs text-[var(--color-high)] font-medium uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>UNRESOLVED</span>
              </div>
            )}
          </div>
          <div
            className="p-3 bg-[var(--color-bg)] border border-[var(--color-border)] space-y-2 text-sm"
            style={{ borderRadius: 0 }}
          >
            <div className="flex justify-between">
              <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>ASSET ID</span>
              <span className="font-mono">#{threat.asset_id}</span>
            </div>
            {threat.cve_id && (
              <div className="flex justify-between">
                <span className="text-[var(--color-text-muted)] text-xs uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>CVE</span>
                <span className="text-[var(--color-high)] font-mono text-xs">{threat.cve_id}</span>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Incident Notes */}
      <IncidentNotesSection threatId={threat.id} isAdmin={isAdmin} />

      {/* Audit Trail */}
      <AuditTrailSection threatId={threat.id} />

      {/* Management Actions */}
      <ThreatActions threat={threat} onRefresh={onRefresh} isAdmin={isAdmin} />
    </div>
  );
}

export default function Threats() {
  const { isAdmin } = useAccessMode();
  const [page, setPage] = useState(1);
  const [severityFilter, setSeverityFilter] = useState("");
  const [unresolvedOnly, setUnresolvedOnly] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const summaryFetcher = useCallback(() => getDashboardSummary(), []);
  const { data: summary } = useApi(summaryFetcher);

  const threatsFetcher = useCallback(
    () => listThreats({ page, size: 15, severity: severityFilter || undefined }),
    [page, severityFilter, unresolvedOnly]
  );
  const { data: threatsData, loading, refetch } = useApi(threatsFetcher);

  const threats = threatsData?.items ?? [];
  const severityCounts = summary?.threat_count_by_severity ?? {};

  const toggleExpand = (id: number) => {
    setExpandedId((prev) => (prev === id ? null : id));
  };

  const totalThreats = (severityCounts.critical ?? 0) + (severityCounts.high ?? 0) + (severityCounts.medium ?? 0);

  return (
    <div className="flex flex-col gap-6">
      {/* Page Header */}
      <header className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Radar size={20} style={{ color: "var(--color-primary)" }} />
          <div>
            <h1
              className="text-lg font-semibold tracking-wide uppercase"
              style={{ fontFamily: "var(--font-display)", color: "var(--color-text)" }}
            >
              THREAT DETECTION
            </h1>
            <p className="text-xs text-[var(--color-text-dim)] mt-0.5">
              Real-time OSINT threat monitoring and analysis
            </p>
          </div>
        </div>
        {isAdmin && (
          <div className="flex items-center gap-2">
            <button
              className="px-4 py-2 text-xs font-semibold uppercase tracking-wider border border-[var(--color-border)] text-[var(--color-text-dim)] hover:border-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-all duration-[var(--transition-fast)]"
              style={{ borderRadius: 0, fontFamily: "var(--font-display)", background: "var(--color-surface)" }}
            >
              <span className="flex items-center gap-2">
                <Download size={14} />
                EXPORT LOGS
              </span>
            </button>
            <button
              className="btn-primary-gradient px-4 py-2 text-xs font-semibold uppercase tracking-wider"
              style={{ borderRadius: 0, fontFamily: "var(--font-display)" }}
            >
              <span className="flex items-center gap-2">
                <Radar size={14} />
                INITIATE DEEP SCAN
              </span>
            </button>
          </div>
        )}
      </header>

      {/* Severity Summary Cards - 4 columns */}
      <div className="grid grid-cols-4 gap-4">
        {([
          { key: "critical", label: "CRITICAL THREATS", icon: AlertTriangle, color: "var(--color-critical)", glow: "var(--shadow-glow-critical)", bgVar: "var(--color-critical-bg)" },
          { key: "high", label: "HIGH ALERT", icon: AlertCircle, color: "var(--color-high)", glow: "var(--shadow-glow-high)", bgVar: "var(--color-high-bg)" },
          { key: "medium", label: "MEDIUM RISKS", icon: Info, color: "var(--color-medium)", glow: "0 0 20px rgba(255, 214, 102, 0.10)", bgVar: "var(--color-medium-bg)" },
          { key: "total", label: "TOTAL DETECTED", icon: Activity, color: "var(--color-primary)", glow: "var(--shadow-glow-primary)", bgVar: "var(--color-primary-glow)" },
        ] as const).map((item) => {
          const count = item.key === "total" ? totalThreats : (severityCounts[item.key] ?? 0);
          const Icon = item.icon;
          return (
            <div
              key={item.key}
              className="p-5 border border-[var(--color-border)] transition-all duration-[var(--transition-normal)] hover:border-[var(--color-text-muted)]"
              style={{
                borderRadius: 0,
                background: "var(--color-surface)",
                borderTop: `2px solid ${item.color}`,
              }}
            >
              <div className="flex items-start justify-between">
                <div>
                  <div className="metric-value text-3xl" style={{ color: item.color }}>
                    {count}
                  </div>
                  <div className="flex items-center gap-1.5 mt-2">
                    <Icon size={12} style={{ color: item.color }} />
                    <span
                      className="text-[10px] text-[var(--color-text-muted)] uppercase tracking-widest"
                      style={{ fontFamily: "var(--font-display)" }}
                    >
                      {item.label}
                    </span>
                  </div>
                </div>
                {item.key === "critical" && count > 0 && (
                  <div className="pulse-dot pulse-dot-critical" style={{ borderRadius: 0 }} />
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Filter Row */}
      <div
        className="flex gap-3 items-center p-3 border border-[var(--color-border)]"
        style={{ borderRadius: 0, background: "var(--color-surface)" }}
      >
        <Select
          value={severityFilter}
          onChange={(e) => { setSeverityFilter(e.target.value); setPage(1); }}
        >
          {SEVERITY_OPTIONS.map((s) => (
            <option key={s.value} value={s.value}>{s.label}</option>
          ))}
        </Select>

        <Checkbox
          checked={unresolvedOnly}
          onChange={(checked) => { setUnresolvedOnly(checked); setPage(1); }}
          label="UNRESOLVED ONLY"
        />

        <span className="text-xs text-[var(--color-text-dim)] ml-auto uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>
          SHOWING{" "}
          <span className="font-bold text-[var(--color-text)] metric-value">{threats.length}</span>
          {" "}OF{" "}
          <span className="font-bold text-[var(--color-text)] metric-value">{threatsData?.total ?? 0}</span>
        </span>
      </div>

      {/* Threat Cards */}
      {loading ? (
        <div className="flex flex-col gap-3">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} height="80px" />
          ))}
        </div>
      ) : threats.length === 0 ? (
        <div
          className="text-center py-16 border border-[var(--color-border)]"
          style={{ borderRadius: 0, background: "var(--color-surface)" }}
        >
          <Shield size={32} className="mx-auto mb-3" style={{ color: "var(--color-text-muted)" }} />
          <p
            className="text-sm text-[var(--color-text-dim)] uppercase tracking-wider"
            style={{ fontFamily: "var(--font-display)" }}
          >
            NO THREATS DETECTED
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          {threats.map((threat) => {
            const isExpanded = expandedId === threat.id;
            const sevColor = SEVERITY_COLORS[threat.severity] ?? "var(--color-text-dim)";
            return (
              <div
                key={threat.id}
                className="border transition-all duration-[var(--transition-normal)]"
                style={{
                  borderRadius: 0,
                  borderColor: isExpanded ? sevColor : "var(--color-border)",
                  borderLeft: `3px solid ${sevColor}`,
                  background: "var(--color-surface)",
                  boxShadow: isExpanded ? (SEVERITY_GLOW[threat.severity] ?? "var(--shadow-md)") : "none",
                }}
              >
                {/* Header */}
                <div
                  className="flex items-start justify-between gap-4 p-4 cursor-pointer transition-colors duration-[var(--transition-fast)] hover:bg-[var(--color-surface-hover)]"
                  onClick={() => toggleExpand(threat.id)}
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <Badge label={threat.severity} showIcon />
                      <span className="text-sm font-medium truncate">{threat.title}</span>
                      <ChevronDown
                        size={14}
                        className="text-[var(--color-text-dim)] transition-transform duration-[var(--transition-normal)] flex-shrink-0"
                        style={{ transform: isExpanded ? "rotate(180deg)" : "rotate(0)" }}
                      />
                    </div>
                    {!isExpanded && threat.description && (
                      <p className="text-xs text-[var(--color-text-dim)] mt-1 truncate pl-6">
                        {threat.description}
                      </p>
                    )}
                    <div className="flex items-center gap-4 mt-2 text-xs text-[var(--color-text-dim)] pl-6">
                      <span className="uppercase tracking-wider" style={{ fontFamily: "var(--font-display)" }}>
                        <span className="text-[var(--color-text-muted)]">SRC:</span>{" "}
                        <span className="text-[var(--color-text)] font-mono">{threat.source}</span>
                      </span>
                      <span className="font-mono">{new Date(threat.detected_at).toLocaleString("ko-KR")}</span>
                      {threat.cve_id && (
                        <span className="text-[var(--color-high)] font-mono">{threat.cve_id}</span>
                      )}
                      <ConfidenceBadge confidence={threat.confidence} />
                    </div>
                  </div>
                  <div className="text-right flex-shrink-0">
                    <div className="metric-value text-lg" style={{ color: sevColor }}>
                      -{threat.final_deduction}
                    </div>
                    <div
                      className="text-[10px] text-[var(--color-text-muted)] uppercase tracking-wider"
                      style={{ fontFamily: "var(--font-display)" }}
                    >
                      DEDUCTION
                    </div>
                  </div>
                </div>

                {/* Expandable Detail */}
                <div
                  className="grid transition-all duration-[350ms] ease-in-out"
                  style={{ gridTemplateRows: isExpanded ? "1fr" : "0fr" }}
                >
                  <div className="overflow-hidden">
                    {isExpanded && (
                      <div onClick={(e) => e.stopPropagation()}>
                        <ThreatDetail threat={threat} onRefresh={refetch} isAdmin={isAdmin} />
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <Pagination page={page} pages={threatsData?.pages ?? 1} onPageChange={setPage} />
    </div>
  );
}
