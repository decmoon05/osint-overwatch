import { useState, useRef, useEffect } from "react";
import {
  BookOpen,
  Shield,
  Search,
  AlertTriangle,
  Code,
  Database,
  Zap,
  Lock,
  FileText,
  Activity,
  BarChart3,
  Server,
  Globe,
  CheckCircle,
  XCircle,
  Layers,
  Terminal,
  Scale,
} from "lucide-react";

/* ═══════════════════════════════════════════════
   Types
   ═══════════════════════════════════════════════ */

type TabId = "beginner" | "expert";

interface TocItem {
  id: string;
  label: string;
  icon: React.ReactNode;
}

/* ═══════════════════════════════════════════════
   Table of Contents definitions
   ═══════════════════════════════════════════════ */

const BEGINNER_TOC: TocItem[] = [
  { id: "b-what", label: "OSINT_OVERWATCH가 뭔가요?", icon: <Shield size={14} /> },
  { id: "b-threats", label: "어떤 위협을 찾나요?", icon: <Search size={14} /> },
  { id: "b-scoring", label: "점수는 어떻게 계산되나요?", icon: <BarChart3 size={14} /> },
  { id: "b-severity", label: "위협 심각도란?", icon: <AlertTriangle size={14} /> },
  { id: "b-confidence", label: "신뢰도(Confidence)란?", icon: <CheckCircle size={14} /> },
  { id: "b-false-positive", label: "오탐(False Positive)이란?", icon: <XCircle size={14} /> },
  { id: "b-pages", label: "각 페이지 사용법", icon: <Layers size={14} /> },
  { id: "b-legal", label: "법적 주의사항", icon: <Scale size={14} /> },
];

const EXPERT_TOC: TocItem[] = [
  { id: "e-architecture", label: "시스템 아키텍처", icon: <Server size={14} /> },
  { id: "e-data-model", label: "데이터 모델", icon: <Database size={14} /> },
  { id: "e-scoring", label: "스코어링 엔진 상세", icon: <Activity size={14} /> },
  { id: "e-collectors", label: "수집기별 기술 상세", icon: <Globe size={14} /> },
  { id: "e-pipeline", label: "위협 분석 파이프라인", icon: <Zap size={14} /> },
  { id: "e-api", label: "API 레퍼런스", icon: <Terminal size={14} /> },
  { id: "e-audit", label: "감사 로그 체계", icon: <FileText size={14} /> },
  { id: "e-security", label: "보안 코딩 원칙", icon: <Lock size={14} /> },
];

/* ═══════════════════════════════════════════════
   Reusable sub-components
   ═══════════════════════════════════════════════ */

function InfoBox({
  variant = "info",
  children,
}: {
  variant?: "info" | "warning" | "danger";
  children: React.ReactNode;
}) {
  const colors = {
    info: "var(--color-primary)",
    warning: "var(--color-medium)",
    danger: "var(--color-critical)",
  };
  return (
    <div
      className="my-4 px-4 py-3 text-sm"
      style={{
        borderLeft: `3px solid ${colors[variant]}`,
        background: "var(--color-surface)",
        color: "var(--color-text-dim)",
      }}
    >
      {children}
    </div>
  );
}

function CodeBlock({ children }: { children: string }) {
  return (
    <pre
      className="my-3 px-4 py-3 text-xs overflow-x-auto"
      style={{
        background: "var(--color-surface-elevated)",
        border: "1px solid var(--color-border)",
        color: "var(--color-text-dim)",
        fontFamily: "'JetBrains Mono', 'Space Grotesk', monospace",
        lineHeight: 1.6,
      }}
    >
      <code>{children}</code>
    </pre>
  );
}

function SectionHeading({
  id,
  icon,
  children,
}: {
  id: string;
  icon: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <h2
      id={id}
      className="flex items-center gap-2.5 text-base font-semibold tracking-wide uppercase mt-10 mb-4 pt-4"
      style={{
        fontFamily: "var(--font-display)",
        color: "var(--color-text)",
        borderTop: "1px solid var(--color-border)",
        scrollMarginTop: "2rem",
      }}
    >
      <span style={{ color: "var(--color-primary)" }}>{icon}</span>
      {children}
    </h2>
  );
}

function SubHeading({ children }: { children: React.ReactNode }) {
  return (
    <h3
      className="text-sm font-semibold tracking-wide mt-6 mb-2"
      style={{ fontFamily: "var(--font-display)", color: "var(--color-text)" }}
    >
      {children}
    </h3>
  );
}

function Paragraph({ children }: { children: React.ReactNode }) {
  return (
    <p
      className="text-sm leading-relaxed mb-3"
      style={{ color: "var(--color-text-dim)" }}
    >
      {children}
    </p>
  );
}

function DataTable({
  headers,
  rows,
}: {
  headers: string[];
  rows: string[][];
}) {
  return (
    <div className="overflow-x-auto my-4">
      <table className="table-sentinel w-full text-sm">
        <thead>
          <tr>
            {headers.map((h, i) => (
              <th key={i} className="text-left">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {row.map((cell, j) => (
                <td key={j}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Badge({
  color,
  children,
}: {
  color: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className="inline-block px-2 py-0.5 text-[10px] font-semibold tracking-wider uppercase mr-1.5"
      style={{
        background: `${color}15`,
        color: color,
        border: `1px solid ${color}30`,
      }}
    >
      {children}
    </span>
  );
}

/* ═══════════════════════════════════════════════
   Tab 1: Beginner Guide
   ═══════════════════════════════════════════════ */

function BeginnerGuide() {
  return (
    <div>
      {/* 1. OSINT_OVERWATCH가 뭔가요? */}
      <SectionHeading id="b-what" icon={<Shield size={18} />}>
        OSINT_OVERWATCH가 뭔가요?
      </SectionHeading>
      <Paragraph>
        OSINT_OVERWATCH는 대상 조직의 네트워크를 감시하는 <strong>"보안 CCTV"</strong> 같은
        시스템입니다. 해커가 볼 수 있는 것과 같은 정보를 <strong>먼저</strong> 찾아서
        방어하는 것이 목적입니다.
      </Paragraph>
      <InfoBox variant="info">
        <strong>OSINT (Open Source Intelligence)</strong> = 공개된 정보만으로 위협을 탐지하는
        기법입니다. 직접 해킹하는 것이 아니라, 이미 인터넷에 공개된 정보를 수집하는 것이므로
        합법적인 활동입니다.
      </InfoBox>
      <Paragraph>
        비유하자면, 집에 도둑이 들기 전에 "문이 열려 있는지, 창문이 깨져 있는지"를
        밖에서 확인하는 것과 같습니다. 안으로 들어가서 물건을 만지는 것이 아니라,
        밖에서 보이는 것만 확인합니다.
      </Paragraph>

      {/* 2. 어떤 위협을 찾나요? */}
      <SectionHeading id="b-threats" icon={<Search size={18} />}>
        어떤 위협을 찾나요?
      </SectionHeading>
      <Paragraph>
        7개의 수집기가 각각 다른 방법으로 위협을 탐지합니다.
      </Paragraph>

      <SubHeading>Google Dork</SubHeading>
      <Paragraph>
        구글 검색으로 노출된 민감한 파일을 찾습니다. 예를 들어 SQL 덤프 파일,
        .env 환경설정 파일, 백업 파일 등이 구글에 검색되면 누구나 접근할 수 있습니다.
        <br />
        <em>비유: 집 열쇠를 현관 매트 밑에 뒀는데, 네이버 지도에 "여기 열쇠 있음"이라고 표시된 것</em>
      </Paragraph>

      <SubHeading>GitHub 코드 유출</SubHeading>
      <Paragraph>
        학생이나 교직원이 실수로 GitHub에 올린 비밀번호, API 키, 데이터베이스 접속 정보를
        찾습니다. 과제를 올리면서 .env 파일을 같이 올리는 것이 대표적입니다.
      </Paragraph>

      <SubHeading>Shodan 포트 노출</SubHeading>
      <Paragraph>
        인터넷에 열려 있는 서버 포트를 찾고, 해당 포트에 알려진 취약점(CVE)이 있는지
        확인합니다. Shodan Academic 라이선스로 vuln 필터를 사용할 수 있습니다.
      </Paragraph>

      <SubHeading>Censys</SubHeading>
      <Paragraph>
        Shodan과 유사한 서비스로, IP 자산에 대한 보강 정보를 제공합니다. 두 소스를
        교차 검증하면 더 정확한 결과를 얻을 수 있습니다.
      </Paragraph>

      <SubHeading>crt.sh (인증서 투명성)</SubHeading>
      <Paragraph>
        SSL 인증서 발급 기록을 조회하여 숨겨진 서브도메인을 발견합니다.
        예: mail.example.com, vpn.example.com 등 공식적으로 공개되지 않은 주소를 찾습니다.
      </Paragraph>

      <SubHeading>AbuseIPDB</SubHeading>
      <Paragraph>
        특정 IP 주소가 스팸, DDoS, 해킹 시도 등 악성 활동에 사용된 이력이 있는지 확인합니다.
        대상 IP가 이 목록에 있다면 이미 침해가 발생했을 가능성이 있습니다.
      </Paragraph>

      <SubHeading>WHOIS / KRNIC</SubHeading>
      <Paragraph>
        대상 조직이 소유한 IP 대역을 확인합니다. 모든 수집의 기초가 되는 정보입니다.
        KRNIC(한국인터넷진흥원) RDAP 프로토콜을 사용합니다.
      </Paragraph>

      {/* 3. 점수 계산 */}
      <SectionHeading id="b-scoring" icon={<BarChart3 size={18} />}>
        점수는 어떻게 계산되나요?
      </SectionHeading>
      <Paragraph>
        100점 만점으로, 미국 NIST(국립표준기술원) 사이버보안 프레임워크의 5개 영역을
        기반으로 계산합니다. 각 영역의 점수를 가중 합산하여 전체 점수를 산출합니다.
      </Paragraph>

      <DataTable
        headers={["영역", "가중치", "측정 항목", "쉬운 설명"]}
        rows={[
          ["IDENTIFY (식별)", "15%", "자산 분석률, 수집기 소스 수", "우리 자산을 얼마나 파악하고 있는가"],
          ["PROTECT (보호)", "25%", "미해결 위협 감점 (체감 감소)", "발견된 취약점이 얼마나 심각한가"],
          ["DETECT (탐지)", "20%", "수집기 활성률, 최근 수집 시간", "수집기가 잘 돌아가고 있는가"],
          ["RESPOND (대응)", "25%", "해결률, 평균 해결 시간", "위협을 얼마나 빨리 해결하는가"],
          ["RECOVER (복구)", "15%", "7일 점수 트렌드", "점수가 개선되고 있는가"],
        ]}
      />

      <SubHeading>등급 기준</SubHeading>
      <div className="flex gap-3 my-4 flex-wrap">
        <Badge color="var(--color-critical)">0-39: CRITICAL</Badge>
        <Badge color="var(--color-high)">40-64: HIGH</Badge>
        <Badge color="var(--color-medium)">65-84: MEDIUM</Badge>
        <Badge color="var(--color-low)">85-100: LOW</Badge>
      </div>
      <Paragraph>
        점수가 높을수록 안전합니다. LOW(85~100점)가 가장 좋은 상태이고,
        CRITICAL(0~39점)은 즉시 조치가 필요한 상태입니다.
      </Paragraph>

      {/* 4. 위협 심각도 */}
      <SectionHeading id="b-severity" icon={<AlertTriangle size={18} />}>
        위협 심각도란?
      </SectionHeading>
      <Paragraph>
        발견된 위협이 얼마나 위험한지를 3단계로 분류합니다.
      </Paragraph>
      <DataTable
        headers={["심각도", "감점 범위", "의미", "예시"]}
        rows={[
          ["CRITICAL", "-30 ~ -40점", "서버 장악 가능", "원격 코드 실행(RCE), DB 자격증명 노출, SQL 덤프 유출"],
          ["HIGH", "-20 ~ -25점", "중요 정보 접근 가능", "관리자 페이지 노출, 인증 우회, 오픈 포트"],
          ["MEDIUM", "-5 ~ -10점", "정보 수집 가능", "문서 노출, 에러 메시지, 인증서 만료"],
        ]}
      />
      <InfoBox variant="info">
        <strong>CVSS 점수</strong>란 취약점의 위험도를 0~10점으로 나타내는 국제 표준
        점수입니다. 7.0 이상이면 위험, 9.0 이상이면 매우 위험으로 분류됩니다.
        Shodan 수집기는 CVSS 7.0 이상인 CVE만 위협으로 등록합니다.
      </InfoBox>

      {/* 5. 신뢰도 */}
      <SectionHeading id="b-confidence" icon={<CheckCircle size={18} />}>
        신뢰도(Confidence)란?
      </SectionHeading>
      <Paragraph>
        발견된 위협 정보가 얼마나 확실한지를 나타냅니다.
      </Paragraph>
      <DataTable
        headers={["신뢰도", "의미", "기준"]}
        rows={[
          ["CONFIRMED", "제3자가 직접 확인한 사실", "2개 이상의 소스에서 확인되었거나, Shodan/GitHub가 직접 데이터를 제공"],
          ["UNCONFIRMED", "검색에 뜬 것뿐, 실제 접근 가능 여부 미확인", "Google Dork 결과 등 단일 소스, 키워드 매칭만으로 탐지"],
        ]}
      />

      <SubHeading>소스별 기본 신뢰도</SubHeading>
      <DataTable
        headers={["수집기", "기본 신뢰도", "이유"]}
        rows={[
          ["Shodan", "CONFIRMED", "Shodan이 수집한 공개 배너 데이터 기반"],
          ["Censys", "CONFIRMED", "Censys가 수집한 공개 호스트 데이터 기반"],
          ["GitHub", "CONFIRMED", "실제 코드가 존재하는 것을 확인"],
          ["Google Dork", "UNCONFIRMED", "검색 결과만으로는 실제 접근 가능 여부 불확실"],
          ["crt.sh", "CONFIRMED", "인증서 발급 기록은 사실 정보"],
          ["AbuseIPDB", "CONFIRMED", "신고 기반 데이터"],
          ["WHOIS/KRNIC", "CONFIRMED", "등록 기관 공식 데이터"],
        ]}
      />

      {/* 6. 오탐 */}
      <SectionHeading id="b-false-positive" icon={<XCircle size={18} />}>
        오탐(False Positive)이란?
      </SectionHeading>
      <Paragraph>
        위협이 아닌데 위협으로 잡힌 것을 말합니다. 예를 들어 공개된 학술 논문 PDF가
        "민감 파일 노출"로 잡히거나, 정상적인 로그인 페이지가 "관리자 페이지 노출"로
        탐지되는 경우입니다.
      </Paragraph>
      <InfoBox variant="warning">
        <strong>왜 오탐이 발생하나요?</strong> 수집기는 키워드 매칭으로 동작합니다. "login",
        "admin", ".sql" 같은 키워드가 포함되면 일단 위협으로 등록합니다. 실제로 위험한지는
        사람이 판단해야 합니다.
      </InfoBox>
      <Paragraph>
        위협 상세 페이지에서 <strong>FALSE POSITIVE</strong> 버튼을 클릭하면 해당 위협이
        오탐으로 처리되며, 보안 점수 계산에서 제외됩니다. 감사 로그에 누가, 언제 오탐 처리했는지
        기록됩니다.
      </Paragraph>

      {/* 7. 각 페이지 사용법 */}
      <SectionHeading id="b-pages" icon={<Layers size={18} />}>
        각 페이지 사용법
      </SectionHeading>

      <SubHeading>DASHBOARD (대시보드)</SubHeading>
      <Paragraph>
        전체 보안 현황을 한눈에 볼 수 있습니다. 보안 점수 게이지, 신호등(빨강/주황/노랑/초록),
        주간 트렌드 차트, 실시간 위협 피드, 취약 자산 순위가 표시됩니다.
        RECALCULATE 버튼으로 점수를 재계산할 수 있습니다.
      </Paragraph>

      <SubHeading>THREAT DETECTION (위협 탐지)</SubHeading>
      <Paragraph>
        발견된 개별 위협을 확인하고 조치할 수 있습니다. 심각도, 신뢰도, 소스별로 필터링이
        가능합니다. 각 위협에 대해 해결(RESOLVE), 오탐 처리(FALSE POSITIVE),
        심각도 변경, 에스컬레이션 등의 작업을 수행할 수 있습니다. 사건 노트를 추가하여
        분석 내용을 기록할 수도 있습니다.
      </Paragraph>

      <SubHeading>ASSET MANAGEMENT (자산 관리)</SubHeading>
      <Paragraph>
        수집기가 발견한 모든 자산(도메인, IP, 서브도메인, 코드 저장소, 문서)의 목록을
        확인합니다. 자산 유형, 상태, 소스별로 필터링할 수 있습니다.
      </Paragraph>

      <SubHeading>REPORTS (보고서)</SubHeading>
      <Paragraph>
        주간 보안 보고서를 생성합니다. HTML, Markdown, JSON 형식으로 내보낼 수 있습니다.
        AI 보고서 생성 기능으로 ChatGPT/Claude용 프롬프트를 자동 생성하여 더 깊은
        분석을 요청할 수 있습니다.
      </Paragraph>

      <SubHeading>OPERATIONS (운영 관리)</SubHeading>
      <Paragraph>
        수집기를 수동으로 실행하거나, 스케줄링된 자동 수집 작업을 관리합니다.
        각 수집기의 상태, 마지막 실행 시간, 수집 결과를 확인할 수 있습니다.
      </Paragraph>

      {/* 8. 법적 주의사항 */}
      <SectionHeading id="b-legal" icon={<Scale size={18} />}>
        법적 주의사항
      </SectionHeading>
      <InfoBox variant="danger">
        <strong>반드시 준수해야 할 사항</strong>
      </InfoBox>
      <Paragraph>
        OSINT_OVERWATCH는 <strong>패시브 모니터링</strong>만 수행합니다. 이것은 이미
        공개된 정보를 수집하는 것으로, 대상 서버에 직접 접속하거나 공격하는 행위가 아닙니다.
      </Paragraph>
      <DataTable
        headers={["허용", "금지"]}
        rows={[
          ["공개 검색엔진 결과 수집", "대상 서버에 직접 HTTP 요청"],
          ["인증서 투명성 로그 조회", "포트 스캔 직접 수행"],
          ["공개 API 조회 (Shodan, Censys)", "취약점 직접 익스플로잇"],
          ["WHOIS/RDAP 조회", "봇 우회, CAPTCHA 우회"],
          ["GitHub 공개 코드 검색", "비공개 저장소 접근 시도"],
        ]}
      />
      <InfoBox variant="danger">
        <strong>정보통신망법 제48조 (정보통신망 침해행위 등의 금지)</strong>에 따라,
        정당한 접근 권한 없이 정보통신망에 침입하는 행위는 5년 이하의 징역 또는
        5천만원 이하의 벌금에 처합니다. Shodan의 IP 스캔 기능(직접 스캔)은 사용하지 않습니다.
        기존에 수집된 데이터 검색만 활용합니다.
      </InfoBox>
    </div>
  );
}

/* ═══════════════════════════════════════════════
   Tab 2: Expert Reference
   ═══════════════════════════════════════════════ */

function ExpertReference() {
  return (
    <div>
      {/* 1. 시스템 아키텍처 */}
      <SectionHeading id="e-architecture" icon={<Server size={18} />}>
        시스템 아키텍처
      </SectionHeading>
      <Paragraph>
        3-tier 웹 애플리케이션으로, 프론트엔드-백엔드-데이터 계층으로 분리되어 있습니다.
      </Paragraph>
      <CodeBlock>{`Backend:  FastAPI + async SQLAlchemy 2.0 + asyncpg
Database: PostgreSQL 15 (Docker)
Cache:    Redis 7.0 (Docker)
Frontend: React 18 + Vite + TailwindCSS v4 + Recharts
Scheduler: APScheduler (BackgroundScheduler)
HTTP:     httpx (async, 연결 풀 재사용)
Port:     Backend 8000 / Frontend 3001`}</CodeBlock>

      <SubHeading>OSINT 수집기 (7개)</SubHeading>
      <DataTable
        headers={["수집기", "데이터 소스", "인증", "호출 제한"]}
        rows={[
          ["crt.sh", "인증서 투명성 로그", "없음 (무료)", "무제한"],
          ["WHOIS/KRNIC", "KRNIC RDAP", "없음 (무료)", "무제한"],
          ["Shodan", "Shodan Search API", "API Key (Academic)", "월 10,000 크레딧"],
          ["Censys", "Censys v3 Search/Hosts", "Bearer Token (PAT)", "월 250 크레딧"],
          ["GitHub Search", "GitHub Code Search API", "PAT (public_repo)", "30 req/min"],
          ["Google Dork", "Serper.dev API", "API Key (X-API-KEY)", "월 2,500 크레딧"],
          ["AbuseIPDB", "AbuseIPDB v2", "API Key (Key header)", "일 1,000 회"],
        ]}
      />
      <Paragraph>
        모든 수집기는 비동기(async)로 실행되며, APScheduler를 통해 주기적 자동 실행이
        가능합니다. 수집기 실행 결과는 APICallLog 테이블에 기록됩니다.
      </Paragraph>

      {/* 2. 데이터 모델 */}
      <SectionHeading id="e-data-model" icon={<Database size={18} />}>
        데이터 모델
      </SectionHeading>

      <SubHeading>Asset (자산)</SubHeading>
      <CodeBlock>{`Asset
├── id: int (PK)
├── asset_type: enum(domain, ip_range, ip_address, code_repo, document)
├── value: text              # 원본 값
├── normalized_value: text   # 정규화된 값 (중복 제거용)
├── source: varchar(50)      # 발견한 수집기
├── status: enum(identified, pending, analyzed, verified, stale)
├── first_seen_at: timestamptz
├── last_seen_at: timestamptz
├── metadata: jsonb          # 수집기별 추가 데이터
├── threats[]               # 1:N 관계
└── score_history[]          # 1:N 관계
UNIQUE(asset_type, normalized_value)  # 자산 중복 방지`}</CodeBlock>

      <SubHeading>Threat (위협)</SubHeading>
      <CodeBlock>{`Threat
├── id: int (PK)
├── asset_id: int (FK → assets.id, CASCADE)
├── title: text
├── description: text
├── severity: enum(critical, high, medium)
├── base_deduction: smallint        # 기본 감점 (-5 ~ -40)
├── exploit_multiplier: numeric(3,2) # 익스플로잇 배수 (기본 1.0)
├── staleness_multiplier: numeric(3,2) # 시간 경과 감쇠
├── final_deduction: numeric(6,2)    # 최종 감점
├── confidence: enum(unconfirmed, confirmed)
├── source: varchar(50)
├── source_data: jsonb
├── cve_id: varchar(20)             # CVE-YYYY-NNNNN
├── detected_at: timestamptz
├── resolved_at: timestamptz        # NULL = 미해결
└── verifications[]                 # 1:N 관계`}</CodeBlock>

      <SubHeading>ScoreHistory (점수 이력)</SubHeading>
      <CodeBlock>{`ScoreHistory
├── id: int (PK)
├── asset_id: int (FK → assets.id, CASCADE)
├── score: smallint
├── threat_count: int
└── calculated_at: timestamptz`}</CodeBlock>

      <SubHeading>AuditLog (감사 로그)</SubHeading>
      <CodeBlock>{`AuditLog
├── id: int (PK)
├── action: enum(AuditAction)  # 16개 액션 유형
├── actor: varchar(100)
├── target_type: varchar(50)   # "threat", "asset", "collector"
├── target_id: int
├── detail: text
├── before_value: jsonb
├── after_value: jsonb
├── ip_address: varchar(45)    # IPv6 지원
└── created_at: timestamptz`}</CodeBlock>

      <SubHeading>IncidentNote (사건 노트)</SubHeading>
      <CodeBlock>{`IncidentNote
├── id: int (PK)
├── threat_id: int (FK → threats.id, CASCADE)
├── author: varchar(100)
├── content: text
├── note_type: varchar(30)  # analysis, remediation, escalation, observation
└── created_at: timestamptz`}</CodeBlock>

      {/* 3. 스코어링 엔진 */}
      <SectionHeading id="e-scoring" icon={<Activity size={18} />}>
        스코어링 엔진 상세
      </SectionHeading>
      <Paragraph>
        NIST CSF(Cybersecurity Framework) 5개 카테고리의 가중 합산으로 전체 점수를 계산합니다.
      </Paragraph>
      <CodeBlock>{`overall_score = round(
    identify_score * 0.15 +
    protect_score  * 0.25 +
    detect_score   * 0.20 +
    respond_score  * 0.25 +
    recover_score  * 0.15
)`}</CodeBlock>

      <SubHeading>IDENTIFY (15%): 자산 커버리지</SubHeading>
      <CodeBlock>{`coverage = (analyzed_assets / total_assets) * 100
source_bonus = min(35, active_sources * 5)
score = min(100, coverage + source_bonus)`}</CodeBlock>
      <Paragraph>
        분석 완료(analyzed/verified) 상태의 자산 비율에, 활성 수집기 소스 수에 따른
        보너스를 가산합니다. 수집기가 많을수록 발견 능력이 높다고 평가합니다.
      </Paragraph>

      <SubHeading>PROTECT (25%): 위협 감점 (체감 감소)</SubHeading>
      <CodeBlock>{`# 카테고리: rce, data_exposure, access_control, info_disclosure, config, other
# 카테고리별 위협을 감점 내림차순 정렬 후:
#   1번째: 100% 반영
#   2번째: 50% 반영
#   3~4번째: 25% 반영
#   5번째~: 10% 반영
# final_deduction = base_deduction * exploit_multiplier * staleness_multiplier
score = max(0, 100 - total_diminished_deduction)`}</CodeBlock>
      <Paragraph>
        같은 유형의 위협이 반복되면 감점이 체감합니다. 예를 들어 "포트 노출" 위협이
        10개 있어도 10배 감점되지 않습니다. Staleness multiplier는 시간 경과에 따라 감쇠합니다:
        7일 이내 1.0x, 30일 이내 0.8x, 90일 이내 0.5x, 90일 초과 0.2x.
      </Paragraph>

      <SubHeading>DETECT (20%): 수집기 활성률</SubHeading>
      <CodeBlock>{`collector_coverage = (active_sources / 7) * 60
recency_bonus = 40 (< 1h) | 25 (< 24h) | 10 (< 7d) | 0
score = min(100, collector_coverage + recency_bonus)`}</CodeBlock>

      <SubHeading>RESPOND (25%): 해결률 + 속도</SubHeading>
      <CodeBlock>{`resolution_rate = resolved_threats / total_threats
speed_bonus = 30 (avg < 1일) | 20 (< 7일) | 10 (< 30일) | 0
score = min(100, resolution_rate * 70 + speed_bonus)
# 위협이 0개인 경우: 50점 (중립)`}</CodeBlock>

      <SubHeading>RECOVER (15%): 7일 트렌드</SubHeading>
      <CodeBlock>{`trend = last_day_avg_score - first_day_avg_score (7일간)
+10 이상: 100점 (significant improvement)
 0 ~ +10: 80점 (slight improvement)
-5 ~   0: 60점 (stable)
-10 ~ -5: 40점 (slight decline)
-10 이하: 20점 (significant decline)
# 데이터 부족 시: 50점`}</CodeBlock>

      {/* 4. 수집기별 기술 상세 */}
      <SectionHeading id="e-collectors" icon={<Globe size={18} />}>
        수집기별 기술 상세
      </SectionHeading>

      <SubHeading>crt.sh (인증서 투명성)</SubHeading>
      <CodeBlock>{`Endpoint: https://crt.sh/?q=%.대상도메인&output=json
인증:     없음
생성:     Asset(type=subdomain), Threat(confidence=CONFIRMED)
감점:     없음 (자산 발견 목적)
오탐:     와일드카드 인증서 (*.대상도메인) 중복 제거`}</CodeBlock>

      <SubHeading>WHOIS / KRNIC (RDAP)</SubHeading>
      <CodeBlock>{`Endpoint: https://rdap.krnic.or.kr/rdap/ip/{ip}
인증:     없음
생성:     Asset(type=ip_range)
용도:     대상 조직 소유 IP 대역 확인 (모든 수집의 기초)`}</CodeBlock>

      <SubHeading>Shodan (Academic)</SubHeading>
      <CodeBlock>{`Endpoint: https://api.shodan.io/shodan/host/search
인증:     API-Key 쿼리 파라미터
필터:     net:{target_ip_range} has_vuln:true
생성:     Asset(type=ip_address), Threat(severity by CVSS)
CVSS 매핑:
  9.0+  → CRITICAL (base_deduction: -35)
  7.0+  → HIGH     (base_deduction: -20)
  < 7.0 → 무시
IP별 CVE 그룹핑: 같은 IP의 여러 CVE는 가장 높은 CVSS 기준으로 하나의 위협 생성
confidence: CONFIRMED (실제 스캔 데이터)`}</CodeBlock>

      <SubHeading>Censys v3</SubHeading>
      <CodeBlock>{`Endpoint: https://search.censys.io/api/v2/hosts/search
인증:     Bearer Token (Authorization header)
필터:     ip:{target_ip_range}
생성:     Asset(type=ip_address), Threat 보강 정보
교차검증: Shodan 결과와 매칭 → confidence CONFIRMED 승격`}</CodeBlock>

      <SubHeading>GitHub Code Search</SubHeading>
      <CodeBlock>{`Endpoint: https://api.github.com/search/code
인증:     Bearer Token (Authorization header)
쿼리:     "대상도메인" + 키워드 (password, api_key, secret 등)
생성:     Asset(type=code_repo), Threat(severity=CRITICAL for credentials)
감점:     API 키/비밀번호: -35, 설정파일: -25, 일반 코드: -10
confidence: CONFIRMED (실제 코드 존재 확인)`}</CodeBlock>

      <SubHeading>Google Dork (via Serper.dev)</SubHeading>
      <CodeBlock>{`Endpoint: https://google.serper.dev/search
인증:     X-API-KEY header
쿼리:     site:대상도메인 + dork (filetype:sql, filetype:env 등)
생성:     Asset(type=document), Threat(severity by dork type)
감점:     SQL 덤프: -35, .env: -30, 백업: -25, 일반 문서: -10
confidence: UNCONFIRMED (검색 결과만으로는 접근 가능 여부 불확실)
오탐 필터:
  - 제목에 "논문", "paper", "thesis" 포함 → 스킵
  - URL에 /login, /signin 포함 → 스킵
  - 제목이 "Untitled" → 스킵`}</CodeBlock>

      <SubHeading>AbuseIPDB</SubHeading>
      <CodeBlock>{`Endpoint: https://api.abuseipdb.com/api/v2/check
인증:     Key header
파라미터: ipAddress, maxAgeInDays=90, verbose
생성:     Threat(severity by abuse confidence score)
매핑:     score 80+ → HIGH, 50+ → MEDIUM
confidence: CONFIRMED (신고 기반)`}</CodeBlock>

      {/* 5. 위협 분석 파이프라인 */}
      <SectionHeading id="e-pipeline" icon={<Zap size={18} />}>
        위협 분석 파이프라인
      </SectionHeading>
      <CodeBlock>{`수집 (Collector)
  ↓
중복 제거 (normalized_value UNIQUE 제약)
  ↓
심각도 판정 (CVSS 매핑 / 키워드 기반)
  ↓
감점 계산 (base_deduction × exploit_mult × staleness_mult)
  ↓
카테고리 그룹핑 (rce, data_exposure, access_control, info_disclosure, config)
  ↓
DB 저장 (Asset + Threat + APICallLog + AuditLog)
  ↓
점수 재계산 트리거`}</CodeBlock>

      <SubHeading>교차 검증 (Cross-Verification)</SubHeading>
      <Paragraph>
        동일 IP에 대해 AbuseIPDB + Shodan/Censys 결과가 모두 존재하면, 해당 위협의
        confidence가 CONFIRMED로 승격됩니다. 2개 이상의 독립적인 소스에서 확인된 위협은
        더 높은 신뢰도를 갖습니다.
      </Paragraph>

      <SubHeading>오탐 자동 필터링</SubHeading>
      <DataTable
        headers={["조건", "적용 수집기", "처리"]}
        rows={[
          ["제목에 \"논문\", \"paper\", \"thesis\"", "Google Dork", "수집 제외"],
          ["URL에 /login, /signin", "Google Dork", "수집 제외"],
          ["제목이 \"Untitled\"", "Google Dork", "수집 제외"],
          ["와일드카드 인증서 (*.대상도메인)", "crt.sh", "중복 제거"],
          ["CVSS < 7.0", "Shodan", "위협 미등록"],
        ]}
      />

      {/* 6. API 레퍼런스 */}
      <SectionHeading id="e-api" icon={<Terminal size={18} />}>
        API 레퍼런스
      </SectionHeading>
      <Paragraph>
        모든 엔드포인트는 <code>/api/v1</code> 접두사 하에 있으며, 현재 인증은
        적용되지 않습니다 (학내 전용 시스템).
      </Paragraph>

      <SubHeading>Health</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/health", "시스템 상태 확인 (PostgreSQL, Redis 연결)"],
        ]}
      />

      <SubHeading>Dashboard</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/dashboard/summary", "대시보드 요약 (점수, 등급, 위협 수)"],
          ["GET", "/dashboard/score-history", "점수 이력 (시계열)"],
          ["GET", "/dashboard/top-vulnerable", "취약 자산 순위"],
          ["GET", "/dashboard/threat-map", "위협 지도 데이터"],
          ["GET", "/dashboard/score-breakdown", "NIST 5카테고리 점수 상세"],
          ["POST", "/dashboard/recalculate", "전체 점수 재계산"],
        ]}
      />

      <SubHeading>Assets</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/assets", "자산 목록 (필터: type, status, source, search)"],
          ["GET", "/assets/stats", "자산 통계"],
          ["GET", "/assets/{id}", "자산 상세"],
        ]}
      />

      <SubHeading>Threats</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/threats", "위협 목록 (필터: severity, confidence, source, status)"],
          ["GET", "/threats/{id}", "위협 상세"],
          ["PATCH", "/threats/{id}/resolve", "위협 해결 처리"],
          ["PATCH", "/threats/{id}/unresolve", "위협 미해결로 복원"],
          ["PATCH", "/threats/{id}/false-positive", "오탐 처리"],
          ["PATCH", "/threats/{id}/severity", "심각도 변경"],
          ["PATCH", "/threats/{id}/escalate", "에스컬레이션"],
          ["GET", "/threats/{id}/notes", "사건 노트 목록"],
          ["POST", "/threats/{id}/notes", "사건 노트 추가"],
          ["DELETE", "/threats/{id}/notes/{note_id}", "사건 노트 삭제"],
        ]}
      />

      <SubHeading>Collectors</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/collectors", "수집기 목록 및 상태"],
          ["POST", "/collectors/run", "수집기 수동 실행"],
        ]}
      />

      <SubHeading>Scheduler</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/scheduler/jobs", "스케줄링된 작업 목록"],
          ["POST", "/scheduler/jobs/{id}/pause", "작업 일시정지"],
          ["POST", "/scheduler/jobs/{id}/resume", "작업 재개"],
          ["POST", "/scheduler/run-all", "모든 수집기 즉시 실행"],
        ]}
      />

      <SubHeading>Reports</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/reports/weekly", "주간 보고서 (JSON)"],
          ["GET", "/reports/weekly/html", "주간 보고서 (HTML)"],
          ["GET", "/reports/weekly/markdown", "주간 보고서 (Markdown)"],
          ["POST", "/reports/generate", "보고서 수동 생성"],
          ["POST", "/reports/ai-generate", "AI 보고서 생성"],
          ["GET", "/reports/ai-prompt", "AI 분석용 프롬프트"],
          ["GET", "/reports/ai-status", "AI 보고서 생성 상태"],
        ]}
      />

      <SubHeading>Audit & Search</SubHeading>
      <DataTable
        headers={["Method", "Endpoint", "설명"]}
        rows={[
          ["GET", "/audit-log", "감사 로그 목록 (필터: action, actor, target)"],
          ["GET", "/audit-log/stats", "감사 로그 통계"],
          ["GET", "/search", "전역 검색 (자산 + 위협 통합)"],
        ]}
      />

      {/* 7. 감사 로그 체계 */}
      <SectionHeading id="e-audit" icon={<FileText size={18} />}>
        감사 로그 체계
      </SectionHeading>
      <Paragraph>
        시스템의 모든 상태 변경은 AuditLog 테이블에 기록됩니다. 변경 전/후 값을
        JSON으로 저장하여 완전한 추적성을 보장합니다.
      </Paragraph>

      <SubHeading>AuditAction 열거형 (16개)</SubHeading>
      <DataTable
        headers={["카테고리", "액션", "설명"]}
        rows={[
          ["위협 관리", "THREAT_RESOLVE", "위협 해결 처리"],
          ["위협 관리", "THREAT_UNRESOLVE", "위협 미해결로 복원"],
          ["위협 관리", "THREAT_FALSE_POSITIVE", "오탐 처리"],
          ["위협 관리", "THREAT_ESCALATE", "위협 에스컬레이션"],
          ["위협 관리", "THREAT_SEVERITY_CHANGE", "심각도 변경"],
          ["위협 관리", "THREAT_AUTO_RESOLVE", "자동 해결"],
          ["사건 노트", "INCIDENT_NOTE_ADD", "노트 추가"],
          ["사건 노트", "INCIDENT_NOTE_DELETE", "노트 삭제"],
          ["수집기", "COLLECTOR_RUN", "수집기 실행"],
          ["수집기", "COLLECTOR_ERROR", "수집기 오류"],
          ["보고서", "REPORT_GENERATE", "보고서 생성"],
          ["보고서", "AI_PROMPT_GENERATE", "AI 프롬프트 생성"],
          ["점수", "SCORE_RECALCULATE", "점수 재계산"],
          ["점수", "SCORE_MANUAL_OVERRIDE", "점수 수동 변경"],
          ["시스템", "SYSTEM_CONFIG_CHANGE", "시스템 설정 변경"],
        ]}
      />

      <SubHeading>before_value / after_value 구조</SubHeading>
      <CodeBlock>{`// 위협 해결 예시
{
  "before_value": {
    "resolved_at": null,
    "severity": "critical"
  },
  "after_value": {
    "resolved_at": "2026-03-26T14:30:00+09:00",
    "severity": "critical",
    "reason": "패치 적용 완료"
  }
}`}</CodeBlock>

      {/* 8. 보안 코딩 원칙 */}
      <SectionHeading id="e-security" icon={<Lock size={18} />}>
        보안 코딩 원칙
      </SectionHeading>

      <SubHeading>입력 검증 (Input Validation)</SubHeading>
      <Paragraph>
        모든 API 입력은 Pydantic 모델로 검증합니다. FastAPI가 요청 데이터를 자동으로
        파싱하고, 스키마에 맞지 않으면 422 응답을 반환합니다.
      </Paragraph>

      <SubHeading>SQL 인젝션 방지</SubHeading>
      <Paragraph>
        SQLAlchemy ORM을 통해 모든 쿼리를 파라미터화합니다. 직접 SQL 문자열을
        조합하지 않습니다.
      </Paragraph>

      <SubHeading>XSS 방지</SubHeading>
      <Paragraph>
        React의 기본 이스케이핑을 활용합니다. dangerouslySetInnerHTML은 사용하지
        않습니다. 모든 사용자 입력은 텍스트로 렌더링됩니다.
      </Paragraph>

      <SubHeading>CORS 설정</SubHeading>
      <CodeBlock>{`# 명시적 허용 목록 (["*"] 사용 금지)
allow_origins = ["http://localhost:3001"]
allow_methods = ["GET", "POST", "PATCH", "DELETE"]
allow_headers = ["*"]`}</CodeBlock>

      <SubHeading>자격증명 관리</SubHeading>
      <Paragraph>
        모든 API 키와 비밀값은 .env 파일에 저장합니다. 코드 내 하드코딩은
        절대 금지입니다. 외부 API 응답도 Pydantic 모델로 검증하여 신뢰하지 않습니다.
      </Paragraph>

      <SubHeading>에러 처리</SubHeading>
      <Paragraph>
        프로덕션 환경에서 스택 트레이스를 노출하지 않습니다. 커스텀 예외 핸들러
        (register_exception_handlers)를 통해 안전한 에러 메시지만 반환합니다.
        Rate limiting은 slowapi를 통해 적용됩니다.
      </Paragraph>
    </div>
  );
}

/* ═══════════════════════════════════════════════
   Main Documentation Page
   ═══════════════════════════════════════════════ */

export default function Documentation() {
  const [activeTab, setActiveTab] = useState<TabId>("beginner");
  const [activeTocId, setActiveTocId] = useState<string>("");
  const contentRef = useRef<HTMLDivElement>(null);

  const currentToc = activeTab === "beginner" ? BEGINNER_TOC : EXPERT_TOC;

  // Intersection observer for active TOC tracking
  // Use a ref to temporarily disable observer during programmatic scrolls
  const isScrollingRef = useRef(false);
  const tocRef = useRef<HTMLElement>(null);

  useEffect(() => {
    const ids = currentToc.map((item) => item.id);
    const observer = new IntersectionObserver(
      (entries) => {
        if (isScrollingRef.current) return; // skip during programmatic scroll
        for (const entry of entries) {
          if (entry.isIntersecting) {
            setActiveTocId(entry.target.id);
          }
        }
      },
      { rootMargin: "-80px 0px -60% 0px", threshold: 0.1 }
    );

    const timer = setTimeout(() => {
      ids.forEach((id) => {
        const el = document.getElementById(id);
        if (el) observer.observe(el);
      });
    }, 100);

    return () => {
      clearTimeout(timer);
      observer.disconnect();
    };
  }, [activeTab, currentToc]);

  const handleTocClick = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      // Disable observer during scroll to prevent flickering
      isScrollingRef.current = true;
      setActiveTocId(id);
      el.scrollIntoView({ behavior: "smooth", block: "start" });
      // Re-enable after scroll completes
      setTimeout(() => {
        isScrollingRef.current = false;
      }, 800);
    }
  };

  // Remove main's overflow:auto so sticky works, restore on unmount
  useEffect(() => {
    const main = document.querySelector("main");
    if (!main) return;
    const prev = main.style.overflow;
    main.style.overflow = "unset";
    return () => { main.style.overflow = prev; };
  }, []);

  return (
    <div className="flex flex-col gap-6">
      {/* Page header */}
      <header className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <BookOpen size={20} style={{ color: "var(--color-primary)" }} />
          <h1
            className="text-lg font-semibold tracking-wide uppercase"
            style={{
              fontFamily: "var(--font-display)",
              color: "var(--color-text)",
            }}
          >
            DOCUMENTATION
          </h1>
        </div>
      </header>

      {/* Tab switcher */}
      <div
        className="flex gap-0 border-b"
        style={{ borderColor: "var(--color-border)" }}
      >
        <button
          onClick={() => {
            setActiveTab("beginner");
            setActiveTocId("");
          }}
          className="px-5 py-2.5 text-xs tracking-wider uppercase transition-all"
          style={{
            fontFamily: "var(--font-display)",
            color:
              activeTab === "beginner"
                ? "var(--color-primary)"
                : "var(--color-text-muted)",
            borderBottom:
              activeTab === "beginner"
                ? "2px solid var(--color-primary)"
                : "2px solid transparent",
            background:
              activeTab === "beginner"
                ? "var(--color-primary-glow)"
                : "transparent",
          }}
        >
          <div className="flex items-center gap-2">
            <BookOpen size={14} />
            <span>초심자 가이드</span>
          </div>
        </button>
        <button
          onClick={() => {
            setActiveTab("expert");
            setActiveTocId("");
          }}
          className="px-5 py-2.5 text-xs tracking-wider uppercase transition-all"
          style={{
            fontFamily: "var(--font-display)",
            color:
              activeTab === "expert"
                ? "var(--color-primary)"
                : "var(--color-text-muted)",
            borderBottom:
              activeTab === "expert"
                ? "2px solid var(--color-primary)"
                : "2px solid transparent",
            background:
              activeTab === "expert"
                ? "var(--color-primary-glow)"
                : "transparent",
          }}
        >
          <div className="flex items-center gap-2">
            <Code size={14} />
            <span>전문가 레퍼런스</span>
          </div>
        </button>
      </div>

      {/* Content area: TOC sidebar + main content */}
      <div className="flex gap-6 flex-1">
        {/* Left TOC sidebar — sticky within page */}
        <nav
          ref={tocRef}
          className="w-48 flex-shrink-0"
          style={{
            position: "sticky",
            top: "1.5rem",
            alignSelf: "flex-start",
            maxHeight: "calc(100vh - 4rem)",
            overflowY: "auto",
          }}
        >
          <div
            className="text-[9px] tracking-[0.2em] uppercase mb-3 px-3"
            style={{
              fontFamily: "var(--font-body)",
              color: "var(--color-text-muted)",
            }}
          >
            목차
          </div>
          <div className="flex flex-col gap-0.5">
            {currentToc.map((item) => (
              <button
                key={item.id}
                onClick={() => handleTocClick(item.id)}
                className="flex items-center gap-2 px-3 py-2 text-left text-[11px] tracking-wide transition-all w-full"
                style={{
                  fontFamily: "var(--font-body)",
                  color:
                    activeTocId === item.id
                      ? "var(--color-primary)"
                      : "var(--color-text-dim)",
                  background:
                    activeTocId === item.id
                      ? "var(--color-primary-glow)"
                      : "transparent",
                  borderLeft:
                    activeTocId === item.id
                      ? "2px solid var(--color-primary)"
                      : "2px solid transparent",
                }}
              >
                <span
                  style={{
                    color:
                      activeTocId === item.id
                        ? "var(--color-primary)"
                        : "var(--color-text-muted)",
                  }}
                >
                  {item.icon}
                </span>
                <span>{item.label}</span>
              </button>
            ))}
          </div>
        </nav>

        {/* Main content */}
        <div
          ref={contentRef}
          className="flex-1 min-w-0 pb-20"
          style={{ maxWidth: "800px" }}
        >
          {activeTab === "beginner" ? <BeginnerGuide /> : <ExpertReference />}
        </div>
      </div>
    </div>
  );
}
