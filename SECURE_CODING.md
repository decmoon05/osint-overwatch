# OSINT Overwatch 시큐어 코딩 가이드라인 (Secure Coding Reference)

> **⚠️ AI 코딩 시 핵심 강조 사항 (Critical Checkpoints)**
> AI는 구현의 편의를 위해 다음 사항을 생략하는 경향이 있으므로, 코드 생성 시 반드시 반영 여부를 재확인하십시오.
> 1. **철저한 입력값 검증 (Strict Validation):** 단순 존재 여부 체크(`if input:`)를 넘어, 타입, 길이, 허용 문자열(Regex)을 명시적으로 검증할 것.
> 2. **기본 거부 (Default Deny):** '허용 리스트'에 없는 모든 접근/데이터는 기본적으로 차단하는 로직을 우선 설계할 것.
> 3. **데이터 정제 (Sanitization):** 외부 시스템(DB, API, UI)으로 데이터를 보낼 때 반드시 해당 시스템에 맞는 이스케이프/필터링을 적용할 것.
> 4. **에러 메시지 최소화:** 사용자에게 `traceback`이나 내부 변수명을 절대 노출하지 말고, 추상화된 에러 메시지만 전달할 것.
> 5. **환경 변수 강제:** 모든 자격 증명은 `os.getenv()` 등을 통해 환경 변수에서 가져오는 구조로 짤 것 (하드코딩 절대 금지).
> 6. **외부 API 응답 불신:** Shodan, Censys 등 외부 API 응답도 신뢰할 수 없는 입력으로 간주하고, Pydantic 모델로 검증 후 사용할 것.

---

## 1. 설계 및 개발 기본 원칙 (Design Principles)
*참조: Saltzer and Schroeder (1975) - "The Protection of Information in Computer Systems"*

1. **최소 권한 원칙 (Least Privilege):** 모든 모듈은 기능을 수행하는 데 필요한 최소한의 시스템 자원과 권한만 가져야 합니다.
2. **실패 시 안전 (Fail-Safe Defaults):** 인증이나 검증 로직에서 오류가 발생할 경우, 접근을 허용하는 것이 아니라 '차단'하는 것을 기본값으로 합니다.
3. **심층 방어 (Defense in Depth):** 특정 보안 계층이 무너지더라도 다음 계층에서 위협을 차단할 수 있도록 다중 방어 체계를 구축합니다.
4. **경제적 메커니즘 (Economy of Mechanism):** 보안 설계는 검증이 가능하도록 최대한 단순하고 명확하게 유지합니다.

---

## 2. 입력 데이터 검증 및 필터링 (CWE-20)
외부에서 유입되는 모든 데이터(API 응답, 사용자 입력)는 **'신뢰할 수 없음'**으로 간주합니다.

- **White-list 검증:** 허용된 문자열, 숫자 범위, 정규표현식 포맷에 맞는지 확인 후 처리합니다.
- **Pydantic 모델 필수:** 외부 API(Shodan, Censys, AbuseIPDB 등)의 JSON 응답은 반드시 Pydantic 모델로 파싱/검증합니다. 예상치 못한 필드나 타입이 들어올 경우 자동으로 거부됩니다.
  ```python
  # Do: Pydantic 모델로 검증
  class ShodanHost(BaseModel):
      ip_str: str
      port: int = Field(ge=1, le=65535)
      product: str | None = None

  # Don't: 딕셔너리 키를 직접 접근
  # data["ip_str"]  # KeyError 위험 + 타입 미검증
  ```
- **SQL 삽입 방지 (CWE-89):**
  - **Do:** ORM(SQLAlchemy 등) 사용 시 자동 바인딩 활용 또는 `cursor.execute("SELECT ... WHERE id = %s", (id,))`와 같은 매개변수화 쿼리 사용.
  - **Don't:** `f"SELECT ... WHERE id = {id}"`와 같은 문자열 결합 방식 금지.
- **XSS 방지 (CWE-79):** React 대시보드로 데이터를 전달할 때, `dangerouslySetInnerHTML` 사용을 금지하고, React의 기본 이스케이프 메커니즘을 활용합니다. 사용자 입력이나 외부 데이터를 DOM에 직접 삽입하지 않습니다.

---

## 3. 자격 증명 및 민감 정보 관리 (CWE-255, CWE-312)
- **Hard-coded Credentials 금지:** API Key(Shodan, Censys 등), DB 패스워드는 코드 내에 직접 적지 않습니다.
  - **해결책:** `.env` 파일을 사용하고 `python-dotenv` 라이브러리로 로드합니다.
  - `.env` 파일은 `.gitignore`에 반드시 포함합니다.
  - 운영 환경에서는 Docker 환경 변수(`docker-compose.yml`의 `environment` 또는 `env_file`)로 주입합니다.
- **API Key 로그 마스킹:** 로그 출력 시 API Key가 평문으로 남지 않도록 마스킹 처리합니다.
  ```python
  # Do: 마스킹
  logger.info(f"Shodan API call with key=***{api_key[-4:]}")
  # Don't: 평문 노출
  # logger.info(f"Shodan API call with key={api_key}")
  ```

---

## 4. 파이썬(Python) 특정 보안 가이드
프로젝트 주 언어인 파이썬의 취약한 함수 사용을 지양합니다.

- **위험한 역직렬화 (CWE-502):** `pickle.load()`는 신뢰할 수 없는 데이터 처리 시 원격 코드 실행(RCE)이 가능하므로 금지합니다. 대신 `json` 또는 `yaml.SafeLoader`를 사용하세요.
- **명령어 실행 (CWE-78):** `os.system()` 대신 `subprocess.run()`을 사용하며, `shell=True` 옵션은 가급적 사용하지 않습니다.
- **SSL/TLS 검증:**
  - `httpx` 사용 시 `verify=False` 설정을 통한 인증서 검증 우회를 금지합니다.
  - 외부 API 호출 시 반드시 타임아웃을 설정합니다.
  ```python
  # Do: 타임아웃 + SSL 검증 유지
  async with httpx.AsyncClient(timeout=30.0) as client:
      response = await client.get(url)

  # Don't: 검증 우회 + 타임아웃 미설정
  # httpx.get(url, verify=False)
  ```
- **eval/exec 금지:** `eval()`, `exec()`, `compile()` 등 동적 코드 실행 함수는 사용하지 않습니다.

---

## 5. 에러 처리 및 로깅 (CWE-209, CWE-778)
- **정보 노출 방지:** 사용자(또는 외부 관찰자)에게 전달되는 에러 메시지에는 파일 경로, 내부 변수명, 스택 트레이스 등 시스템 구조를 유추할 수 있는 정보를 포함하지 않습니다.
- **FastAPI 에러 핸들러:** 프로덕션 환경에서는 FastAPI의 기본 에러 응답 대신 커스텀 Exception Handler를 등록하여 내부 정보 노출을 차단합니다.
  ```python
  @app.exception_handler(Exception)
  async def generic_exception_handler(request, exc):
      logger.error(f"Unhandled error: {exc}", exc_info=True)  # 내부 로그에만 상세 기록
      return JSONResponse(status_code=500, content={"detail": "Internal server error"})
  ```
- **보안 로깅:** 중요 활동(API 호출 실패, 권한 관련 이벤트, 데이터 대량 접근)은 반드시 로그로 기록하되, 로그 파일 자체에 개인정보, API Key, 비밀번호가 평문으로 남지 않도록 마스킹 처리합니다.

---

## 6. 웹 애플리케이션 보안 (FastAPI + React)

### 6.1 CORS 설정
- FastAPI에서 CORS 미들웨어를 설정할 때, `allow_origins=["*"]`를 사용하지 않습니다.
- 허용할 Origin을 명시적으로 지정합니다 (예: `["http://localhost:3000"]`, 운영 환경 도메인).
  ```python
  app.add_middleware(
      CORSMiddleware,
      allow_origins=["http://localhost:3001"],  # 명시적 Origin
      allow_methods=["GET"],  # 필요한 메서드만 허용
      allow_headers=["Authorization"],
  )
  ```

### 6.2 Rate Limiting
- FastAPI 서버에 Rate Limiting을 적용하여 외부의 과도한 요청을 차단합니다.
- `slowapi` 또는 Nginx 레벨에서의 `limit_req` 설정을 권장합니다.

### 6.3 인증 (해당 시)
- 대시보드에 접근 제어가 필요한 경우, JWT 또는 세션 기반 인증을 구현합니다.
- 비밀번호를 저장할 경우 평문 저장은 절대 금지하며, `Argon2` 또는 `bcrypt`와 같은 적응형 해시 함수를 사용합니다.

---

## 7. 인프라 보안 (Docker)

- **Non-root 실행:** Docker 컨테이너 내에서 애플리케이션은 root가 아닌 전용 사용자로 실행합니다.
  ```dockerfile
  RUN adduser --disabled-password appuser
  USER appuser
  ```
- **최소 이미지:** `python:3.11-slim` 등 슬림 이미지를 사용하여 공격 표면을 최소화합니다.
- **내부 네트워크 격리:** DB(PostgreSQL)와 Redis는 Docker 내부 네트워크에서만 접근 가능하도록 구성하고, 외부 포트를 노출하지 않습니다.
- **Secret은 빌드 시 포함 금지:** Dockerfile의 `COPY` 또는 `ADD`로 `.env` 파일을 이미지에 포함하지 않습니다. 런타임에 환경 변수로 주입합니다.

---

## 8. 의존성 보안 (Supply Chain)

- **취약 패키지 검사:** 정기적으로 `pip audit` 또는 `safety check`를 실행하여 설치된 패키지의 알려진 취약점을 점검합니다.
  ```bash
  pip audit
  ```
- **버전 고정:** `requirements.txt` 또는 `pyproject.toml`에서 패키지 버전을 고정(`==`)하여 예상치 못한 업데이트로 인한 보안 문제를 방지합니다.
- **최소 의존성:** 사용하지 않는 패키지는 즉시 제거합니다.

---

## 9. 보안 정적 분석 및 검증 (SAST)
본 프로젝트는 코드 보안 품질을 유지하기 위해 **Semgrep**을 공식 분석 도구로 채택합니다. 개발자는 코드를 커밋하기 전 다음 명령어를 통해 자체 점검을 수행해야 합니다.

1. **Semgrep Scan:** 전체 소스 코드에 대한 보안 취약점 전수 조사
   ```bash
   semgrep scan --config auto --config "p/python" --config "p/secrets"
   ```
   - `--config auto`: 프로젝트 언어를 자동 인식하여 최적의 보안 룰셋 적용.
   - `--config "p/python"`: Python 특화 보안 룰 추가 적용.
   - `--config "p/secrets"`: API Key, 패스워드 등 하드코딩된 시크릿 탐지 룰.

2. **중점 점검 사항:**
   - 실행 결과 중 `ERROR` 등급은 반드시 수정 후 커밋해야 합니다.
   - `WARNING` 등급은 검토 후 오탐(False Positive)이 아닌 경우 수정을 권장합니다.

3. **의존성 검사:** 커밋 전 `pip audit` 실행을 권장합니다.

---

## 10. 권장 참조 문헌 (Resources)
- **OWASP Top 10 (2021):** 웹 애플리케이션 보안의 표준 가이드.
- **CWE (Common Weakness Enumeration):** 소프트웨어 보안 약점 목록 및 분류.
- **NIST SP 800-218:** Secure Software Development Framework (SSDF).
- **KISA 시큐어 코딩 가이드:** 한국인터넷진흥원에서 발행한 파이썬/자바 보안 가이드라인.
