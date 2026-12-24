# OSINT Overwatch

대학이 인터넷에 노출한 위험을 공개 자료만으로 찾아, 위험한 순서로 보여 주는 웹 대시보드입니다.

*A passive OSINT dashboard that finds and scores what a university domain exposes on the internet.*

![대시보드 화면 (모두 지어낸 예시 자료)](docs/dashboard.png)

<sub>화면의 주소와 탐지 내용은 모두 지어낸 예시입니다.</sub>

## 왜 만들었나

학교 서버를 허락 없이 직접 검사하면 법에 걸릴 수 있습니다. 그래서 검색 엔진과 보안 업체가 이미 모아 둔 공개 자료만으로 어디까지 알 수 있는지 해 봤습니다. 2026년 3월에 한 대학용으로 만들었고, 이후 여러 대학을 함께 볼 수 있게 바꿔 국립대 10곳으로 시험했습니다.

**이 저장소에는 학교 이름과 실제로 찾은 내용을 넣지 않았습니다.**

## 하는 일

1. 도메인을 넣으면 공개 자료 7곳에서 정보를 모읍니다.
2. 출처와 증거에 따라 점수를 매기고, 왜 그 점수인지 함께 저장합니다.
3. 예시 파일이나 학술 문서처럼 위험이 아닌 것은 점수를 깎거나 걸러 냅니다.
4. 결과를 대시보드, 주간 보고서, 디스코드 알림으로 보여 줍니다.

| 모으는 곳 | 보는 것 | 키 |
|---|---|---|
| crt.sh | 인증서 기록에 나온 하위 도메인 | 필요 없음 |
| WHOIS/KRNIC | 기관이 받은 IP 대역 | 필요 없음 |
| Shodan | 밖에서 보이는 서비스 | 필요 |
| Censys | 서버 정보 보강 | 필요 |
| GitHub | 공개 코드에 남은 비밀번호나 키 | 필요 |
| Google (Serper.dev) | 검색에 걸리는 민감한 페이지 | 필요 |
| AbuseIPDB | IP 신고 기록 | 필요 |

점수 계산 방법은 [docs/VALIDATION_METHODOLOGY.md](docs/VALIDATION_METHODOLOGY.md)에 있습니다.

## 실행

Docker가 필요합니다. API 키가 없어도 예시 자료로 화면을 볼 수 있습니다.

```bash
cp .env.example .env    # CHANGE_ME로 된 비밀번호 3개를 바꿉니다
docker compose up -d --build
docker compose exec backend alembic upgrade head
docker compose exec backend python -m app.demo_seed    # 예시 자료 넣기 (선택)
```

http://localhost:3001 을 엽니다. 수집기 실행과 보고서 만들기는 `.env`의 `ADMIN_PASSWORD`로 로그인해야 쓸 수 있습니다.

테스트는 Docker 없이 돌릴 수 있습니다.

```bash
cd backend
pip install ".[test]"
python -m pytest
```

## 기술

- 백엔드: Python, FastAPI, SQLAlchemy, PostgreSQL, Redis
- 화면: React, TypeScript, Vite, Tailwind CSS, Recharts, Leaflet
- 실행 환경: Docker Compose

보안 코딩 기준은 [SECURE_CODING.md](SECURE_CODING.md)에 정리했습니다.

## 쓸 때 지킬 것

- 직접 관리하거나 허락받은 도메인에만 쓰세요.
- 대상 서버에 직접 접속하거나 스캔하는 기능은 없습니다. 추가하지 마세요.
- 찾은 문제는 공개하지 말고 해당 기관에 먼저 알리세요.

## 한계

- 남이 모아 둔 자료를 쓰기 때문에 이미 고친 문제가 남아 있을 수 있습니다.
- 점수는 정해 둔 규칙으로 계산합니다. 실제 위험인지는 사람이 확인해야 합니다.

## 만든 사람

김영석 ([decmoon05](https://github.com/decmoon05)), 충남대학교 컴퓨터융합학부. 코드는 AI 코딩 도구(Claude Code)와 함께 작성했습니다.
