# `snu-skill` — 서울대학교(SNU) 범용 AI 스킬 & 웹 커넥터

서울대학교 구성원이 **터미널형 AI(Claude Code, Codex, Gemini CLI 등)**, **데스크톱 AI(Claude Desktop, Cursor)**, 그리고 **웹사이트 AI(Claude 웹 커스텀 커넥터, ChatGPT Actions/커넥터)** 어디서든 똑같이 설치·연결해 서울대 서비스를 조작하고 논문·전자책을 바로 받아 읽을 수 있게 만든 도구입니다.

- **외부 패키지 의존성 0개**: Python 3.10 이상 표준 라이브러리와 본인 컴퓨터의 일반 브라우저(Chrome / Edge / Brave / Chromium)만으로 맥·윈도우·리눅스에서 바로 동작합니다.
- **개인정보 완전 격리**: 로그인 쿠키·토큰·내려받은 문서는 이 저장소 폴더 안이 아니라 운영체제 표준 개인 데이터 폴더(`~/.local/share/snu`, `~/Library/Application Support/snu`, `%LOCALAPPDATA%\snu`)에 소유자 전용 권한(`0700`/`0600`)으로 저장됩니다.

## 1. 빠른 설치

### A. 터미널 AI 스킬 & 데스크톱 MCP 자동 설치 (맥 / 윈도우 / 리눅스)

```bash
git clone <저장소_주소> snu-skill
cd snu-skill
python3 install.py
```

- 현재 컴퓨터에 설치된 AI 도구 폴더(`~/.claude/skills/snu`, `~/.agents/skills/snu`, `~/.codex/skills/snu`, `~/.cursor/mcp.json`)를 감지해 자동으로 연결합니다.
- Claude Desktop에도 등록하려면 `python3 install.py --target claude-desktop`을 실행합니다.

### B. 웹사이트 AI 플러그인 / 원격 커넥터 연결

```bash
# 1. 보안 연결 토큰 확인
python3 -B scripts/snu serve --show-token

# 2. 원격 MCP(/mcp) + OpenAPI 3.1(/openapi.json) 서버 실행
python3 -B scripts/snu serve --port 8765 --public-url https://내-터널-주소.example.com
```

- **Claude 웹 / MCP 지원 웹 AI**: 커넥터 URL에 `https://내-터널-주소.example.com/mcp`와 Bearer 토큰 입력 (페이지 이미지 인라인 표시 지원)
- **ChatGPT Custom GPT Actions**: 스키마 URL에 `https://내-터널-주소.example.com/openapi.json`과 Bearer 토큰 입력

## 2. 서울대 통합 로그인 (최초 1회)

```bash
./scripts/snu auth login
```

컴퓨터에 브라우저 로그인 창이 열리면 평소 쓰는 방법(모바일 인증, QR, 패스키, 아이디)으로 서울대 통합 로그인을 완료합니다. 로그인이 확인되면 세션이 자동 저장됩니다.

## 3. 현재 지원 기능 (`중앙도서관` 모듈)

- **통합 검색**: 소장 종이책(`books`), 온라인 전자책(`ebooks`), 학술논문(`articles`), 서울대 학위논문(`thesis`), 수업 지정도서(`course`) 검색 및 실시간 대출 가능 여부 조회
- **국내 전자도서관 통합 검색**: 북큐브·예스24·교보 전자도서관 소장 여부 일괄 확인 (`domestic`)
- **도서관 생활·시설**: 본관·관정관·분관 오늘 실시간 운영시간(`hours`) 및 스터디룸·시설 예약 경로(`facilities`) 조회
- **내 서재 조작**: 대출 현황·반납일 조회(`status`, `loans`), 반납 기한 연장(`renew`), 예약·희망도서·상호대차 조회 및 취소(`requests`), 대출 중 도서 예약(`hold`)
- **원문 다운로드 & 스마트 열람**:
  - 논문·학위논문·전자책 원문 PDF 자동 탐색 다운로드 (`download`)
  - 긴 문서의 목차(장·절) 추출 및 본문 키워드 등장 쪽수 탐색 (`pdf-toc`)
  - 원하는 페이지 묶음 고화질 이미지 변환 + 본문 텍스트 추출 (`pdf-view`)
  - 파일 저장이 없는 웹 전용 전자책·열람기 다중 페이지 묶음 캡처 및 본문 추출 (`web-view`)
