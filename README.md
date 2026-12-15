# `snu-skill` — 서울대학교(SNU) 범용 AI 스킬 & 웹 커넥터

서울대학교 구성원이 **터미널형 AI(Claude Code, Codex, Gemini CLI, Antigravity 등)**, **데스크톱 AI(Claude Desktop, Cursor)**, 그리고 **웹사이트 AI(ChatGPT Custom GPT Actions, 원격 MCP 커넥터)** 어디서든 똑같이 설치·연결해 서울대 서비스를 조작하고 논문·전자책을 바로 받아 읽을 수 있게 만든 개인용 도구입니다.

- **필수 외부 파이썬 패키지 0개**: Python 3.10 이상 표준 라이브러리와 본인 컴퓨터의 일반 브라우저(Chrome / Edge / Brave / Chromium)만으로 맥·윈도우·리눅스에서 바로 동작합니다.
  *(PDF 고화질 이미지 변환·텍스트 추출은 Linux/macOS의 `Poppler`(`pdftoppm`/`pdftotext`)가 있으면 자동 사용하며, 없는 윈도우·맥 환경에서는 저장소 폴더에서 `pip install ".[pdf]"` 또는 `pip install "snu-skill[pdf]"` 한 줄로 활성화됩니다.)*
- **개인정보 완전 격리**: 로그인 쿠키·토큰·내려받은 문서는 이 저장소 폴더 안이 아니라 운영체제 표준 개인 데이터 폴더(`~/.local/share/snu`, `~/Library/Application Support/snu`, `%LOCALAPPDATA%\snu`)에 격리 저장되며, 원격 커넥터에서는 인증 파일 접근과 임의 로컬 경로 쓰기가 원천 차단됩니다.

## 1. 빠른 설치

### A. 터미널 AI 스킬 & 데스크톱 MCP 자동 설치 (맥 / 윈도우 / 리눅스)

```bash
git clone https://github.com/ksia2003/snu-skill.git snu-skill
cd snu-skill
python3 install.py          # Windows는: python install.py
```

- 현재 컴퓨터에 있는 AI 도구 폴더(`~/.claude/skills/snu`, `~/.agents/skills/snu`, `~/.codex/skills/snu`, `~/.gemini/skills/snu`, `~/.gemini/config/skills/snu`, `~/.cursor/mcp.json`)를 감지해 기존 링크·폴더·설정을 덮어쓰지 않고 안전하게 연결합니다(기존 항목 교체 시에만 `--force` 사용).
- Claude Desktop 등록: `python3 install.py --target claude-desktop`

### B. 웹사이트 AI 플러그인 / 원격 커넥터 연결

```bash
# 1. 보안 연결 토큰 확인 (타인 공유 금지)
python3 scripts/snu serve --show-token

# 2. 원격 MCP(/mcp) + OpenAPI 3.1(/openapi.json) 서버 실행
python3 scripts/snu serve --port 8765 --public-url https://내-터널-주소.example.com
```

- **권한 모드 분리 (`--access-mode`)**:
  - `--access-mode public`: 비로그인 공개 도서관·eTL 공개강좌·학사일정·공지·학식·수강편람·실시간 여석 조회만 노출 (개인 대출·계정 정보, 문서 다운로드·계정 상태 변경 및 임의 로컬 파일 쓰기 차단)
  - `--access-mode personal-read` (또는 `--read-only`): 본인 전용 대출 조회 및 원문 열람만 허용 (예약·연장·취소 차단)
  - `--access-mode full` (기본값): 본인 전용 전체 기능
- **ChatGPT Custom GPT Actions**: 스키마 URL에 `https://내-터널-주소.example.com/openapi.json`, 인증은 `API Key (Bearer)` 선택 후 토큰 입력
- **원격 MCP 클라이언트 (`/mcp`)**: `Authorization: Bearer <토큰>` 헤더 사용 (자세한 안내: [references/connectors.md](references/connectors.md))

## 2. 서울대 통합 로그인 & eTL 토큰 설정 (최초 1회)

```bash
python3 scripts/snu auth login --mobile --id <통합아이디>   # 휴대폰 Smart Login 앱 승인 (비밀번호 없음)
python3 scripts/snu auth save                              # 앱에서 번호를 고르면 승인을 기다렸다가 저장
python3 scripts/snu auth login         # 또는 브라우저 로그인 창 (Windows: scripts\snu.cmd auth login)
python3 scripts/snu auth etl-token     # 선택: eTL(myetl.snu.ac.kr) 개인 액세스 토큰 등록 (2FA 만료 없이 상시 자동 조회)
```

`--mobile`은 도구가 로그인 화면에서 모바일 인증을 요청하고 앱에서 고를 번호를 알려 줍니다(아이디는 기억). 브라우저 로그인 창이 열리면 평소 쓰는 방법(모바일 인증, QR, 패스키, 아이디)으로 서울대 통합 로그인을 완료합니다. 도서관·eTL 서버 실시간 검증까지 통과한 뒤에만 세션이 저장됩니다.

## 3. 현재 지원 기능

조회는 바로, 실행(신청·제출·예약·취소)은 모두 기본 미리 보기이고 `--execute`일 때만 보냅니다. 실행 도구는 본인 전용 `full` 모드에만 나옵니다. 수강신청 보안숫자는 사람에게 넘기고, 등록금·우편 증명서 비용은 학생이 직접 이체합니다.

### A. 중앙도서관 (`snu library`)
- **통합 검색**: 소장 종이책(`books`), 온라인 전자책(`ebooks`), 학술논문(`articles`), 서울대 학위논문(`thesis`), 수업 지정도서(`course`) 검색 및 실시간 대출 가능 여부 조회
- **국내 전자도서관 통합 검색**: 북큐브·예스24·교보 전자도서관 소장 여부 일괄 확인 (`domestic`)
- **도서관 생활·시설**: 본관·관정관·분관 오늘 실시간 운영시간(`hours`) 및 스터디룸·시설 예약 경로(`facilities`) 조회
- **내 서재 조작**: 대출 현황·반납일 조회(`status`, `loans`), 반납 기한 연장(`renew`), 예약·희망도서·상호대차 조회 및 취소(`requests`), 대출 중 도서 예약(`hold`)
- **원문 다운로드 & 스마트 열람**:
  - 논문·학위논문·전자책 원문 PDF 자동 탐색 다운로드 (`download`)
  - 긴 문서의 목차(장·절) 추출 및 본문 키워드 등장 쪽수 탐색 (`pdf-toc`)
  - 원하는 페이지 묶음 고화질 이미지 변환 + 지정 쪽 본문 텍스트 추출 (`pdf-view`)
  - 파일 저장이 없는 웹 전용 전자책·열람기 다중 페이지 묶음 캡처 및 본문 추출 (`web-view`)

### B. 서울대 강의 사이트 New eTL (`snu etl`)
- **비로그인 공개 조회 (`public`)**: New eTL 시스템 공지사항, SNUON 공개 강좌, e-Class 강좌 통합 검색
- **수강 과목 & 마감 일정 대시보드**: 내 수강 과목 조회(`courses`), 전체 수강 과목의 마감 임박·미제출 과제 및 퀴즈 통합 조회(`upcoming`), 과목별 과제·제출 상태·배점·지시문 조회(`assignments`)
- **과목 공지 & 주차별 강의자료**: 전체 수강 과목 공지사항 통합 조회(`notices`), 주차별 학습 모듈 및 강의자료 목록(`materials`)
- **강의자료 다운로드 & 즉시 슬라이드 열람**: 강의안·첨부파일(`.pdf`, `.pptx`, `.docx`, `.hwp`, `.hwpx`, `.ipynb`, `.zip` 등) 안전 다운로드(`download`) 및 PDF 강의안 원스텝 슬라이드 이미지·텍스트 열람(`view`)

### C. 캠퍼스 생활 & 마이스누 포털 (`snu portal`, 비로그인)
- **공식 학사일정 (`calendar`)**: 학년도·월·키워드(수강신청, 등록, 휴학 등)별 서울대 학사일정 조회
- **통합 캠퍼스 공지 (`notices`)**: 마이스누 포털 긴급·작업 공지(`mysnu`), 학교 대표 일반·채용·입찰 공지(`general`·`jobs`·`bidding`), 수강신청 시스템 공지(`sugang`) 통합 검색 및 상세 본문·첨부 링크 열람
- **캠퍼스 전체 학식 (`dining`)**: 학생회관·자하연·기숙사·두레미담·301동·302동·동원관·예술계 등 14개 학내 식당의 날짜별 아침·점심·저녁 메뉴, 가격, 운영시간, 혼잡시간 조회

### D. 수강편람 & 실시간 여석 (`snu sugang`)
- **강좌 검색 (`search`)**: 과목명·교과목번호·교수명·학년도·학기(`1`·`summer`·`2`·`winter`)·과정(`undergrad`/`grad`)·여석 유무별 검색
- **강의계획서 상세 (`syllabus`)**: 수강신청 일차별 제한 규정(`openLtRemk`), 수업 개요, 성적 평가 비중, 생성형 AI 활용 방침, 주차별 수업 계획, 중앙도서관 소장 교재(`library_record_id`) 자동 연동 조회
- **실시간 수강여석 & 장바구니 경쟁률 (`seats`)**: 분반별 현재 신청 인원, 정원, 재학생 정원, 남은 여석, 장바구니 인원·경쟁률, 수강반 제한 일괄 확인
- **첨부 강의계획서 다운로드 & 즉시 열람 (`download`, `view`)**: 교수자가 첨부한 강의계획서 파일(`.pdf`, `.docx`, `.hwp` 등) 안전 다운로드 및 PDF 페이지 이미지·본문 열람
- **세부 전공 (`majors`, `search --major`)**: 학과 안 전공과 연합·연계전공 목록, 세부 전공별 개설 강좌
- **시간표 확인 (`plan`, `history`)**: 시간 겹침, 학점 합계와 상한, 정원 마감, 선수과목, 예전에 들은 과목과 재수강 가능 여부(로그인)
- **수강신청 실행 (`my`, `act`)**: 관심강좌·장바구니·신청 내역 조회, 담기/빼기와 수강신청·취소. 미리 보기가 기본이고, 보안숫자는 그림을 넘겨 사람이 입력한다(`full` 모드 전용)

### E. 학과·단과대 공지, 셔틀·건물 (`snu portal dept-notices`, `snu campus`, 비로그인)
- 단과대 16곳·대학원·학과·관악학생생활관·학생처 등 공지 게시판 125개 통합 검색, 캠퍼스 셔틀 다음 출발 시각, 건물 번호·이름 찾기

### F. 마이스누 (`snu mysnu`, 로그인)
- 성적·졸업요건·학적, 등록금 고지 금액·가상계좌·분납 신청·고지서 PDF, 전자증명서 발급·PDF 받기(교육비납입증명서 포함), 종이 증명서 우편 신청, 인터넷 출력 증명서(학생 윈도우 PC로 넘김)
- 휴학·복학·자퇴·전과 등 학적변동 신청, 교내 장학 신청·모의 판정, 강의평가·강좌설문 제출

### G. eTL 실행 (`snu etl`, 로그인)
- 과제 제출·재제출, 제출 댓글, 토론 글쓰기, 퀴즈 응시, 받은 메시지와 교수·조교에게 메시지

### H. 도서관 좌석·스터디룸 (`snu library seat`)
- 관정관·본관 실시간 좌석, 좌석·스터디룸 예약, 취소·반납·연장·자리 옮기기

### J. 전용 도구가 없는 서울대 사이트 (`snu web`)
- 로그인된 브라우저로 보건진료소 예약, 상담 신청, 안내 페이지 등 아무 서울대 화면이나 읽고 입력·클릭(클릭은 기본 미리 보기, 비밀번호는 학생이 직접)

### I. 학생 생활 (`snu extra`, `snu career`, `snu dorm`, `snu facility`, `snu sports`)
- 비교과 프로그램 검색·신청·취소·스크랩, 학습·글쓰기 상담 예약
- 경력개발센터 공지·채용·행사·프로그램 신청, 상담·VR 면접 예약, 멘토링
- 관악학생생활관 안내·식단·입주신청·퇴사, 예약하샤 공간 예약·시설 고장신고, 스포츠진흥원 체육시설 예약(휴대폰 승인 로그인)

### K. 점검 (`snu doctor`)
- 기능별로 학교 화면과 아직 맞는지 읽기만으로 확인하고, 깨진 곳은 `snu web`으로 대신 열 주소를 알려 줌

## 4. 자동화 보안·프로토콜 검증 테스트

```bash
python3 -m unittest discover -s tests -v
```

---

## 5. Quick Start (English)

`snu-skill` is a zero-dependency (`Python >= 3.10` standard library only) Seoul National University CLI skill, local `stdio` MCP server, and remote Web AI Connector (Streamable HTTP MCP `/mcp` + OpenAPI 3.1 `/openapi.json`). All session cookies, tokens, and downloaded documents are isolated outside the repository in OS-native private user data directories (`~/.local/share/snu`, `~/Library/Application Support/snu`, `%LOCALAPPDATA%\snu`).

### Install & Authenticate

```bash
git clone https://github.com/ksia2003/snu-skill.git snu-skill
cd snu-skill
python3 install.py                     # Windows: python install.py
python3 scripts/snu auth login --mobile --id <SNU id>   # Phone approval in the Smart Login app (no password)
python3 scripts/snu auth save                           # Waits for the approval, then saves the session
python3 scripts/snu auth login         # Or sign in via your local Chrome/Edge browser (SNU SSO)
python3 scripts/snu auth etl-token     # Optional: register a myetl.snu.ac.kr personal access token
```

### Core Modules (156 Unified CLI / MCP / OpenAPI Tools)
- **`snu library`**: Search SNU Central Library books, ebooks, articles, theses, course reserves, and Korean ebook platforms (`Bookcube`, `Yes24`, `Kyobo`); check live branch hours, loan status, renewals, holds, PDF downloads, TOC/keyword search (`pdf-toc`), page rendering (`pdf-view`), and web-reader batch capture (`web-view`).
- **`snu etl`**: Browse public New eTL notices / SNUON / e-Class courses (`public`), or manage your enrolled courses (`courses`), upcoming assignment & quiz deadlines (`upcoming`, `assignments`), announcements (`notices`), weekly lecture materials (`materials`), downloads (`download`), and slide viewing (`view`).
- **`snu portal`** *(no login required)*: Query the official SNU Academic Calendar (`calendar`), unified campus/mySNU/registration notices (`notices`), and daily menus/hours across all 14 campus cafeterias (`dining`).
- **`snu campus`** *(no login required)*: Campus shuttle routes, stops and the next departure with 학기/계절학기/방학 timetables picked from the official academic calendar, the Gwanak↔Siheung shuttle and buses through campus (`shuttle`); find a Gwanak building by number, classroom code (`26-B101`), name, nickname (`학관`, `중도`) or a shop inside it, with map links (`building`).
- **`snu mysnu`** *(login required)*: Your own mySNU records: overall and per-term GPA, credits and course grades (`grades`), graduation requirement status from the graduation self-check with unmet conditions and a stale-result flag (`graduation`), and enrollment status, year, majors, advisor, leave/return application history, open status-change windows and academic warnings (`record`), plus leave/return/withdrawal/record-fix/department-transfer/major-assignment applications (`status`, `majors-multi`, `status-apply`) and in-school scholarships (`scholarships`, `scholarship-simulate`, `scholarship-apply`); applications are full mode only and preview by default, and pledges, consent and declarations are handed to the caller to confirm. Resident registration number, birth date, gender and nationality are never returned.
- **`snu extra` / `snu career` / `snu dorm` / `snu facility` / `snu sports`**: Extracurricular programs, the career center, the dormitory, room booking and fault reports, and sports facility booking: search, apply, book and cancel (acts preview by default).
- **`snu library seat`**: Live seat counts, seat and study-room booking, cancel, return, extend and move.
- **`snu sugang`** *(no login required for catalog/seats)*: Search SNU Course Catalog (`search`), inspect full syllabi, grading weights, AI policies, weekly schedules, and linked Central Library textbooks (`syllabus`), check real-time seat/quota/cart competition (`seats`), download/view attached syllabus files (`download`, `view`), list sub-majors (`majors`, `search --major`), check a timetable for clashes, credit totals, full sections and prerequisites (`plan`), check past courses and retake eligibility (`history`, login), list your interest courses, cart and registrations (`my`, login), and add/remove interest courses and cart items or register/drop (`act`, full mode; preview by default, the security digits are typed by a person).

### Connect Desktop & Website AIs
- **Claude Desktop / Cursor (`stdio` MCP)**: `python3 install.py --target claude-desktop` (or `--target cursor`)
- **ChatGPT Actions / Remote MCP (`snu serve`)**:
  ```bash
  python3 scripts/snu serve --show-token
  python3 scripts/snu serve --port 8765 --access-mode personal-read --public-url https://your-tunnel.example.com
  ```
  - Access modes: `public` (38 unauthenticated read-only tools; blocks personal account data, document downloads, mutations, and arbitrary local file writes), `personal-read` (108 read/download/view tools), `full` (all 156 tools). See [references/connectors.md](references/connectors.md) for details.
