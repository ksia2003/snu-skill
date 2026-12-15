# 로컬 MCP & 직접 여는 커넥터 서버 연결 가이드

`snu-skill`은 본인 컴퓨터에 설치해 그 컴퓨터의 **터미널/데스크톱 AI**로 쓰는 도구다. 웹 AI 앱(Gemini 앱·웹, ChatGPT, claude.ai)에 스킬만 올려서는 쓸 수 없다. 아래 3장의 `snu serve`는 설치한 본인이 자기 컴퓨터를 켜 두고 인터넷 주소(터널)를 직접 열 때만 쓰는 고급 기능이고, 공식 지원 경로가 아니다.

## 1. 3단계 권한 분리 모드 (`--access-mode`)

`snu mcp`와 `snu serve`는 용도에 따라 세 가지 권한 모드를 제공한다:

| 모드 | 노출 도구 | 용도 및 보안 경계 |
|---|---|---|
| `public` | 비로그인 공개 도구 **38개** (`library_search`, `library_resolve`, `library_domestic`, `library_hours`, `library_facilities`, `library_spaces`, `library_proxy`, `etl_public`, `portal_calendar`, `portal_notices`, `portal_dept_notices`, `portal_dept_boards`, `portal_dining`, `campus_shuttle`, `campus_building`, `sugang_search`, `sugang_syllabus`, `sugang_seats`, `sugang_majors`, `sugang_plan` 포함) | 공용 조회용. 개인 계정·대출 이력·수강 과목·인증 브라우저 도구와 문서 다운로드·상태 변경·임의 로컬 파일 쓰기 도구가 노출되지 않는다. |
| `personal-read` (`--read-only`) | 공개 도구 + 본인 조회·원문/강의자료/첨부 계획서 열람 **108개** (`auth_status`, `mysnu_grades`, `mysnu_graduation`, `mysnu_record`, `mysnu_tuition`, `mysnu_cert_list`, `mysnu_cert_history`, `mysnu_cert_download`, `library_status`, `library_loans`, `library_seat_status`, `library_seats_free`, `library_rooms_free`, `library_my_bookings`, `library_download`, `library_pdf_toc`, `library_pdf_view`, `library_web_view`, `etl_courses`, `etl_upcoming`, `etl_assignments`, `etl_notices`, `etl_materials`, `etl_download`, `sugang_download`, `sugang_history_check`, `sugang_my`, `etl_assignment`, `etl_discussions`, `etl_quizzes`, `etl_inbox`, `mysnu_lecture_eval`, `mysnu_surveys`, `mysnu_status_changes`, `mysnu_major_programs`, `mysnu_scholarships`, `mysnu_scholarship_simulate` 포함) | **본인 전용** 읽기 모드. 등록금 고지서 PDF 저장(`mysnu_tuition_bill_pdf`)은 학교 뷰어가 요구하는 저장 사유를 학교에 기록한다. 예약·반납 연장·신청 취소 등 상태 변경 도구는 비활성화되지만, 본인 대출·수강 정보와 인증 세션을 사용하므로 토큰을 타인과 공유하면 안 된다. |
| `full` (기본값) | 전체 **156개** 도구 (`auth_login`, `auth_mobile_login`, `auth_save`, `library_renew`, `library_requests`, `library_hold`, `library_seat_book`, `library_room_book`, `library_booking_act`, `sugang_act`, `mysnu_tuition_installment`, `mysnu_cert_issue`, `etl_submit`, `etl_submission_comment`, `etl_discussion_post`, `etl_quiz_act`, `etl_message`, `mysnu_lecture_eval_submit`, `mysnu_survey_submit`, `mysnu_status_apply`, `mysnu_scholarship_apply` 포함) | **본인 전용** 전체 조작 모드. |

## 2. 로컬 MCP 연결 (Claude Desktop, Cursor, CLI AI)

UTF-8 바이트 스트림 기반 표준 입출력(`stdio`) MCP 서버로 실행되어 맥·윈도우·리눅스 모두에서 한글 인코딩 깨짐 없이 동작한다:

```bash
python3 /경로/snu-skill/scripts/snu mcp [--access-mode personal-read]
```

자동 등록(기존 설정을 덮어쓰지 않고 `.bak` 백업 생성, 기존 `snu` 항목 교체 시에만 `--force`):
```bash
python3 /경로/snu-skill/install.py --target claude-desktop
python3 /경로/snu-skill/install.py --target cursor
```

## 3. 직접 여는 커넥터 서버 (`snu serve`, 고급·공식 지원 아님)

웹사이트 AI에서 연결하려면 HTTPS 터널(Cloudflare Tunnel, Tailscale Funnel, ngrok 등) 주소가 필요하다.

### A. 서버 실행 및 보안 토큰 회전

```bash
# 1) 연결용 보안 Bearer 토큰 확인 (개인 데이터 폴더에 0600으로 저장)
python3 scripts/snu serve --show-token

# 2) 토큰 및 파일 서명 비밀키 재발급(회전)
#    실행 중인 `snu serve` 서버가 파일 변경을 즉시 감지해 이전 토큰과 이전 서명 링크를 자동 무효화함
#    (단, SNU_CONNECTOR_TOKEN 환경변수를 직접 지정한 경우 환경변수 토큰이 우선함)
python3 scripts/snu serve --rotate-token

# 3) 커넥터 서버 실행
python3 scripts/snu serve --host 127.0.0.1 --port 8765 --access-mode personal-read --public-url https://내-터널-주소.example.com
```

### B. 제품별 연결 방법

1. **ChatGPT Custom GPT Actions (OpenAPI 3.1 + Bearer API Key)**
   - 스키마 가져오기 URL: `https://내-터널-주소.example.com/openapi.json`
   - 인증 설정: `Authentication` → `API Key` → `Auth Type: Bearer` → 토큰 입력
   - 파일 반환 규격 준수:
     - 10 MB 이하의 PDF 문서는 ChatGPT Actions 표준 `openaiFileResponse` 배열(RFC 5987 `Content-Disposition` 파일명 헤더 포함)과 `pdf_download_url`로 함께 반환된다.
     - 렌더링된 PNG 페이지 이미지는 `image_urls` 배열(1시간 만료 HMAC 서명 URL)로, 10 MB 초과 대용량 PDF는 `pdf_download_url`로 제공된다.

2. **원격 MCP (Streamable HTTP `/mcp`, `2025-03-26` · `2025-06-18`)**
   - 엔드포인트: `https://내-터널-주소.example.com/mcp` (`POST`)
   - 인증 헤더: `Authorization: Bearer <토큰>` (쿼리 문자열 토큰은 로그 유출 방지를 위해 허용하지 않음)
   - 참고: 고정 Bearer 헤더 입력을 지원하는 MCP 클라이언트·게이트웨이는 바로 연결할 수 있으며, OAuth 전용 웹 클라이언트에서 연결할 때는 앞단 터널(Cloudflare Access 등) 인증을 함께 사용하는 것을 권장한다.
