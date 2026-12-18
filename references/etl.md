# 서울대 강의 사이트 (`snu etl`) 상세 레퍼런스

`snu etl` 모듈은 서울대학교 **New eTL** 공개 포털(`etl.snu.ac.kr`: 시스템 공지·SNUON 공개강좌·e-Class)과 재학생 학습관리시스템(`myetl.snu.ac.kr`: Canvas LMS 기반 수강 과목·과제/퀴즈 마감·과목 공지·주차별 학습 모듈·강의자료 다운로드 및 열람)을 하나의 인터페이스로 조작한다.

## 1. 두 가지 인증 방식 (둘 중 편한 방식 사용)

1. **서울대 통합 로그인 세션 공유 (기본)**
   ```bash
   python3 scripts/snu auth login --mobile --id <통합아이디>   # 휴대폰 Smart Login 앱에 승인 요청, 번호를 학생에게 전달
   python3 scripts/snu auth save                              # 승인을 기다렸다가 저장
   ```
   - 휴대폰 승인 대신 로그인 창(QR·패스키·아이디)으로 하려면 `python3 scripts/snu auth login`.
   - eTL은 저장된 통합 로그인을 브라우저 없이 넘겨받아 세션을 연다(4초쯤, `references/login.md` 3장). 세션이 끝나면 한 번 다시 열고, 그래도 안 되면 통합 로그인 서버에 물어 끊겼으면 `[재로그인 필요]`, 살아 있으면 `[사이트 문제]`로 끝난다.
   - 한 번 로그인해 두면 저장된 서울대 통합 로그인(SSO) 쿠키로 도서관(`snu library`)과 강의 사이트(`snu etl`) 세션을 함께 사용한다.
2. **eTL(Canvas) 개인 액세스 토큰 등록 (2단계 인증 만료 없이 상시 자동 조회 추천)**
   - 웹 브라우저에서 `https://myetl.snu.ac.kr` 접속 → 좌측 메뉴 **계정(Account) → 설정(Settings) → 승인된 통합 서비스 → + 새 액세스 토큰** 발급
   - 프로세스 목록(`ps`)에 비밀값이 남지 않도록 표준 입력 또는 대화형 프롬프트로만 등록한다:
     ```bash
     python3 scripts/snu auth etl-token          # 터미널 보안 프롬프트로 입력 (0600 etl_auth.json 저장)
     python3 scripts/snu auth etl-token --clear  # 저장된 토큰 삭제
     ```
   - 또는 실행 환경변수로 `SNU_ETL_TOKEN`을 지정해도 동일하게 동작한다. 등록 시 `myetl.snu.ac.kr` 실시간 계정 검증을 통과한 토큰만 저장된다.

## 2. 명령어 및 도구 대응표

| 기능 | CLI 명령 | MCP / OpenAPI 도구명 | 권한 등급 |
|---|---|---|---|
| New eTL 공개 공지 / SNUON / e-Class 검색 | `snu etl public [--category notices\|snuon\|eclass\|all-open] [검색어]` | `etl_public` | `public` (비로그인) |
| 내 수강 과목 목록 조회 | `snu etl courses [--state active\|completed\|all] [--query 검색어]` | `etl_courses` | `personal-read` |
| 전체 과목 마감 임박 과제·퀴즈 통합 대시보드 | `snu etl upcoming [--days 14] [--include-submitted] [--course 과목] [--as-of YYYY-MM-DD[ HH:MM]]` | `etl_upcoming` (`as_of`) | `personal-read` |
| 과목별 과제·퀴즈 상세 및 제출 여부 조회 | `snu etl assignments "<과목명 또는 ID>" [--bucket upcoming\|unsubmitted\|all]` | `etl_assignments` | `personal-read` |
| 수강 과목 공지사항 통합 조회 | `snu etl notices [--course "<과목명 또는 ID>"] [--days 120] [--limit 15]` | `etl_notices` | `personal-read` |
| 과목 주차별 학습 모듈 및 강의자료 목록 | `snu etl materials "<과목명 또는 ID>" [--query "1주차"]` | `etl_materials` | `personal-read` |
| 강의자료·첨부파일 다운로드 | `snu etl download "<file_id 또는 검색어>" [--course "<과목>"]` | `etl_download` | `personal-read` |
| 과제 하나 자세히 (제출 방식·허용 파일·잠김·남은 횟수·내 제출 기록·표절 검사) | `snu etl assignment "<과목>" "<과제명 또는 ID>"` | `etl_assignment` | `personal-read` |
| 토론 주제 목록·글 읽기 | `snu etl discussions "<과목>" [주제]` | `etl_discussions` | `personal-read` |
| 퀴즈 목록·상세 (시도 횟수, 시간 제한, 내 시도) | `snu etl quizzes "<과목>" [퀴즈]` | `etl_quizzes` | `personal-read` |
| eTL 메시지함 읽기 | `snu etl inbox [대화ID] [--scope inbox\|unread\|sent\|archived\|starred]` | `etl_inbox` | `personal-read` |
| 과제 제출·재제출 (파일·텍스트·URL, 미리 보기 기본) | `snu etl submit "<과목>" "<과제>" --file a.pdf [--text ...] [--url ...] [--comment ...] [--agree-eula] [--execute]` | `etl_submit` | `full` |
| 제출물에 댓글 달기 | `snu etl comment "<과목>" "<과제>" "<댓글>" [--execute]` | `etl_submission_comment` | `full` |
| 토론 글쓰기·답글·수정·삭제 | `snu etl discuss "<과목>" "<주제>" "<내용>" [--action post\|reply\|edit\|delete] [--entry ID] [--execute]` | `etl_discussion_post` | `full` |
| 퀴즈 시작·문항 읽기·답 저장·제출 | `snu etl quiz "<과목>" "<퀴즈>" start\|questions\|answer\|submit [--answers JSON] [--access-code ...] [--execute]` | `etl_quiz_act` | `full` |
| 교수·조교·수강생에게 eTL 메시지 보내기·답장 | `snu etl message "<내용>" --course "<과목>" --to teachers\|tas\|<이름> [--subject ...] [--reply-to 대화ID] [--execute]` | `etl_message` | `full` |
| PDF 강의안 원스텝 이미지·텍스트 열람 | `snu etl view "<file_id 또는 검색어>" [--course "<과목>"] --pages 1-5` | `library_pdf_view` (`target="etl:<file_id>"`) | `personal-read` |

## 3. 강의안 다운로드 및 즉시 열람 흐름

- 교수자가 과목 좌측의 `파일(Files)` 탭을 비활성화해 둔 과목에서도 `etl_materials`는 **주차별 학습 모듈(`modules`)** 항목에서 다운로드 가능한 `file_id`를 자동 추출하며, 공지·과제 본문에 삽입된 첨부 파일 링크는 `etl_notices`·`etl_assignments` 응답의 `attachments` 목록에서 확인할 수 있다.
- 명령행 프로세스 목록(`ps`)에 일회용 파일 검증 토큰(`?verifier=...`)이 남지 않도록 `snu etl download`와 `snu etl view`에는 원본 다운로드 URL 대신 숫자 `file_id`(또는 `etl:<file_id>`)를 전달하는 것을 권장한다.
- PDF 강의자료는 내려받는 즉시 `pdf_filename`이 부여되며, 원격 커넥터에서도 `library_pdf_toc(target="etl:<file_id>")` 또는 `library_pdf_view(target="etl:<file_id>", pages="1-5")`로 바로 목차 탐색과 슬라이드 이미지·본문 텍스트 열람이 가능하다.
- 원격 커넥터(`/files/...`)는 직접 렌더링한 `views/*.png` 페이지 이미지와 `.pdf` 문서만 `inline`으로 제공하며, 그 외 다운로드된 강의 첨부파일(`downloads/*.png`, `.pptx`, `.docx`, `.xlsx`, `.hwp`, `.hwpx`, `.ipynb`, `.py`, `.zip`, `.txt`, `.csv` 등)은 모두 `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` 헤더로 안전하게 전달된다.

## 과제 제출·토론·퀴즈·메시지 (실행 도구)

- 실행 도구는 모두 `full` 모드에만 있고, 기본은 미리 보기다. 미리 보기는 보낼 내용과 막히는 이유(`problems`), 주의할 점(`warnings`: 마감 지남, 재제출, 표절 검사 동의 필요 등)을 돌려준다. `execute`/`--execute`를 줘야 실제로 보낸다.
- 과제 제출은 제출 방식(파일·텍스트·URL), 허용 확장자, 잠김·마감·남은 시도 횟수를 먼저 확인한다. 파일은 eTL 업로드 3단계(자리 받기 → 업로드 → 확인)로 올린 뒤 제출한다. 표절 검사(Turnitin 등) 동의가 필요한 과제는 `--agree-eula`(`agree_eula`)를 줘야 보낸다. 다시 내면 새 제출이 추가되고(eTL은 학생이 제출을 지울 수 없다), 결과에 새 시도 번호가 나온다.
- MCP/OpenAPI로 파일을 낼 때는 데이터 폴더의 `downloads/`·`uploads/` 안 파일이나 `{name, content_base64}`만 받는다(임의 로컬 파일 읽기 방지). CLI는 아무 경로나 받는다. 파일은 개당 100MB, base64는 25MB, 한 번에 10개까지.
- 퀴즈는 `start`(시도 시작, 시간 제한이 있으면 시작과 동시에 시간이 간다) → `questions` → `answer`(답 저장) → `submit` 순서다. `start`와 `submit`은 되돌릴 수 없다. 기본 퀴즈를 쓰지 않는 과목은 과제 목록의 퀴즈로 안내한다.
- 메시지의 `--to`는 `teachers`(교수 전체), `tas`(조교 전체), 또는 수강생·교수 이름(과목 안에서 찾는다)이다. 여러 명에게는 각자 따로 보낸다(단체 대화 아님).
- 토큰 방식과 로그인 쿠키 방식 둘 다 된다. 쿠키 방식의 실행은 eTL의 CSRF 토큰을 함께 보낸다.
- 표절 검사(CopyKiller) 서약이 있는 과제는 eTL 화면처럼 서약 시각을 함께 보낸다. 감독형(시험 감독 도구가 걸린) 퀴즈는 열지 않는다.
- 파일 업로드는 eTL 화면처럼 `no_redirect`와 `success_url`을 붙여 올린다(저장소가 S3든 네이버 클라우드든 같은 흐름).
- 토론 글 고치기는 eTL이 허용한 글에서만 된다. 권한이 없는 요청에 eTL이 401 `unauthorized`로 답하면 로그인 문제가 아니라 권한 문제로 알린다.
- 요청 모양은 eTL 화면 스크립트와 대조했고, 실제 제출·글쓰기·메시지 보내기는 아직 보내 보지 않았다(`request_verified=false`, [acts.md](acts.md)).
