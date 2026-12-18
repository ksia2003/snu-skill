# 서울대 수강편람 & 실시간 여석 (`snu sugang`) 상세 레퍼런스

`snu sugang` 모듈은 서울대학교 수강신청 시스템(`sugang.snu.ac.kr`)과 강의계획서 첨부 저장소(`shine.snu.ac.kr`)를 연동해 강좌 검색, 강의계획서·성적 비중·주차별 수업 계획·생성형 AI 활용 방침 조회, 중앙도서관 교재 연동, 분반별 실시간 수강여석·장바구니 경쟁률 확인, 첨부 강의계획서 다운로드 및 열람을 수행한다.

## 1. 명령어 및 도구 대응표

| 기능 | CLI 명령 | MCP / OpenAPI 도구명 | 권한 등급 |
|---|---|---|---|
| 개설 강좌 검색 (과목명·교과목번호·교수·여석 필터) | `snu sugang search "<과목명 또는 교과목번호>" [--prof 교수명] [--year 2026] [--semester 1\|summer\|2\|winter] [--available]` | `sugang_search` | `public` (비로그인) |
| 학과·단과대학별 개설 강좌 (교과구분 필터) | `snu sugang search [검색어] --dept "<학과·단과대학>" [--class 전공\|전필\|전선\|교양\|...] [--limit 30] [--page N]` | `sugang_search` (`department`, `classification`) | `public` (비로그인) |
| 강좌 상세·수강제한·성적비중·주차계획·교재·AI 방침 | `snu sugang syllabus "<교과목번호 또는 과목명>" [--section 001] [--year 2026] [--semester 2]` | `sugang_syllabus` | `public` (비로그인) |
| 분반별 실시간 수강여석·정원·장바구니 경쟁률·제한 규정 | `snu sugang seats "<교과목번호 또는 과목명>" [--section 001] [--year 2026] [--semester 2]` | `sugang_seats` | `public` (비로그인) |
| 첨부 강의계획서 파일(`.pdf`, `.docx`, `.hwp` 등) 다운로드 | `snu sugang download "<교과목번호 또는 과목명>" [--section 001] [--lang auto\|ko\|en]` | `sugang_download` | `personal-read` |
| 첨부 PDF 강의계획서 원스텝 이미지·텍스트 열람 | `snu sugang view "<교과목번호 또는 과목명>" [--section 001] --pages 1-3` | `sugang_download` → `library_pdf_view` (`target=<pdf_filename>`) | `personal-read` |
| 학과 안 세부 전공·연합/연계전공 목록 | `snu sugang majors [학과] [--year] [--semester]` | `sugang_majors` | `public` (비로그인) |
| 세부 전공으로 강좌 거르기 | `snu sugang search --dept "<학과>" --major "<세부 전공>"` (연합전공은 `--major`만) | `sugang_search` (`major`) | `public` (비로그인) |
| 시간표 짜기: 시간 겹침·학점 합계·상한·정원 마감·선수과목 | `snu sugang plan 4190.101(001) 4190.210(001) ... [--cap 18] [--no-prereq]` | `sugang_plan` | `public` (비로그인) |
| 예전에 들은 과목인지·재수강 가능한지·선수과목을 들었는지 | `snu sugang history <과목들>` | `sugang_history_check` | `personal-read` |
| 내 관심강좌·장바구니·예비수강신청·수강신청 내역 | `snu sugang my [interest\|cart\|precart\|registered\|preregistered]` | `sugang_my` | `personal-read` |
| 관심강좌·장바구니 담기/빼기, 수강신청·취소, 예비수강신청·취소 | `snu sugang act <동작> <교과목번호(분반)> [--execute] [--code 숫자] [--confirm-retake]` | `sugang_act` | `full` (본인 전용) |

## 2. 스마트 학기 판별 및 도서관·PDF 열람 연동

- **현재 학기 자동 판별 및 계절학기 자동 전환**: `--year`와 `--semester`를 생략하면 수강신청 서버의 현재 학기를 자동 감지한다. 여름·겨울 계절학기 기간에 계절학기 미개설 정규 과목(예: `4190.408`)을 검색하면 직전/해당 정규 학기(`1학기` 또는 `2학기`)로 자동 전환해 조회하며 `auto_fallback_from_seasonal` 필드로 안내한다.
- **학과·단과대학 필터 (`--dept` / `department`)**: 정식 이름(`화학생물공학부`), 접미사 뺀 이름(`화학생물공학`), 줄임말(`화생공`, `컴공`, `전정`), 흔한 별칭(`수학` → 수리과학부), 영문명, 수강편람 코드(`458`)를 받는다. 단과대학 이름(`공과대학`, `자연대`)이면 그 대학 전체를 거른다. 학과 코드는 내장 목록(`snu_core/sugang_depts.py`, 2027학년도 1학기 기준)에서 먼저 찾고, 없을 때만 수강편람 사이트에 단과대학별로 물어본다. 여러 곳에 맞으면(예: `법학과` → 법과대학·법학전문대학원) 후보를 코드와 함께 알려 주는 입력 오류를 돌려주니 그중 하나로 다시 부르면 된다. 이 필터를 주면 검색어는 비워도 된다.
- **교과구분 필터 (`--class` / `classification`)**: `교양`, `전필`(전공필수), `전선`(전공선택), `전공`(전필+전선), `일선`, `교직`, `논문`, `대학원`, `공통`, `학사`를 쉼표로 여러 개 줄 수 있다. 겨울·여름 계절학기에 학기를 안 정하고 학과로 찾으면, 계절학기 결과가 없을 때 다음 정규학기(겨울이면 다음 해 1학기)로 넘어가 찾는다. 결과는 한 번에 최대 30건이고, 더 있으면 `--page`로 이어서 본다(`--page`는 수강편람 사이트의 10건 단위 쪽 번호).
- **중앙도서관 교재 즉시 연동**: `sugang_syllabus` 응답의 `textbooks` 목록에는 서울대 중앙도서관 소장 링크와 `library_record_id`(`82SNU_INST...`)가 자동 추출되어, `snu library search` / `hold` / `resolve`로 수업 교재를 바로 찾거나 예약할 수 있다.
- **첨부 강의계획서 안전 다운로드**: 공개 모드(`--access-mode public`)에서는 로컬 디스크 쓰기를 원천 차단하기 위해 웹 강의계획서 메타데이터(`sugang_syllabus`)만 노출하며, 실제 첨부 파일 저장(`sugang_download`)은 `personal-read` 및 `full` 모드에서 격리된 `downloads/` 폴더(`0600`)에 파일 시그니처 검증 후 저장된다.

## 3. 수강신청 준비 (`majors`, `plan`, `history`)

- **세부 전공 (`--major` / `major`)**: 학과 안 전공(예: 전기정보공학부의 `인공지능반도체`)은 `--dept`와 함께 준다. 연합·연계전공(예: `계산과학`)은 `--major`만 줘도 된다. 이름 일부, 코드 모두 받는다. 어떤 이름이 있는지는 `snu sugang majors <학과>`로 본다.
- **`plan`**: 과목을 `교과목번호(분반)`으로 최대 15개 받아 각 강좌의 시간·학점·정원·남은 자리를 붙이고, 요일별로 겹치는 시간(몇 분 겹치는지), 학점 합계와 상한(`--cap`, 기본 18) 초과, 정원이 찬 강좌, 시간이 아직 안 정해진 강좌, 강의계획서의 선수과목을 알려 준다. 분반을 안 주고 분반이 여럿이면 후보를 돌려준다. 학점 상한은 대학마다 다르다(보통 18학점, 직전 두 정규학기 평점 3.3 이상이면 21학점). 상한은 호출하는 쪽이 정확히 알 때 `--cap`으로 준다.
- **`history`** (로그인 필요): `plan` 결과에 마이스누 성적을 합쳐, 같은 교과목번호나 같은 과목명을 예전에 들었는지, 학부 기준 재수강이 가능한지(C+ 이하·F만, 재수강 성적은 A0까지), 선수과목 이름이 성적표에 있는지 알려 준다. 선수과목 확인은 이름 비교라 참고용이다.

## 4. 수강신청 실행 (`my`, `act`)

- **로그인**: `snu auth login --mobile`(휴대폰 승인) 또는 `snu auth login` 뒤 `snu auth save`로 저장한 통합 로그인(SSO)으로 수강신청 사이트 세션을 한 번 열고, 수강신청 사이트 쿠키만 `sugang_state.json`(`0600`)에 저장해 다시 쓴다. 세션은 브라우저 없이 연다(3초쯤). 세션이 끝나면 한 번 다시 열고, 그래도 안 되면 통합 로그인 서버에 물어 끊겼으면 `[재로그인 필요]`, 살아 있으면 `[사이트 문제]`로 끝난다. 수강신청 사이트는 한 계정에 한 세션만 허락하므로, 이 도구가 세션을 열면 다른 브라우저에 열린 수강신청 화면은 로그아웃된다(응답의 `session_note`).
- **동작**: `interest_add`/`interest_remove`(관심강좌), `cart_add`/`cart_remove`(장바구니), `precart_add`/`precart_remove`(예비 장바구니), `register`/`cancel`(수강신청·취소), `preregister`/`precancel`(예비수강신청·취소).
- **미리 보기가 기본**: `--execute` 없이 부르면 아무것도 보내지 않고, 보낼 주소와 양식(`would_send`)과 강좌 정보·경고만 돌려준다(`status: preview`, `sent: false`). 로그인도 필요 없다.
- **보안숫자**: 수강신청·취소와 예비수강신청은 사이트가 사람에게 보여 주는 보안숫자를 요구한다. 이 도구는 숫자를 읽거나 우회하지 않는다. `--execute`만 주면 보안숫자 그림을 `downloads/`(`0600`)에 저장하고 `status: needs_security_code`와 그림 경로(MCP에서는 그림 자체)를 돌려준다. 사람이 읽은 숫자를 `--code`로 다시 부르면 그때 보낸다. 그 사이 세션이 바뀌면 새 그림을 다시 준다.
- **재수강 확인**: 사이트가 재이수 과목이라고 확인을 물으면 `status: needs_retake_confirmation`으로 멈춘다. `--confirm-retake`로 다시 부르면 동의하고 보낸다.
- **결과**: `done`(사이트가 받아들임), `refused`(사이트의 거절 문구를 `message`로 그대로), `taken_over`(다른 곳에서 수강신청 사이트에 로그인해 이 세션이 끊김).
- **확인 안 된 부분**: 담기와 수강신청 요청 모양은 사이트 스크립트에서 확인했다. 빼기(`*_remove`, `precancel`)의 요청 모양은 사이트 스크립트로 추정했다. `my`의 다섯 목록은 실제 계정으로 로그인해 빈 목록까지 확인했고, 강좌가 들어 있는 목록은 강좌 검색과 같은 화면 구조로 가정해 읽는다(과목번호가 보이는데 해석하지 못하면 그 줄을 그대로 돌려준다). 추정한 부분은 응답에 `request_verified: false` / `verified: false`로 표시된다. 수강신청 기간 밖에는 사이트가 거절한다.
- **권한**: `sugang_act`는 `full` 모드에서만, `sugang_my`·`sugang_history_check`는 `personal-read` 이상에서만 노출된다. `public` 모드에서 부르면 도구가 없다는 오류가 난다.

실행 도구마다 실제 전송으로 확인했는지(`request_verified`)와 학교 화면 대조 상태는 [acts.md](acts.md)에 있다.
