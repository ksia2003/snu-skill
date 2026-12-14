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

## 2. 스마트 학기 판별 및 도서관·PDF 열람 연동

- **현재 학기 자동 판별 및 계절학기 자동 전환**: `--year`와 `--semester`를 생략하면 수강신청 서버의 현재 학기를 자동 감지한다. 여름·겨울 계절학기 기간에 계절학기 미개설 정규 과목(예: `4190.408`)을 검색하면 직전/해당 정규 학기(`1학기` 또는 `2학기`)로 자동 전환해 조회하며 `auto_fallback_from_seasonal` 필드로 안내한다.
- **학과·단과대학 필터 (`--dept` / `department`)**: 정식 이름(`화학생물공학부`), 접미사 뺀 이름(`화학생물공학`), 줄임말(`화생공`, `컴공`, `전정`), 흔한 별칭(`수학` → 수리과학부), 영문명, 수강편람 코드(`458`)를 받는다. 단과대학 이름(`공과대학`, `자연대`)이면 그 대학 전체를 거른다. 학과 코드는 내장 목록(`snu_core/sugang_depts.py`, 2027학년도 1학기 기준)에서 먼저 찾고, 없을 때만 수강편람 사이트에 단과대학별로 물어본다. 여러 곳에 맞으면(예: `법학과` → 법과대학·법학전문대학원) 후보를 코드와 함께 알려 주는 입력 오류를 돌려주니 그중 하나로 다시 부르면 된다. 이 필터를 주면 검색어는 비워도 된다.
- **교과구분 필터 (`--class` / `classification`)**: `교양`, `전필`(전공필수), `전선`(전공선택), `전공`(전필+전선), `일선`, `교직`, `논문`, `대학원`, `공통`, `학사`를 쉼표로 여러 개 줄 수 있다. 겨울·여름 계절학기에 학기를 안 정하고 학과로 찾으면, 계절학기 결과가 없을 때 다음 정규학기(겨울이면 다음 해 1학기)로 넘어가 찾는다. 결과는 한 번에 최대 30건이고, 더 있으면 `--page`로 이어서 본다(`--page`는 수강편람 사이트의 10건 단위 쪽 번호).
- **중앙도서관 교재 즉시 연동**: `sugang_syllabus` 응답의 `textbooks` 목록에는 서울대 중앙도서관 소장 링크와 `library_record_id`(`82SNU_INST...`)가 자동 추출되어, `snu library search` / `hold` / `resolve`로 수업 교재를 바로 찾거나 예약할 수 있다.
- **첨부 강의계획서 안전 다운로드**: 공개 모드(`--access-mode public`)에서는 로컬 디스크 쓰기를 원천 차단하기 위해 웹 강의계획서 메타데이터(`sugang_syllabus`)만 노출하며, 실제 첨부 파일 저장(`sugang_download`)은 `personal-read` 및 `full` 모드에서 격리된 `downloads/` 폴더(`0600`)에 파일 시그니처 검증 후 저장된다.
