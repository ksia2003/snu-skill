# 서울대 강의 사이트 (`snu etl`) 상세 레퍼런스

`snu etl` 모듈은 서울대학교 **New eTL** 공개 포털(`etl.snu.ac.kr`: 시스템 공지·SNUON 공개강좌·e-Class)과 재학생 학습관리시스템(`myetl.snu.ac.kr`: Canvas LMS 기반 수강 과목·과제/퀴즈 마감·과목 공지·주차별 학습 모듈·강의자료 다운로드 및 열람)을 하나의 인터페이스로 조작한다.

## 1. 두 가지 인증 방식 (둘 중 편한 방식 사용)

1. **서울대 통합 로그인 브라우저 세션 공유 (기본)**
   ```bash
   python3 scripts/snu auth login --url https://myetl.snu.ac.kr
   ```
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
| PDF 강의안 원스텝 이미지·텍스트 열람 | `snu etl view "<file_id 또는 검색어>" [--course "<과목>"] --pages 1-5` | `library_pdf_view` (`target="etl:<file_id>"`) | `personal-read` |

## 3. 강의안 다운로드 및 즉시 열람 흐름

- 교수자가 과목 좌측의 `파일(Files)` 탭을 비활성화해 둔 과목에서도 `etl_materials`는 **주차별 학습 모듈(`modules`)** 항목에서 다운로드 가능한 `file_id`를 자동 추출하며, 공지·과제 본문에 삽입된 첨부 파일 링크는 `etl_notices`·`etl_assignments` 응답의 `attachments` 목록에서 확인할 수 있다.
- 명령행 프로세스 목록(`ps`)에 일회용 파일 검증 토큰(`?verifier=...`)이 남지 않도록 `snu etl download`와 `snu etl view`에는 원본 다운로드 URL 대신 숫자 `file_id`(또는 `etl:<file_id>`)를 전달하는 것을 권장한다.
- PDF 강의자료는 내려받는 즉시 `pdf_filename`이 부여되며, 원격 커넥터에서도 `library_pdf_toc(target="etl:<file_id>")` 또는 `library_pdf_view(target="etl:<file_id>", pages="1-5")`로 바로 목차 탐색과 슬라이드 이미지·본문 텍스트 열람이 가능하다.
- 원격 커넥터(`/files/...`)는 직접 렌더링한 `views/*.png` 페이지 이미지와 `.pdf` 문서만 `inline`으로 제공하며, 그 외 다운로드된 강의 첨부파일(`downloads/*.png`, `.pptx`, `.docx`, `.xlsx`, `.hwp`, `.hwpx`, `.ipynb`, `.py`, `.zip`, `.txt`, `.csv` 등)은 모두 `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` 헤더로 안전하게 전달된다.
