# 서울대 캠퍼스 생활 & 마이스누 포털 (`snu portal`) 상세 레퍼런스

`snu portal` 모듈은 로그인 없이도 서울대학교 공식 학사일정(`www.snu.ac.kr`), 마이스누 포털 긴급·작업 공지(`my.snu.ac.kr`), 학교 대표 일반·채용·입찰 공지, 수강신청 시스템 공지(`sugang.snu.ac.kr`), 그리고 생활협동조합 캠퍼스 학식 메뉴(`snuco.snu.ac.kr`)를 한 곳에서 조회한다.

## 1. 명령어 및 도구 대응표

| 기능 | CLI 명령 | MCP / OpenAPI 도구명 | 권한 등급 |
|---|---|---|---|
| 서울대 공식 학사일정 조회 | `snu portal calendar [검색어] [--year 2026] [--month 3]` | `portal_calendar` | `public` (비로그인) |
| 마이스누·학교 대표·수강신청 공지 목록/검색 | `snu portal notices [검색어] [--category all\|mysnu\|general\|jobs\|bidding\|sugang]` | `portal_notices` | `public` (비로그인) |
| 공지사항 상세 본문 및 첨부 링크 열람 | `snu portal notices --id <general:179510\|mysnu:27083\|sugang:6551>` | `portal_notices` (`notice_id=...`) | `public` (비로그인) |
| 캠퍼스 전체 학식 메뉴·가격·운영시간 조회 | `snu portal dining [식당/메뉴] [--date YYYY-MM-DD\|today\|tomorrow] [--meal all\|breakfast\|lunch\|dinner]` | `portal_dining` | `public` (비로그인) |

## 2. 사용 팁

- **학년도 기준 학사일정**: 서울대 학년도(`--year 2026`)는 해당 연도 **3월**부터 다음 해 **2월**까지 이어지며, 응답의 `calendar_year`와 `start_date` 필드에 실제 달력 연도가 자동 계산되어 반환된다.
- **통합 공지(`--category all`)**: 마이스누 포털 긴급·시스템 공지(`mysnu`), 학교 대표 일반공지(`general`), 수강신청 공지(`sugang`)를 교차 배치해 한 번의 호출로 주요 학내 공지를 놓치지 않고 확인할 수 있다.
- **캠퍼스 학식(`portal dining`)**: 학생회관·자하연(2층/3층)·기숙사·두레미담·동원관·예술계·3식당·301동·302동·220동·75-1동 푸드코트·공대간이식당·버거운버거 등 캠퍼스 전체 식당의 메뉴·가격과 함께 `운영시간`, `혼잡시간` 안내까지 구조화해 반환한다.
