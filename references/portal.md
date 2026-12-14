# 서울대 캠퍼스 생활 & 마이스누 포털 (`snu portal`) 상세 레퍼런스

`snu portal` 모듈은 로그인 없이도 서울대학교 공식 학사일정(`www.snu.ac.kr`), 마이스누 포털 긴급·작업 공지(`my.snu.ac.kr`), 학교 대표 일반·채용·입찰 공지, 수강신청 시스템 공지(`sugang.snu.ac.kr`), 그리고 생활협동조합 캠퍼스 학식 메뉴(`snuco.snu.ac.kr`)를 한 곳에서 조회한다.

## 1. 명령어 및 도구 대응표

| 기능 | CLI 명령 | MCP / OpenAPI 도구명 | 권한 등급 |
|---|---|---|---|
| 서울대 공식 학사일정 조회 | `snu portal calendar [검색어] [--year 2026] [--month 3]` | `portal_calendar` | `public` (비로그인) |
| 마이스누·학교 대표·수강신청 공지 목록/검색 | `snu portal notices [검색어] [--category all\|mysnu\|general\|jobs\|bidding\|sugang]` | `portal_notices` | `public` (비로그인) |
| 공지사항 상세 본문 및 첨부 링크 열람 | `snu portal notices --id <general:179510\|mysnu:27083\|sugang:6551>` | `portal_notices` (`notice_id=...`) | `public` (비로그인) |
| 학과·단과대·기관 공지 최신 글 / 여러 게시판 제목 검색 | `snu portal dept-notices [--dept 이름] [--query 검색어] [--limit N] [--pages N] [--all]` | `portal_dept_notices` | `public` (비로그인) |
| 공지 모아 보기에 등록된 게시판 목록 | `snu portal dept-boards [--dept 이름]` | `portal_dept_boards` | `public` (비로그인) |
| 캠퍼스 전체 학식 메뉴·가격·운영시간 조회 | `snu portal dining [식당/메뉴] [--date YYYY-MM-DD\|today\|tomorrow] [--meal all\|breakfast\|lunch\|dinner]` | `portal_dining` | `public` (비로그인) |

## 2. 사용 팁

- **학년도 기준 학사일정**: 서울대 학년도(`--year 2026`)는 해당 연도 **3월**부터 다음 해 **2월**까지 이어지며, 응답의 `calendar_year`와 `start_date` 필드에 실제 달력 연도가 자동 계산되어 반환된다.
- **통합 공지(`--category all`)**: 마이스누 포털 긴급·시스템 공지(`mysnu`), 학교 대표 일반공지(`general`), 수강신청 공지(`sugang`)를 교차 배치해 한 번의 호출로 주요 학내 공지를 놓치지 않고 확인할 수 있다.
- **마이스누 전체공지 검색**: 검색어를 주면(`snu portal notices 복학 --category mysnu`) 마이스누 전체공지 게시판(`my.snu.ac.kr/ctt/bb/bulletin?b=1`) 전체를 제목으로 검색해 최신순으로 보여 준다. 게시판 분류(예: `긴급/작업공지`, `예비군`)는 `board_prefix`, 사이트 전체 일치 건수는 `mysnu_board_total`에 담기고, `--page`로 다음 글을 볼 수 있다(`--limit` 21 이상이면 한 쪽에 50건). 검색어가 없으면 로그인 화면의 긴급·작업 공지만 보여 준다. 이 게시판에는 학사(복학·등록) 안내 분류가 따로 없어서, 복학 신청 안내 자체는 다른 곳(학과·단과대학 공지 등)에 올라올 수 있다.
- **학과·단과대 공지 모아 보기(`portal dept-notices`)**: 단과대학 16곳 중 14곳과 학부대학, 학과·연합전공, 학생처·경력개발센터·국제협력본부의 공지 게시판 94개를 읽는다(목록은 `snu portal dept-boards`, 데이터는 `snu_core/dept_boards.py`). `--dept`는 이름 일부나 흔한 줄임말(`화생공`, `컴공`, `공대`)을 받고, 학과 게시판이 없거나 단과대 게시판을 함께 쓰는 학과(예: 농생대 학과들, 정치외교학부)는 단과대 게시판으로 이어 준다. `--query`는 글 제목에서 찾고, `--dept` 없이 주면 등록된 모든 게시판에서 찾는다(20초 안팎). 결과는 날짜 최신순이고 날짜·제목·링크·게시판만 담으며 작성자 이름은 담지 않는다. 응답하지 않은 게시판은 `failed_boards`로 알려 주고 나머지 결과는 그대로 준다.
  - 게시판 형식: SNU WordPress(카테고리 RSS, `?s=` 검색), SNU 표준 CMS(`bbsidx`, `qt=t&q=` 검색), KBoard(`keyword=&target=title`), 그누보드(`sfl=wr_subject&stx=`), 전자정부 프레임워크(`searchCondition=1&searchKeyword=`)와 사이트별 몇 가지. 학과를 하나 더하려면 `dept_boards.BOARDS`에 한 줄을 넣으면 된다.
  - 아직 못 읽는 곳: 미술대학(사이트 연결 안 됨), 철학과·사회복지학과·농경제사회학부·지리학과·건축학과 자체 게시판(접속 거부나 형식 미확인, 단과대 게시판으로 대신), 의과대학(로그인 필요), 스마트시스템과학과(HTTPS 미지원), 관악학생생활관(주소 확인 필요).
- **캠퍼스 학식(`portal dining`)**: 학생회관·자하연(2층/3층)·기숙사·두레미담·동원관·예술계·3식당·301동·302동·220동·75-1동 푸드코트·공대간이식당·버거운버거 등 캠퍼스 전체 식당의 메뉴·가격과 함께 `운영시간`, `혼잡시간` 안내까지 구조화해 반환한다.
