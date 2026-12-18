# `snu` 모듈 확장 아키텍처

새 서울대 서비스를 추가할 때는 환경이나 인터페이스(CLI / MCP / 웹 커넥터) 코드를 중복 작성하지 않고 아래 순서만 따른다:

1. `snu_core/<모듈명>.py`에 순수 파이썬 함수(`dict` 반환)를 작성한다.
   - 로그인이 필요한 사이트는 `snu_core/sso.py`의 `Site`(시작 주소·완료 조건·그 사이트만의 단계)를 정의하고 `sso.enter`로 통합 로그인을 브라우저 없이 넘겨받는다. 세션은 `sso.SessionCache`로 저장하고, 다시 열어도 안 되면 `sso.lost(사이트 이름, 이유)`로 끝낸다(통합 로그인 서버에 물어 끊김·사이트 문제·확인 불가를 가린다). 입장 순서는 실제 로그인으로 확인해 `references/login.md`에 적는다.
   - 브라우저는 학생이 화면을 직접 써야 할 때만 `snu_core.adapters.browser.get_browser_adapter()`로 쓰고, 연 뒤에는 `sso.settle_browser`로 로그인 판단을 한다.
   - 문서 다운로드나 페이지 변환이 필요하면 `snu_core.adapters.pdf`를 그대로 호출한다.
2. `snu_core/registry.py`의 `TOOLS` 목록에 `ToolSpec`을 추가한다.
   - 이 한 곳에만 등록하면 로컬 MCP(`snu mcp`), 원격 웹 AI 커넥터(`/mcp`), OpenAPI 스키마(`/openapi.json`)에 모두 자동 반영된다.
3. `snu_core/cli.py`에 명령줄 하위 파서(`snu <모듈명> ...`)를 연결하고 `references/<모듈명>.md`에 요약 매뉴얼을 추가한다.

## 구현 완료 및 예정 모듈 로드맵
- `snu_core/library.py` (`snu library`, 완료): 중앙도서관 통합 검색·운영시간·시설·대출/예약 조작·원문 다운로드 및 스마트 열람
- `snu_core/etl.py` (`snu etl`, 완료): 강의 사이트(New eTL · SNUON · e-Class) 수강 과목, 미제출 과제·퀴즈 마감, 공지·주차별 강의자료 다운로드 및 열람
- `snu_core/portal.py` (`snu portal`, 완료): 서울대 학사일정, 마이스누·학교 대표·수강신청 통합 공지사항, 캠퍼스 학식 메뉴
- `snu_core/sugang.py` (`snu sugang`, 완료): 수강편람 강좌 검색·강의계획서·실시간 수강여석·장바구니 경쟁률 및 첨부 계획서 열람
