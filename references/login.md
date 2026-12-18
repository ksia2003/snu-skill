# 서울대 통합 로그인과 사이트별 입장 — 실제 동작 기록

이 문서는 짐작이 아니라 **실제 로그인으로 확인한 사실**만 적는다. 로그인 코드(`snu_core/sso.py`)를 고칠 때는 이 문서를 근거로
하고, 새로 확인한 것은 날짜와 함께 덧붙인다. 마지막 확인: 2026-12-18 (휴대폰 승인 로그인, 서버에서 HTTP, 교외접속만 브라우저).

## 1. 구조: 통합 로그인 하나, 사이트 입장 여러 번

1. 학생이 휴대폰으로 승인하면 **통합 로그인(SSO, `nsso.snu.ac.kr`)** 이 생긴다. 저장할 것은 이 쿠키들이다.
   - `nsso.snu.ac.kr`: `JSESSIONID`(세션), `WMONID`, `mlf_1`
   - `.snu.ac.kr`(모든 하위 사이트에 보내짐): `pni_token`(암호화된 값, 만료 시각을 읽을 수 없음), `smlt` 등
2. 각 사이트(마이스누·수강신청 등)는 이 통합 로그인을 넘겨받아 **자기 세션**을 따로 만든다. 사이트 세션이 끊겨도 통합
   로그인이 살아 있으면 다시 넘겨받으면 된다. 통합 로그인이 끊기면 모든 사이트 입장이 실패한다(휴대폰 승인을 다시 해야 함).
3. 예외: **도서관**은 자체 출입증(Primo 24시간 토큰)과 PDS 세션이 있어 통합 로그인이 끊겨도 한동안 쓸 수 있다.
   **eTL**은 학생이 발급한 액세스 토큰으로도 쓸 수 있다.

## 2. 통합 로그인이 살아 있는지 확실히 아는 방법

통합 로그인 서버에 직접 묻는다(요청 2번, 보통 1초 안팎). 답을 저장해 두지 않고 매번 묻는다(저장한 답은 지난 순간이나 다른 로그인의 것일 수 있다). 저장된 로그인 파일을 읽지 못하면 "끊김"이 아니라 "확인 불가"다.

1. `GET https://my.snu.ac.kr/SSOService.do` → `frmSSO` 양식(`agt_id`, `agt_r`, `agt_url`, 대상 `nsso.snu.ac.kr/sso/usr/login/link`)
2. 그 양식을 `POST` →
   - **살아 있음**: `loginForm` 양식이 `my.snu.ac.kr/SSOService.do`로 `pni_data`(암호화된 증표)·`pni_login_type`을 돌려보낸다.
   - **끊김**: `nsso.snu.ac.kr/sso/usr/snu/mfa/login/view`(로그인 화면)로 넘어간다. 주소만 보고 판단할 수 있다(화면은 70KB, 가끔 느림).
   - 그 밖(연결 실패 등): 판단 불가. "끊김"이라고 말하지 않는다.

틀렸던 방법(쓰지 말 것):
- 도서관 출입증이나 eTL 토큰이 살아 있다는 것: 통합 로그인과 따로 논다.
- 예약하샤(`ssims`) 첫 화면: 살아 있으면 SSO를 거치지 않고 `.snu.ac.kr` 쿠키로 바로 로그인된 화면을 준다. 끊겼을 때만 SSO로 넘긴다.
- 사이트 화면이 열리는 것: SHINE 첫 화면은 세션 없이도 "로그아웃" 글자가 있는 정적 화면을 준다.

## 3. 사이트별 입장 (모두 브라우저 없이 확인)

모든 단계에 브라우저처럼 `Referer`를 보낸다: 같은 사이트면 쿼리를 뺀 주소, 다른 사이트면 출발지(origin)만(없으면 비교과가 `error_referer.jsp`로 거절한다). 2026-12-18 이 방식으로 아래 9곳 모두 입장 확인.
`passni` 계열 중간 화면은 스크립트로 다음 주소를 고른다: `err_code`가 비어 있으면 성공 쪽 주소, 아니면 `error.php?errorCode=…`.
**첫 번째 `location.href`를 따라가면 오류 쪽으로 간다** — `err_code`를 읽고 고른다.

| 사이트 | 입장 순서 | 확인 결과 |
|---|---|---|
| 마이스누 학사(SHINE) | `GET shine.snu.ac.kr/com/ssoLoginForSWAction.action?systemCd=P&unitBussCd=01&pgmCd=P010106&lanCd=ko` → `shine` `JSESSIONID` | 5초, 학적 조회 성공 |
| 마이스누 포털 | `my.snu.ac.kr/SSOService.do` → nsso → `loginForm` → `my.snu.ac.kr/` → `/p/ST/` | 4단계, 로그인된 화면 |
| 수강신청 | `sugang.snu.ac.kr/SSOService.do` → nsso → `loginForm` → `sugang.snu.ac.kr/` | 11초, 내 목록 조회 성공 |
| 비교과 | `extra…/comm/login/user/login.do`의 `ssoLoginForm`(loginCert·userType) → `SSOService.do` → nsso → `loginForm` → `loginProc.do` → `main.html` | 3초, 내 활동 요약 성공 |
| 경력개발센터 | 로그인 화면 → `loginForm`을 `/passni/sso/spLogin.php`로 `POST`(redirect_url) → nsso → `spLoginData.php` → `loginProc.php` → `/student/login/proc` | 22초(마지막 단계가 느림), 내 신청 성공 |
| eTL | `myetl…/` → `/learningx/login`: 화면이 암호문과 RSA 개인키를 주고, 스크립트가 PKCS#1 v1.5로 풀어 `pseudonym_session[password]`에 넣고 `/login/canvas`로 제출 | 4초, `api/v1/users/self` 성공 |
| 도서관 출입증 | PDS → 홈페이지 → SSO 순서로 HTTP (`auth._primo_jwt_over_http`) | 1초 |
| 도서관 홈페이지 | `lib…/login/`: 로그인돼 있으면 `var gourl`(PDS로 넘기는 스크립트)이 있고, 아니면 "통합 로그인" 링크 `/passni/sso/spLogin.php?returl=…` → `frmSSO` → nsso → `loginForm` → `spLoginData.php`(`err_code`) → `/login/?logintype=sso` (`sso.LIB_HOME`) | 3초(홈페이지가 느림), 로그인된 화면 |
| 도서관 교외접속 | `libproxy…/link.n2s?url=` → `authapi.n2s` → `lib…/login/?returl=` → (홈페이지 `gourl`) Primo `/pds` → 홈페이지 → `libproxy` → 출판사 화면(브라우저). 홈페이지 세션이 끝나 "통합 로그인" 링크에서 멈출 때만 HTTP로 홈페이지에 다시 들어가 다시 연다 (`library._open_library_page`) | 10초(출판사 화면이 6초), 세션이 하나도 없으면 15-20초(홈페이지 화면이 9초 머묾) |
| 도서관 좌석 | `k-rsv…/SSOweb.jsp`의 `isLogin` 확인 → `./pc/login/loginSSO?floor=12` → `/pc/booking/floorList` (`library_seats.KRSV_SITE`) | 내 예약 1초 |
| 예약하샤(`ssims`) | 살아 있으면 `.snu.ac.kr` 쿠키로 바로 로그인된 화면(SSO를 거치지 않음) | 예약 목록 4초 |
| 고장신고(`sfims`) | 화면 스크립트가 `$('form[name=loginForm]').attr('action','/SSOService.do').submit()` → nsso → `SSOService.do` → `ibmLogin.do` → 첫 화면. 첫 화면이 세션 없이도 로그인 화면처럼 보이므로 **nsso를 한 번 거쳤는지**로 완료를 판단 (`facility._sso_site`) | 신고 목록 4초 |

eTL 화면이 주는 값은 그 로그인 한 번에만 쓰는 값이다. 풀어서 `https://myetl.snu.ac.kr/login/canvas`에만 제출하고 출력·저장하지 않는다.

새 로그인을 저장할 때는 통합 로그인 쿠키만 남긴다(로그인 브라우저에 이전 학생의 도서관·eTL 세션이 남아 있을 수 있음). 사이트 세션은
그 세션을 연 로그인이 아직 저장된 로그인일 때만 저장하고(잠금 안에서 비교), 재시도 요청은 처음 로그인으로만 보낸다.

## 4. 통합 로그인 유지 시간 (측정 중)

- 2026-12-18 06:24 UTC 승인. 15분마다 2장의 확인(요청 2번)을 한 결과 08:43까지(2시간 19분) 계속 살아 있음. 측정 계속.
- 확인 요청 자체가 세션을 연장하는지, 아무것도 안 하면 얼마 만에 끊기는지는 아직 모른다.

## 4-1. 브라우저를 쓰는 곳

학생이 직접 하는 곳(휴대폰 승인 화면, 로그인 창)과 화면을 그대로 써야 하는 곳(증명서·고지서 PDF 인쇄, 도서관 원문·웹 열람기,
`snu web`)만 브라우저를 쓴다. 브라우저가 학교 화면을 연 뒤에는 `sso.settle_browser`로 판단한다:

- nsso의 로그인 화면 주소(`/login/view`)나 아이디·비밀번호 칸이 보이면 → 끊김.
- 중간 단계(nsso 연결 화면, 도서관 홈페이지 로그인 화면 등)에서 15초 안에 넘어가지 않으면 → 2장의 확인으로 판단.
- 브라우저가 쿠키를 받지 못하거나 응답하지 않으면 → 브라우저 문제(로그인과 무관).

## 5. 과거에 틀렸던 판단 (다시 하지 말 것)

- 로그인 저장(`auth save`)이 새 로그인을 "eTL 쿠키 확인 → 브라우저로 도서관 로그인"으로 검증했다. 휴대폰 로그인 직후에는
  eTL 쿠키가 없으니 첫 단계는 늘 실패하고, 브라우저 단계가 실패하면 승인된 로그인을 "끊김"으로 버렸다.
  → 새 로그인은 2장의 통합 로그인 확인으로 검증한다.
- 기능마다 따로 "로그인 끊김"을 판단했고, 브라우저 문제·사이트 오류도 끊김으로 말했다. → 끊김 판단은 2장 하나로.
- `auth status`가 도서관 또는 eTL만 살아 있어도 "연결됨"이라고 했다.
- 사이트마다 브라우저로 들어갔다(10-60초, Chrome 필요). 브라우저가 늦게 답하면 로그인 문제처럼 보였다. → 3장의 HTTP 입장.
- 브라우저가 nsso 주소에 세 번 머물면 "로그인 화면"으로 봤다. 자동 연결 화면이 늦게 넘어가는 경우도 끊김이 됐다.
  → 로그인 화면 주소·입력 칸만 끊김의 증거, 나머지는 2장으로.
- 도서관 원문·웹 열람기가 `lib.snu.ac.kr/login`에 닿으면 바로 "다시 로그인"이라고 했다. 홈페이지 자체 세션만 끝나고 통합
  로그인은 살아 있는 경우가 흔하다. → 홈페이지에 HTTP로 다시 들어가 다시 연다.
- eTL 강의자료 내려받기가 파일 대신 웹 화면을 받으면 바로 "다시 로그인"이라고 했다. → 2장으로 판단.
- 테스트가 실제 통합 로그인 서버에 묻기도 했다. → 테스트는 `tests/_sso_fakes.py`로 답을 정하고, 실제 서버에 물으면 실패한다.
