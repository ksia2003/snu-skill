"""
SNU extracurricular programs (비교과, `extra.snu.ac.kr`) — `snu_core.extracurricular`.

The site is a server-rendered portfolio system (JSP/Spring, jQuery). What a student does there:
- Public (no login, `access_tier="public"`): program list/search with every filter of the site's search
  form, program detail (two steps, behind the NetFunnel `programdetail` queue gate), notices and 자료실,
  and the home page's deadline calendar.
- Own data (`access_tier="personal-read"`): the my-info box counts, 비교과 활동이력 (status, hours,
  certificate, survey/assignment flags), tutoring / self-directed / counselling / BK / 관심(scrap) /
  message-box / selection lists, competency-diagnosis results, the counselling calendars, and the
  program's own application form (questions with types, consents) before applying.
- Acts (`access_tier="full"`, preview by default, `execute=True` sends): apply (answers mapped onto the
  form's `inputTypeADList` fields; the privacy consents are statements the student makes, so the
  caller must pass their ids in `confirm`), cancel (the site says a cancelled program cannot be
  re-applied), scrap / unscrap.

Transport rules the site enforces (see the research notes): a browser-like User-Agent (curl's default
gets the error page), `X-OWASP-CSRFTOKEN` from the page's `<meta name="OWASP_CSRFTOKEN">` on every POST,
`X-Requested-With: XMLHttpRequest` on ajax POSTs, and the NetFunnel queue handshake for gated routes
(`/index.do` -> `mainpage`, program detail -> `programdetail`; the browser also runs `programaply`
before the apply form and `programaplyfix` before the save, so this client does too).

Session: the saved SNU SSO state opens `/comm/login/user/login.do` once in a headless browser; only the
`extra.snu.ac.kr` cookies (`JSESSIONID`, `WMONID`) are kept, in a `0600` file in the data directory,
tied to the SSO session they came from, and reopened once automatically when the site sends the login
page again.

Output is a whitelist: the student's own name, student number, department and phone never leave this
module (the application form carries the student number in hidden fields; it is sent back to the site
as-is and shown only as a placeholder in previews).
"""

from __future__ import annotations

import datetime as dt
import html as html_lib
import http.cookiejar
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import auth, clock, paths, security, sso

KST = clock.KST

ORIGIN = "https://extra.snu.ac.kr"
HOST = "extra.snu.ac.kr"
NF_ORIGIN = "https://nf4.snu.ac.kr"
NF_SERVICE = "service_3"
ENTRY_URL = f"{ORIGIN}/comm/login/user/login.do"
USER_AGENT = "Mozilla/5.0 (snu-skill)"
MAX_RESPONSE_BYTES = 6 * 1024 * 1024
PAGE_SIZE = 12

BOARDS = {"notice": "7d5781d33124f58f831fe856c5c86e53", "data": "ddc9e44a747e06bd982f4b260ddb0b7c"}
BOARD_NAMES = {"notice": "공지사항", "data": "자료실"}

RELOGIN_MESSAGE = sso.RELOGIN_MESSAGE

# NetFunnel gates the server checks by cookie (action id -> cookie name).
GATE_COOKIES = {"mainpage": "NetFunnel_Action_Index", "programdetail": "NetFunnel_Action_Detail"}

# --- search-form code tables (straight from /ptfol/pgm/index.do) ---------------------------------
STATUS_CODES = {"0001": "모집중", "0002": "마감임박", "0003": "모집마감", "0004": "모집대기"}
STATUS_ALIASES = {
    "open": "0001", "recruiting": "0001", "closing": "0002", "closing_soon": "0002", "closed": "0003",
    "waiting": "0004", "upcoming": "0004",
}
CATEGORY_CODES = {
    "PBC0001": "교육(특강/세미나)", "PBC0002": "공모전/경진대회", "PBC0004": "현장학습/인턴", "PBC0003": "사회공헌(봉사)",
    "PBC0005": "학습/진로상담", "PBC0006": "레크리에이션", "PBC0007": "기타",
}
CATEGORY_ALIASES = {
    "education": "PBC0001", "lecture": "PBC0001", "seminar": "PBC0001", "contest": "PBC0002", "competition": "PBC0002",
    "intern": "PBC0004", "internship": "PBC0004", "fieldtrip": "PBC0004", "volunteer": "PBC0003", "service": "PBC0003",
    "counseling": "PBC0005", "counselling": "PBC0005", "career": "PBC0005", "recreation": "PBC0006", "etc": "PBC0007", "other": "PBC0007",
}
COMPETENCY_CODES = {
    "ABLY_CRTC_CD": "공동체역량", "ABLY_LRNN_CD": "도전역량", "ABLY_CMCT_CD": "학문탐구역량", "ABLY_GBCZ_CD": "리더십역량",
    "ABLY_CLSR_CD": "문제해결역량", "ABLY_WDFS_CD": "협업역량", "ABLY_MYMG_CD": "자기관리역량",
}
COMPETENCY_ALIASES = {
    "community": "ABLY_CRTC_CD", "challenge": "ABLY_LRNN_CD", "inquiry": "ABLY_CMCT_CD", "academic": "ABLY_CMCT_CD",
    "leadership": "ABLY_GBCZ_CD", "problem_solving": "ABLY_CLSR_CD", "collaboration": "ABLY_WDFS_CD", "self_management": "ABLY_MYMG_CD",
}
PERIOD_CODES = {"today": "0001", "week": "0002", "month": "0003", "3months": "0004", "6months": "0006", "year": "0007", "custom": "0005"}
PERIOD_NAMES = {"0001": "당일", "0002": "1주", "0003": "1개월", "0004": "3개월", "0006": "6개월", "0007": "1년", "0005": "직접입력"}
DATE_BASIS_CODES = {"registered": "0001", "apply_start": "0002", "apply_end": "0003", "activity_start": "0004", "activity_end": "0005"}
DATE_BASIS_NAMES = {"0001": "등록일", "0002": "신청시작일", "0003": "신청마감일", "0004": "운영시작일", "0005": "운영마감일"}
CAMPUS_CODES = {"CC0001": "관악", "CC0002": "연건", "CC0003": "수원", "CC0004": "평창", "CC0005": "시흥"}
TARGET_CODES = {"0001": "학생", "0002": "교직원"}
TARGET_ALIASES = {"student": "0001", "staff": "0002"}
ENROLL_CODES = {"0001": "재학", "0002": "휴학", "0004": "수료", "0005": "졸업", "0006": "수학가능", "0007": "기타"}
ENROLL_ALIASES = {"enrolled": "0001", "leave": "0002", "on_leave": "0002", "completed": "0004", "graduated": "0005", "exchange": "0006", "etc": "0007"}
GRADE_CODES = {f"000{i}": f"{i}학년" for i in range(1, 7)}
DEGREE_CODES = {"0004": "학사", "0002": "석사", "0001": "박사"}
DEGREE_ALIASES = {"bachelor": "0004", "undergraduate": "0004", "master": "0002", "phd": "0001", "doctor": "0001", "doctoral": "0001"}
SORT_CODES = {"latest": "0001", "deadline": "0002", "popular": "0004"}
SORT_NAMES = {"0001": "최신 등록순", "0002": "신청 마감순", "0004": "관심순"}

# 나의 활동 lists (GET pages with one table each).
MY_LISTS: dict[str, dict[str, Any]] = {
    "tutoring": {"path": "/ptfol/pgm/apl/pgm05/index.do", "title": "튜터링 활동이력", "per_page": "perPage", "all": "1"},
    "self_directed": {"path": "/ptfol/pgm/apl/pgm06/index.do", "title": "학생자율교육", "per_page": "perPage", "all": "0"},
    "counselling": {"path": "/ptfol/cusl/unit/stu/index.do", "title": "상담참여이력", "per_page": "perPage", "extra": {"vshType": "0001"}},
    "bk": {"path": "/ptfol/bk/bkApl/index.do", "title": "BK 참여이력"},
    "scraps": {"path": "/ptfol/myPage/scrap/index.do", "title": "관심 프로그램(스크랩)"},
    "messages": {"path": "/ptfol/myPage/messageBox/index.do", "title": "메시지함"},
    "selection": {"path": "/ptfol/imng/slcom/index.do", "title": "학생선발프로그램"},
    "competency": {"path": "/ptfol/cp/dgrl/eb7ddda0ffd43bae614d927845d24850/index.do", "title": "SNU 핵심역량진단 결과"},
    "learning_style": {"path": "/ptfol/cp/dgrl/8a92185b0cf20721ebcc9835da3d1b9e/index.do", "title": "학습유형검사 결과"},
}
MY_PROGRAMS_PATH = "/ptfol/imng/icmpNsbjtPgm/findIcmpNsbjtAplDscList.do"

COUNSEL_KINDS = {"learning": ("U170300001", "학습상담"), "writing": ("U170300002", "글쓰기상담")}

# Columns that name the student themself in any table: never copied.
_PERSONAL_COLUMNS = frozenset({"이름", "성명", "학번", "아이디", "연락처", "휴대폰", "전화번호", "이메일", "생년월일", "소속", "학과"})

APPLY_SAVE_PATH = "/ptfol/imng/icmpNsbjtPgm/saveDicaDPgmAplBas.do"
APPLY_FORM_PATH = "/ptfol/imng/icmpNsbjtPgm/findNsbjtPtcptAplForm.do"
DETAIL_PATH = "/ptfol/imng/icmpNsbjtPgm/findIcmpNsbjtPgmInfo.do"
SCRAP_PATH = "/ptfol/pgm/scrpProc.do"

NO_REAPPLY_NOTICE = "취소한 비교과프로그램은 재신청이 불가합니다. 재신청을 원하시는 경우 담당자에게 문의주세요. (사이트 안내)"


class SessionExpired(Exception):
    """The site sent the login page (or a login-only route redirected to it)."""


class SiteError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


SCREEN_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."


def _jq(v: Any) -> str:
    """A value the way jQuery's $.param writes it (null/undefined -> '', booleans -> 'true'/'false', no trimming)."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _crlf(v: str) -> str:
    """Line breaks as jQuery's serialize sends them (the HTML parser and textarea API give LF; serialize makes CRLF)."""
    return re.sub(r"\r\n|\r|\n", "\r\n", v or "")


def _one_line(v: str) -> str:
    """A text <input>'s value: the browser strips line breaks from it."""
    return re.sub(r"[\r\n]", "", v or "")


def _js_args(arg_text: str) -> list[tuple[str, bool]]:
    """Literal arguments of an inline JS call -> [(value as jQuery would send it, was a bare literal)]."""
    out: list[tuple[str, bool]] = []
    for m in re.finditer(r"""'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|([^,\s'"][^,'"]*)""", arg_text or ""):
        if m.group(1) is not None or m.group(2) is not None:
            raw = m.group(1) if m.group(1) is not None else m.group(2)
            out.append((re.sub(r"\\(.)", r"\1", raw), False))
            continue
        tok = m.group(3).strip()
        if tok in ("null", "undefined"):
            out.append(("", True))
        elif tok in ("true", "false"):
            out.append((tok, True))
        else:
            try:
                num = float(tok)
                out.append((str(int(num)) if num.is_integer() else tok, True))
            except ValueError:
                out.append((tok, True))
    return out


def _js_loose_eq(a: str, a_bare: bool, b: str) -> bool:
    """`a == 'b'` in JS where `a` may have been a bare number (then compared numerically)."""
    if a_bare:
        try:
            return float(a) == float(b)
        except ValueError:
            return False
    return a == b


def _int(v: Any) -> int | None:
    try:
        return int(re.sub(r"[,\s]", "", str(v)))
    except (TypeError, ValueError):
        return None


def _text(fragment: str) -> str:
    """HTML fragment -> plain text, one line per block, whitespace collapsed."""
    t = re.sub(r"<(script|style)\b.*?</\1>", " ", fragment or "", flags=re.S | re.I)
    t = re.sub(r"<!--.*?-->", " ", t, flags=re.S)
    t = re.sub(r"<br\s*/?>|</p>|</li>|</div>|</tr>|</h\d>|</dd>", "\n", t, flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = html_lib.unescape(t)
    lines = [re.sub(r"[ \t ​]+", " ", ln).strip() for ln in t.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _line(fragment: str) -> str:
    return re.sub(r"\s+", " ", _text(fragment)).strip()


def _attr(tag: str, name: str) -> str:
    m = re.search(rf"""\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", tag, re.I)
    if not m:
        return ""
    return html_lib.unescape(next(g for g in m.groups() if g is not None))


def _data_params(tag: str) -> dict[str, Any]:
    raw = _attr(tag, "data-params")
    if not raw:
        return {}
    try:
        v = json.loads(raw)
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def _norm(text: str) -> str:
    return re.sub(r"[\s()·\-_/\[\]]+", "", (text or "").lower())


def _date(v: str) -> str:
    """'2026.12.14.' / '2026.12.14. 13:00' -> '2026-12-14' / '2026-12-14 13:00'."""
    m = re.search(r"(\d{4})\.\s?(\d{1,2})\.\s?(\d{1,2})\.?(?:\s+(\d{1,2}):(\d{2}))?", v or "")
    if not m:
        return _s(v)
    out = f"{m.group(1)}-{int(m.group(2)):02d}-{int(m.group(3)):02d}"
    if m.group(4):
        out += f" {int(m.group(4)):02d}:{m.group(5)}"
    return out


def _range(v: str) -> dict[str, str]:
    parts = re.split(r"\s*~\s*", html_lib.unescape(v or "").replace(" ", " ").strip(), maxsplit=1)
    start = _date(parts[0]) if parts and parts[0] else ""
    end = _date(parts[1]) if len(parts) > 1 and parts[1] else ""
    return {"start": start, "end": end}


def _program_key(program_id: Any) -> tuple[str, str]:
    """'PGM012002511' / '2002511' -> ('PGM012002511', '2002511')."""
    raw = _s(program_id).upper()
    m = re.fullmatch(r"(PGM\d{2})(\d{1,12})", raw)
    if m:
        return raw, m.group(2)
    if re.fullmatch(r"\d{1,12}", raw):
        return "PGM01" + raw, raw
    raise security.InputValidationError("프로그램 id는 목록에 나온 `PGM012002511` 같은 값이나 숫자 부분(2002511)으로 줘.")


def _now() -> dt.datetime:
    return clock.now()


# ---------------------------------------------------------------------------
# Transport: cookies, NetFunnel, CSRF
# ---------------------------------------------------------------------------


def _is_site_cookie(c: dict[str, Any]) -> bool:
    return str(c.get("domain") or "").strip().lstrip(".").lower() == HOST


def _cookie(name: str, value: str, *, domain: str = HOST, path: str = "/", secure: bool = True, expires: Any = None) -> http.cookiejar.Cookie:
    exp = int(expires) if isinstance(expires, (int, float)) and expires > 0 else None
    wildcard = domain.startswith(".")
    return http.cookiejar.Cookie(
        version=0, name=name, value=value, port=None, port_specified=False, domain=domain.lower(),
        domain_specified=wildcard, domain_initial_dot=wildcard, path=path or "/", path_specified=True, secure=secure,
        expires=exp, discard=exp is None, comment=None, comment_url=None, rest={}, rfc2109=False,
    )


def _build_opener(cookies: list[dict[str, Any]]) -> tuple[Any, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar(policy=auth.StrictHostCookiePolicy())
    for c in cookies or []:
        if not isinstance(c, dict) or not _is_site_cookie(c):
            continue
        name, value = _s(c.get("name")), str(c.get("value") or "")
        if not name:
            continue
        jar.set_cookie(_cookie(name, value, domain=_s(c.get("domain")) or HOST, path=_s(c.get("path")) or "/",
                               secure=bool(c.get("secure", True)), expires=c.get("expires")))
    opener = security.build_safe_opener(urllib.request.HTTPCookieProcessor(jar), require_https=True)
    return opener, jar


def _session_cache_file() -> Path:
    return paths.get_data_dir() / "extra_session.json"


def _keep_session_cookie(c: dict[str, Any]) -> bool:
    return _is_site_cookie(c) and _s(c.get("name")) in ("JSESSIONID", "WMONID")


_CACHE = sso.SessionCache(_session_cache_file, _keep_session_cookie)


def _establish_cookies() -> list[dict[str, Any]]:
    """A new extracurricular-site session, handed over from the saved SSO login without a browser."""
    keep = [c for c in sso.enter(sso.EXTRA) if _keep_session_cookie(c)]
    if not any(_s(c.get("name")) == "JSESSIONID" for c in keep):
        sso.lost(sso.EXTRA.name, "세션을 받지 못했어")
    return keep


def netfunnel_pass(action: str, *, fetch: Callable[[str], str], sleep: Callable[[float], None] = time.sleep, max_wait_sec: float = 120.0) -> dict[str, Any]:
    """Run the NetFunnel queue handshake the site's own script runs (`netfunnel-debug.js`):
    opcode 5101 (ask for a slot; 201 = wait and re-ask with 5002) then 5004 (done, frees the slot)."""
    def _ts() -> int:
        return int(time.time() * 1000)

    def _parse(text: str) -> tuple[str, dict[str, str]]:
        m = re.search(r"result='(\d+):(\d+):([^']*)'", text or "")
        if not m:
            raise SiteError("비교과 사이트 대기열(NetFunnel) 응답을 알아보지 못했어.")
        kv = dict(urllib.parse.parse_qsl(m.group(3), keep_blank_values=True))
        return m.group(2), kv

    code, kv = _parse(fetch(f"{NF_ORIGIN}/ts.wseq?opcode=5101&nfid=0&prefix=NetFunnel.gRtype=5101;&sid={NF_SERVICE}&aid={action}&js=yes&{_ts()}"))
    waited = 0.0
    max_ahead = 0
    while code == "201":
        ahead = _int(kv.get("nwait")) or 0
        max_ahead = max(max_ahead, ahead)
        if waited >= max_wait_sec:
            raise SiteError(f"비교과 사이트 대기열이 길어서({ahead}명 대기) 기다리다 멈췄어. 조금 뒤 다시 해 줘.")
        sleep(1.0)
        waited += 1.0
        key = urllib.parse.quote(kv.get("key", ""), safe="")
        code, kv = _parse(fetch(f"{NF_ORIGIN}/ts.wseq?opcode=5002&key={key}&nfid=0&prefix=NetFunnel.gRtype=5002;&sid={NF_SERVICE}&aid={action}&js=yes&{_ts()}"))
    if code != "200":
        raise SiteError(f"비교과 사이트 대기열(NetFunnel)이 들어가기를 허락하지 않았어 (코드 {code}).")
    key = kv.get("key", "")
    if key:
        try:
            fetch(f"{NF_ORIGIN}/ts.wseq?opcode=5004&key={urllib.parse.quote(key, safe='')}&nfid=0&prefix=NetFunnel.gRtype=5004;&js=yes&{_ts()}")
        except Exception:
            pass
    return {"action": action, "waited_sec": waited, "max_ahead": max_ahead}


_ERROR_PAGE_MARKERS = ('class="error_w"', "지금은 요청을 처리할 수 없습니다")


class ExtraClient:
    """HTTP client for extra.snu.ac.kr. `logged_in=False` is an anonymous session (public reads);
    `logged_in=True` loads the student's session cookies (reopened once through SSO when they ended)."""

    def __init__(
        self,
        *,
        logged_in: bool = False,
        establish: Callable[[], list[dict[str, Any]]] | None = None,
        use_cache: bool = True,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._login = sso.current()  # the login this action belongs to (shared within one command)
        self.logged_in = logged_in
        self._establish = establish or _establish_cookies
        self._use_cache = use_cache
        self._sleep = sleep
        self._opener: Any = None
        self._jar: http.cookiejar.CookieJar | None = None
        self.csrf = ""
        self.user_id = ""  # the site's global.userId (student's own id) — internal only, never output
        self.gates_passed: list[str] = []

    # -- session ----------------------------------------------------------
    def _drop_cache(self) -> None:
        if self._use_cache:
            _CACHE.drop(self._login.fp)

    def _ensure(self, *, fresh: bool = False) -> None:
        if self._opener is not None and not fresh:
            return
        cookies: list[dict[str, Any]] = []
        if self.logged_in:
            opened_from = self._login.hold()
            got = None if (fresh or not self._use_cache) else _CACHE.load(opened_from)
            if got is None:
                with self._login.active():  # entered with this action's login, whatever was saved since
                    got = [c for c in (self._establish() or []) if isinstance(c, dict) and _is_site_cookie(c)]
                if self._use_cache:
                    _CACHE.save(got, opened_from)
            cookies = got
        self._opener, self._jar = _build_opener(cookies)
        self.csrf = ""

    def _set_gate_cookie(self, action: str) -> None:
        name = GATE_COOKIES.get(action)
        if name and self._jar is not None:
            self._jar.set_cookie(_cookie(name, "DONE", secure=False))

    # -- raw ---------------------------------------------------------------
    def _open(self, url: str, data: bytes | None, headers: dict[str, str]) -> tuple[str, int, str]:
        req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET", headers=headers)
        try:
            with self._opener.open(req, timeout=30) as resp:
                final = resp.geturl() or url
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                status = getattr(resp, "status", 200) or 200
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read(200_000)
            except Exception:
                pass
            text = body.decode("utf-8", "replace")
            if e.code == 404 and any(m in text for m in _ERROR_PAGE_MARKERS):
                raise SiteError("비교과 사이트가 이 요청을 처리하지 못했어 (사이트 오류 페이지). 값이 맞는지 확인해 줘.") from None
            raise SiteError(f"비교과 사이트가 HTTP {e.code}로 응답했어.") from None
        except urllib.error.URLError as e:
            raise SiteError(f"비교과 사이트에 연결하지 못했어: {e.reason}") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise SiteError("비교과 사이트 응답이 너무 커서 읽지 않았어.")
        return final, status, raw.decode("utf-8", "replace")

    def _nf_fetch(self, url: str) -> str:
        _, _, text = self._open(url, None, {"User-Agent": USER_AGENT, "Accept": "*/*", "Referer": ORIGIN + "/"})
        return text

    def pass_gate(self, action: str) -> dict[str, Any]:
        self._ensure()
        info = netfunnel_pass(action, fetch=self._nf_fetch, sleep=self._sleep)
        self._set_gate_cookie(action)
        self.gates_passed.append(action)
        return info

    def _note_page(self, text: str) -> None:
        m = re.search(r'<meta\s+name="OWASP_CSRFTOKEN"\s+content="([^"]+)"', text)
        if m:
            self.csrf = m.group(1)
        m = re.search(r'"userId"\s*:\s*"([^"]+)"', text[:200_000])
        if m and self.logged_in:
            self.user_id = m.group(1)

    def _request(self, method: str, path: str, params: Any = None, *, ajax: bool = False, want: str = "html", referer: str = "") -> str:
        self._ensure()
        url = ORIGIN + path
        data = None
        if method == "GET" and params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/javascript, */*; q=0.01" if want == "json" else "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "ko-KR,ko;q=0.9",
            "Referer": referer or (ORIGIN + "/ptfol/pgm/index.do"),
        }
        if method == "POST":
            if not self.csrf:
                self._request("GET", f"/ptfol/comm/board/{BOARDS['notice']}/index.do")
            data = urllib.parse.urlencode(params or {}, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
            headers["X-OWASP-CSRFTOKEN"] = self.csrf
            headers["Origin"] = ORIGIN
        if ajax or method == "POST":
            # jQuery adds X-Requested-With; the site's $.ajaxSetup adds `ajax: true` (beforeSend) and the
            # page's CSRF header (document.ready) to every $.ajax call.
            headers["X-Requested-With"] = "XMLHttpRequest"
            headers["ajax"] = "true"
            if self.csrf:
                headers["X-OWASP-CSRFTOKEN"] = self.csrf
        for attempt in range(3):
            final, _status, text = self._open(url, data, headers)
            fp = urllib.parse.urlparse(final)
            fpath = fp.path or ""
            if (fp.hostname or "").lower() != HOST:
                if self.logged_in:
                    raise SessionExpired()
                raise SiteError("비교과 사이트가 다른 곳으로 보냈어.")
            if fpath in ("/main.html", "/wait.jsp"):
                act = "programdetail" if (fpath == "/wait.jsp" and "programdetail" in (fp.query or "")) or path == DETAIL_PATH else "mainpage"
                qs = dict(urllib.parse.parse_qsl(fp.query or ""))
                act = qs.get("act") or act
                if attempt >= 2:
                    raise SiteError("비교과 사이트 대기열(NetFunnel) 관문을 통과하지 못했어.")
                self.pass_gate(act)
                continue
            if fpath.startswith("/comm/login/") or fpath == "/SSOService.do":
                if self.logged_in:
                    raise SessionExpired()
                raise auth.AuthRequiredError("이건 로그인해야 볼 수 있는 화면이야. 본인 로그인(personal-read 이상)으로 불러 줘.")
            break
        if want == "json":
            try:
                out = json.loads(text)
            except ValueError:
                if "OWASP_CSRFTOKEN" in text or "<html" in text[:500].lower():
                    raise SessionExpired() if self.logged_in else SiteError("비교과 사이트가 JSON 대신 페이지를 보냈어.")
                raise SiteError("비교과 사이트 응답 형식을 알아보지 못했어.") from None
            return out
        self._note_page(text)
        if self.logged_in and "var global" in text[:300_000] and re.search(r'"userId"\s*:\s*null', text[:300_000]):
            raise SessionExpired()
        return text

    def _call(self, method: str, path: str, params: Any = None, **kw: Any) -> Any:
        try:
            return self._request(method, path, params, **kw)
        except SessionExpired:
            if not self.logged_in:
                raise SiteError("비교과 사이트 세션이 끊겼어.") from None
            self._drop_cache()
        try:
            self._ensure(fresh=True)
            return self._request(method, path, params, **kw)
        except SessionExpired:
            self._drop_cache()
            sso.lost(sso.EXTRA.name, "새로 들어가도 세션이 바로 끊겼어")

    def get(self, path: str, params: Any = None, **kw: Any) -> str:
        return self._call("GET", path, params, **kw)

    def post(self, path: str, data: Any = None, *, want: str = "html", **kw: Any) -> Any:
        return self._call("POST", path, data, ajax=True, want=want, **kw)


def _public_client(client: Any = None) -> Any:
    return client if client is not None else ExtraClient(logged_in=False)


def _personal_client(client: Any = None) -> Any:
    return client if client is not None else ExtraClient(logged_in=True)


# ---------------------------------------------------------------------------
# Public: program list / search
# ---------------------------------------------------------------------------


def _as_list(v: Any) -> list[str]:
    if v is None or v == "":
        return []
    if isinstance(v, (list, tuple, set)):
        return [_s(x) for x in v if _s(x)]
    return [x.strip() for x in re.split(r"[,\s]+", _s(v)) if x.strip()]


def _codes(values: Any, table: dict[str, str], aliases: dict[str, str], what: str, *, all_value: str = "0000") -> list[str]:
    out: list[str] = []
    for raw in _as_list(values):
        key = raw.strip()
        low = key.lower()
        if low in ("all", "전체", all_value):
            return list(table)
        if key in table:
            code = key
        elif key.upper() in table:
            code = key.upper()
        elif low in aliases:
            code = aliases[low]
        else:
            hits = [c for c, name in table.items() if _norm(key) and (_norm(key) == _norm(name) or _norm(key) in _norm(name))]
            if len(hits) != 1:
                choices = ", ".join(f"{c}={n}" for c, n in table.items())
                raise security.InputValidationError(f"{what} 값 '{key}'를 알아보지 못했어. 가능한 값: {choices}")
            code = hits[0]
        if code not in out:
            out.append(code)
    return out


def _one_code(value: Any, table: dict[str, str], aliases: dict[str, str], what: str) -> str:
    got = _codes(value, table, aliases, what)
    if len(got) > 1 and len(got) == len(table):
        return ""
    if len(got) > 1:
        raise security.InputValidationError(f"{what}는 하나만 줘.")
    return got[0] if got else ""


def _dotted(value: str, what: str) -> str:
    v = _s(value)
    m = re.fullmatch(r"(\d{4})[-./]?(\d{1,2})[-./]?(\d{1,2})\.?", v)
    if not m:
        raise security.InputValidationError(f"{what}는 YYYY-MM-DD로 줘.")
    try:
        d = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise security.InputValidationError(f"없는 날짜야: {value}") from None
    return d.strftime("%Y.%m.%d")


def build_search_params(
    *,
    status: Any = None,
    category: Any = "",
    keyword: str = "",
    exclude: str = "",
    hashtags: Any = None,
    competency: Any = None,
    period: str = "",
    date_from: str = "",
    date_to: str = "",
    date_basis: str = "",
    campus: Any = None,
    target: Any = None,
    enrollment: Any = None,
    grade: Any = None,
    degree: Any = None,
    department: str = "",
    sort: str = "latest",
    page: int = 1,
    list_type: str = "list",
) -> dict[str, Any]:
    """Query string of the site's `#listForm` for these filters (multi-value names repeat)."""
    keyword, exclude, department = _s(keyword), _s(exclude), _s(department)
    if len(keyword) > 100 or len(exclude) > 100 or len(department) > 60:
        raise security.InputValidationError("검색어가 너무 길어.")
    try:
        page_no = int(page or 1)
    except (TypeError, ValueError):
        raise security.InputValidationError("page는 1 이상의 정수로 줘.") from None
    if page_no < 1 or page_no > 2000:
        raise security.InputValidationError("page는 1~2000 사이로 줘.")
    p: dict[str, Any] = {"currentPageNo": str(page_no), "listType": list_type}
    s = _s(sort).lower() or "latest"
    if s in SORT_CODES:
        p["sort"] = SORT_CODES[s]
    elif s in SORT_NAMES:
        p["sort"] = s
    else:
        raise security.InputValidationError("sort는 latest(최신 등록순), deadline(신청 마감순), popular(관심순) 중 하나야.")
    st = _codes(status, STATUS_CODES, STATUS_ALIASES, "모집상태")
    if st:
        p["applyChkCdSh"] = st
    cat = _one_code(category, CATEGORY_CODES, CATEGORY_ALIASES, "프로그램 유형")
    if cat:
        p["planBigCdSh"] = cat
    if keyword:
        p["searchValue"] = keyword
    if exclude:
        p["searchIgnoreSh"] = exclude
    tags = [t.lstrip("#") for t in _as_list(hashtags)][:10]
    if tags:
        p["searchSh"] = tags
    comp = _codes(competency, COMPETENCY_CODES, COMPETENCY_ALIASES, "핵심역량")
    if comp:
        p["coreAblyCdSh"] = comp
    per = _s(period).lower()
    if date_from or date_to:
        per = "custom"
    if per:
        if per in PERIOD_CODES:
            p["giganGb"] = PERIOD_CODES[per]
        elif per in PERIOD_NAMES:
            p["giganGb"] = per
        else:
            raise security.InputValidationError("period는 today, week, month, 3months, 6months, year, custom 중 하나야.")
        if p["giganGb"] == "0005":
            if not (date_from and date_to):
                raise security.InputValidationError("직접 기간(custom)은 date_from과 date_to를 둘 다 줘.")
            p["eduFrDt"] = _dotted(date_from, "date_from")
            p["eduToDt"] = _dotted(date_to, "date_to")
        basis = _s(date_basis).lower() or "registered"
        if basis in DATE_BASIS_CODES:
            p["dtGbSh"] = DATE_BASIS_CODES[basis]
        elif basis in DATE_BASIS_NAMES:
            p["dtGbSh"] = basis
        else:
            raise security.InputValidationError("date_basis는 registered, apply_start, apply_end, activity_start, activity_end 중 하나야.")
    for key, val, table, aliases, what in (
        ("camCdCmnSub", campus, CAMPUS_CODES, {"gwanak": "CC0001", "yeongeon": "CC0002", "suwon": "CC0003", "pyeongchang": "CC0004", "siheung": "CC0005"}, "캠퍼스"),
        ("userCdCmnSub", target, TARGET_CODES, TARGET_ALIASES, "신청 대상"),
        ("scregSxnCdCmnSub", enrollment, ENROLL_CODES, ENROLL_ALIASES, "학적"),
        ("schgrCdCmnSub", grade, GRADE_CODES, {str(i): f"000{i}" for i in range(1, 7)}, "학년"),
        ("schgrCd02CmnSub", degree, DEGREE_CODES, DEGREE_ALIASES, "과정"),
    ):
        got = _codes(val, table, aliases, what)
        if got:
            p[key] = got
    if department:
        p["vshOrgzSh"] = department
    if len(p) > 3:
        p["detSearch"] = "Y"
    return p


def _pager(html_text: str) -> tuple[int, int]:
    m = re.search(r'<ul class="pageList">(.*?)</ul>', html_text or "", re.S)
    if not m:
        return 1, 1
    pl = m.group(1)
    cur = re.search(r'<li class="on"><a[^>]*>\s*(\d+)\s*</a>', pl)
    last = re.search(r"global\.index\((\d+)\);\s*return false;\"\s*>\s*마지막으로", pl)
    nums = [int(x) for x in re.findall(r"global\.index\((\d+)\)", pl)]
    current = int(cur.group(1)) if cur else 1
    last_page = int(last.group(1)) if last else max(nums + [current])
    return current, max(last_page, current)


def _counts(cnt_html: str) -> dict[str, Any]:
    out: dict[str, Any] = {"applied": None, "capacity": None, "waitlist": None}
    for num, label in re.findall(r"<strong[^>]*>\s*([\d,]+)\s*</strong>\s*<span[^>]*>([^<]+)</span>", cnt_html or ""):
        lab = label.strip()
        if lab.startswith("신청"):
            out["applied"] = _int(num)
        elif lab.startswith("정원"):
            out["capacity"] = _int(num)
        elif lab.startswith("대기"):
            out["waitlist"] = _int(num)
    out["uncapped"] = out["capacity"] is None
    return out


def parse_program_list(html_text: str) -> dict[str, Any]:
    t = html_text or ""
    start = t.find('<div class="lica_wrap')
    end = t.find('<ul class="pageList"', start)
    section = t[start:end if end > 0 else None] if start >= 0 else ""
    items: list[dict[str, Any]] = []
    for chunk in re.split(r'<div class="lica_gp">', section)[1:]:
        mid = re.search(r"global\.write\('((PGM\d{2})(\d+))'", chunk)
        if not mid:
            continue
        def _dd(cls: str) -> str:
            m = re.search(rf'<dl class="{cls}">.*?<dd>(.*?)</dd>', chunk, re.S)
            return _line(m.group(1)) if m else ""
        status = re.search(r'<div class="label_box">.*?<span>([^<]+)</span>', chunk, re.S)
        dday = re.search(r'<span class="dday">([^<]*)</span>', chunk)
        major = [_line(x) for x in re.findall(r"<li>(.*?)</li>", (re.search(r'<ul class="major_type">(.*?)</ul>', chunk, re.S) or re.match("()", "")).group(1), re.S)]
        title = re.search(r'<a[^>]*class="tit[^"]*"[^>]*>(.*?)</a>', chunk, re.S)
        desc = re.search(r'<p class="desc[^"]*">(.*?)</p>', chunk, re.S)
        comps = []
        for tag in re.findall(r"<input[^>]*name='coreAblyCdCmnSub'[^>]*>", chunk):
            if re.search(r"\bchecked\b", tag):
                code = _attr(tag, "value")
                comps.append(COMPETENCY_CODES.get(code, code))
        scrap_tag = re.search(r'<label class="scrap">\s*(<input[^>]*>)', chunk)
        cnt = re.search(r'<ul class="cnt_gp">(.*?)</ul>', chunk, re.S)
        item: dict[str, Any] = {
            "id": mid.group(1),
            "title": _line(title.group(1)) if title else "",
            "status": _line(status.group(1)) if status else "",
            "d_day": _s(dday.group(1)) if dday else "",
            "department": major[0] if major else "",
            "category": major[1] if len(major) > 1 else "",
            "summary": _line(desc.group(1)) if desc else "",
            "keywords": [_line(k) for k in re.findall(r'<span class="keyword">(.*?)</span>', chunk, re.S)],
            "competencies": comps,
            "target": _dd("org_name"),
            "eligible": _dd("user_cd"),
            "mode": _dd("class_cd"),
            "apply_period": _range(_dd("apl_date")),
            "activity_period": _range(_dd("edu_date")),
        }
        item.update(_counts(cnt.group(1) if cnt else ""))
        if scrap_tag:
            item["scrapped"] = bool(re.search(r"\bchecked\b", scrap_tag.group(1)))
        items.append(item)
    current, last = _pager(t)
    return {"programs": items, "page": current, "last_page": last}


def extra_programs(
    *,
    status: Any = None,
    category: Any = "",
    keyword: str = "",
    exclude: str = "",
    hashtags: Any = None,
    competency: Any = None,
    period: str = "",
    date_from: str = "",
    date_to: str = "",
    date_basis: str = "",
    campus: Any = None,
    target: Any = None,
    enrollment: Any = None,
    grade: Any = None,
    degree: Any = None,
    department: str = "",
    sort: str = "latest",
    page: int = 1,
    client: Any = None,
) -> dict[str, Any]:
    """Program list/search (public). 12 programs a page, the site's own order."""
    params = build_search_params(
        status=status, category=category, keyword=keyword, exclude=exclude, hashtags=hashtags, competency=competency,
        period=period, date_from=date_from, date_to=date_to, date_basis=date_basis, campus=campus, target=target,
        enrollment=enrollment, grade=grade, degree=degree, department=department, sort=sort, page=page,
    )
    c = _public_client(client)
    parsed = parse_program_list(c.get("/ptfol/pgm/index.do", params))
    applied_filters = {k: v for k, v in params.items() if k not in ("currentPageNo", "listType", "detSearch")}
    return {
        "ok": True,
        "source": f"{ORIGIN}/ptfol/pgm/index.do",
        "page": parsed["page"],
        "last_page": parsed["last_page"],
        "page_size": PAGE_SIZE,
        "count": len(parsed["programs"]),
        "filters": applied_filters,
        "default_status_note": "" if "applyChkCdSh" in params else "모집상태를 안 주면 사이트 기본값(모집중·마감임박·모집대기)으로 보여 줘. 마감된 것까지 보려면 status=all.",
        "programs": parsed["programs"],
        "next": "상세(일정·대상·문의처·첨부·회차)는 \ue000extra_program\ue001에 id를 줘.",
    }


def extra_codes() -> dict[str, Any]:
    """Every filter code of the program search form, for callers that want to show choices."""
    return {
        "ok": True,
        "status": STATUS_CODES, "category": CATEGORY_CODES, "competency": COMPETENCY_CODES,
        "period": {k: PERIOD_NAMES[v] for k, v in PERIOD_CODES.items()},
        "date_basis": {k: DATE_BASIS_NAMES[v] for k, v in DATE_BASIS_CODES.items()},
        "campus": CAMPUS_CODES, "target": TARGET_CODES, "enrollment": ENROLL_CODES, "grade": GRADE_CODES, "degree": DEGREE_CODES,
        "sort": {k: SORT_NAMES[v] for k, v in SORT_CODES.items()},
    }


# ---------------------------------------------------------------------------
# Public: program detail
# ---------------------------------------------------------------------------

_UG_COMPETENCY = {"subCd0001": "사회공헌역량", "subCd0002": "의사소통역량", "subCd0003": "도전혁신역량", "subCd0004": "문제해결역량"}


def _ug_from_system(codes: list[str]) -> list[str]:
    out: list[str] = []
    for c in codes:
        if c in ("ABLY_CRTC_CD", "ABLY_WDFS_CD", "ABLY_GBCZ_CD"):
            add = ["subCd0001", "subCd0002"]
        elif c in ("ABLY_CMCT_CD", "ABLY_LRNN_CD"):
            add = ["subCd0003"]
        elif c in ("ABLY_MYMG_CD", "ABLY_CLSR_CD"):
            add = ["subCd0004"]
        else:
            add = []
        for a in add:
            if _UG_COMPETENCY[a] not in out:
                out.append(_UG_COMPETENCY[a])
    return out


def _dl_pairs(fragment: str) -> list[tuple[str, str]]:
    return [(_line(dt_), dd) for dt_, dd in re.findall(r"<dt>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", fragment or "", re.S)]


def _checked_labels(fragment: str) -> list[str]:
    out = []
    for li in re.findall(r"<li>(.*?)</li>", fragment or "", re.S):
        tag = re.search(r"<input[^>]*>", li)
        if tag and re.search(r"\bchecked\b", tag.group(0)):
            out.append(_line(re.sub(r"<input[^>]*>", "", li)))
    return out


def _files(fragment: str) -> list[dict[str, str]]:
    out = []
    for href, name in re.findall(r'<a href="(/comm/cmfile/download\.do\?[^"]+)"[^>]*>(.*?)</a>', fragment or "", re.S):
        out.append({"name": _line(name) or "첨부파일", "url": ORIGIN + html_lib.unescape(href)})
    return out


def _between(t: str, start_marker: str, end_markers: tuple[str, ...]) -> str:
    i = t.find(start_marker)
    if i < 0:
        return ""
    j = len(t)
    for m in end_markers:
        k = t.find(m, i + len(start_marker))
        if 0 <= k < j:
            j = k
    return t[i:j]


def parse_apply_state(html_text: str) -> dict[str, Any]:
    """What the detail page's apply area offers (anonymous or logged in)."""
    t = html_text or ""
    area = re.search(r'<div class="lica_apply[^"]*">(.*?)</div>', t, re.S)
    a = area.group(1) if area else ""
    out: dict[str, Any] = {"state": "unknown", "label": _line(a)}
    btn = re.search(r"<a\b[^>]*class=\"[^\"]*\b(aplBtn|noLoginAplBtn|noAplBtn|noDtBtn|pgmCancelBtn|alreadyCancelBtn)\b[^\"]*\"[^>]*>", a)
    if not btn:
        if re.search(r"마감|종료", out["label"]):
            out["state"] = "closed"
        return out
    kind = btn.group(1)
    out["state"] = {
        "aplBtn": "can_apply", "noLoginAplBtn": "login_required", "noAplBtn": "not_eligible", "noDtBtn": "not_in_apply_period",
        "pgmCancelBtn": "applied", "alreadyCancelBtn": "cancelled_no_reapply",
    }[kind]
    params = _data_params(btn.group(0))
    if kind == "aplBtn":
        out["_apply_params"] = params
        if _int(params.get("blackYn")) and _int(params.get("blackYn")) > 0:
            out["state"] = "restricted"
            out["restriction"] = {
                "reason": _s(params.get("blackCont")), "department": _s(params.get("blackOperOrgzNm")),
                "from": _s(params.get("blackBeginDate")), "to": _s(params.get("blackEndDate")),
            }
        if _s(params.get("nsbjtAplStaCd")) and _s(params.get("nsbjtAplStaCd")) != "0001":
            out["apply_kind_code"] = _s(params.get("nsbjtAplStaCd"))
    elif kind == "pgmCancelBtn":
        out["_cancel_params"] = params
    if kind == "alreadyCancelBtn":
        out["note"] = NO_REAPPLY_NOTICE
    return out


def parse_program_detail(html_text: str) -> dict[str, Any]:
    t = html_text or ""
    smry = _between(t, '<div class="lica_smry', ('<div class="smry_target"',))
    target = _between(t, '<div class="smry_target"', ('<div class="lica_apply',))
    basic = _between(t, ">프로그램 기본정보<", ('<p class="cont_tit">프로그램 주요내용', '<p class="cont_tit">강좌 정보'))
    content = _between(t, '<p class="cont_tit">프로그램 주요내용</p>', ('<p class="cont_tit">강좌 정보</p>', 'class="btn_wrap'))
    lectures = _between(t, '<p class="cont_tit">강좌 정보</p>', ('class="btn_wrap', "수강후기", '<form id="sppiinpSearch"'))
    title = re.search(r'<p class="tit">(.*?)</p>', smry, re.S)
    desc = re.search(r'<p class="desc">(.*?)</p>', smry, re.S)
    people = re.search(r'<span class="people">(.*?)</span>', smry, re.S)
    dday = re.search(r'<span class="dday">(.*?)</span>', smry, re.S)
    info = {k: _line(v) for k, v in _dl_pairs(_between(smry, '<div class="pgm_info"', ("</div></div>",)) or smry)}
    out: dict[str, Any] = {
        "title": _line(title.group(1)) if title else "",
        "summary": _line(desc.group(1)) if desc else "",
        "capacity_text": _line(people.group(1)) if people else "",
        "d_day": _line(dday.group(1)) if dday else "",
        "apply_period": _range(info.get("신청기간", "")),
        "activity_period": _range(info.get("활동기간", "")),
        "selection_announced": info.get("선발확인일시", ""),
        "selection_method": info.get("선정방법", ""),
        "certificate": info.get("수료인증서", ""),
    }
    # target
    tgt: dict[str, Any] = {}
    td = re.search(r'<div class="target_dl">(.*?)<div class="target_detail">', target, re.S)
    for k, v in _dl_pairs(td.group(1) if td else target):
        if k.startswith("신청대상"):
            tgt["organizations"] = [_line(x) for x in re.findall(r"<li>(.*?)</li>", v, re.S)] or [_line(v)]
        elif k.startswith("신청신분"):
            tgt["roles"] = _line(v)
    for k, v in re.findall(r'<dl class="flex_dl"><dt>(.*?)</dt>\s*<dd>(.*?)</dd>\s*</dl>', target, re.S):
        key = {"학적": "enrollment", "국적": "nationality", "과정": "degree", "학년": "grade"}.get(_line(k), _line(k))
        labels = _checked_labels(v)
        if not labels:
            lab = re.search(r'<span class="ably_label">(.*?)</span>', v, re.S)
            labels = [_line(lab.group(1))] if lab else []
        tgt[key] = labels
    out["eligibility"] = tgt
    # counts (inline script) and competencies (inline script)
    m = re.search(r"신청 <strong>(\d+)</strong>명</span> / '\s*\+\s*'<span>정원 <strong>(\d+)</strong>명", t)
    m2 = re.search(r"신청 <strong>(\d+)</strong>명", t)
    out["applied"] = _int(m.group(1)) if m else (_int(m2.group(1)) if m2 else None)
    out["capacity"] = _int(m.group(2)) if m else _int(re.sub(r"\D", "", out["capacity_text"]) or None)
    sys_codes = re.findall(r'sub\.push\("(ABLY_\w+)"\)', t)
    out["competencies"] = [COMPETENCY_CODES.get(c, c) for c in sys_codes]
    out["undergrad_competencies"] = _ug_from_system(sys_codes)
    # basic info
    pairs = dict(_dl_pairs(basic))
    home = re.search(r'<a href="([^"]+)"', pairs.get("홈페이지 주소", ""))
    out.update({
        "year": _line(pairs.get("운영년도", "")),
        "term": _line(pairs.get("운영학기", "")),
        "department": _line(pairs.get("운영부서", "")),
        "keywords": [_line(k) for k in re.findall(r'<span class="keyword">(.*?)</span>', pairs.get("키워드", ""), re.S)],
        "contact_phone": _line(pairs.get("문의전화", "")),
        "contact_email": _line(pairs.get("문의메일", "")),
        "homepage": html_lib.unescape(home.group(1)) if home and home.group(1).startswith("http") else "",
        "disability_support": _line(pairs.get("장애학생 지원사항", "")),
        "attachments": _files(pairs.get("첨부파일", "")),
    })
    body = re.search(r'<div class="td_box">(.*)', content, re.S)
    text = _text(body.group(1)) if body else ""
    out["content"] = text[:8000] + (" …(생략)" if len(text) > 8000 else "")
    out["content_images"] = [ORIGIN + html_lib.unescape(x) for x in re.findall(r'<img[^>]*src="(/comm/cmfile/[^"]+)"', body.group(1) if body else "")][:10]
    # sessions
    att = re.search(r"출석관리</th>\s*<td>(.*?)</td>.*?진행속성</th>\s*<td>(.*?)</td>", lectures, re.S)
    out["attendance_managed"] = _line(att.group(1)) == "Y" if att else None
    out["progress_type"] = _line(att.group(2)) if att else ""
    sessions = []
    for no, block in re.findall(r'<th rowspan="\d+" class="bg2">\s*\[(\d+)\]\s*<br>\s*<b>회차</b>\s*</th>(.*?)(?=<th rowspan="\d+" class="bg2">|</tbody>)', lectures, re.S):
        cells = {_line(k): v for k, v in re.findall(r"<th>(.*?)</th>\s*<td[^>]*>(.*?)</td>", block, re.S)}
        sessions.append({
            "no": _int(no),
            "name": _line(cells.get("강좌명", "")),
            "place": _line(cells.get("교육(활동)장소", "")),
            "period": _range(_line(cells.get("교육(활동)기간", ""))),
            "instructor": _line(cells.get("강사(진행자)", "")),
            "attachments": _files(cells.get("첨부파일", "")),
            "assignment": _line(cells.get("과제(자료)제출", "")),
        })
    out["sessions"] = sessions
    out["apply"] = {k: v for k, v in parse_apply_state(t).items() if not k.startswith("_")}
    ext = re.search(r'if\s*\(\s*"(\w*)"\s*==\s*"0002"\s*\)\s*\{\s*\$\.location\(\s*"/mngt/', t)
    out["external_form"] = bool(ext and ext.group(1) == "0002")
    scrap = re.search(r'<label class="scrap">\s*(<input[^>]*>)', t)
    if scrap:
        out["scrapped"] = bool(re.search(r"\bchecked\b", scrap.group(1)))
    return out


def _enc_seq(c: Any, key: str) -> str:
    cache = getattr(c, "_enc_cache", None)
    if not isinstance(cache, dict):
        cache = {}
        try:
            setattr(c, "_enc_cache", cache)
        except Exception:
            pass
    if key in cache:
        return cache[key]
    t = c.get("/ptfol/pgm/view.do", {"dataSeq": key})
    m = re.search(r'name="encSddpbSeq"[^>]*value="([0-9a-fA-F]{16,64})"', t) or re.search(r'value="([0-9a-fA-F]{16,64})"[^>]*name="encSddpbSeq"', t)
    if not m:
        raise SiteError(f"프로그램 {key}을(를) 찾지 못했어. id가 맞는지 확인해 줘.")
    cache[key] = m.group(1)
    return m.group(1)


def _detail_html(c: Any, key: str) -> tuple[str, str]:
    enc = _enc_seq(c, key)
    return enc, c.get(DETAIL_PATH, {"encSddpbSeq": enc}, referer=f"{ORIGIN}/ptfol/pgm/view.do")


def extra_program(program_id: Any, *, logged_in: bool = False, client: Any = None) -> dict[str, Any]:
    """Program detail (public, or with the student's session to see their own apply state)."""
    key, seq = _program_key(program_id)
    c = client if client is not None else ExtraClient(logged_in=logged_in)
    _, html_text = _detail_html(c, key)
    d = parse_program_detail(html_text)
    if not d["title"]:
        raise SiteError("프로그램 상세 화면을 읽지 못했어. 사이트 구조가 바뀌었을 수 있어.")
    out = {"ok": True, "id": key, "source": f"{ORIGIN}/ptfol/pgm/view.do?dataSeq={key}"}
    out.update(d)
    notes = []
    if d["apply"].get("state") == "login_required":
        notes.append("신청 가능 여부·신청 양식은 본인 로그인으로 \ue000extra_apply_form\ue001(또는 \ue000extra_apply\ue001 미리 보기)을 불러 확인해.")
    if d["apply"].get("state") == "can_apply":
        notes.append("신청하려면 \ue000extra_apply_form\ue001으로 질문을 받고, 답을 채워 \ue000extra_apply\ue001로 보내 (기본 미리 보기).")
    if d.get("capacity") and d.get("applied") is not None and d["applied"] >= d["capacity"]:
        notes.append("신청 인원이 정원 이상이야. 선착순이면 신청이 '모집 완료'로 거절될 수 있어.")
    if notes:
        out["notes"] = notes
    return out


# ---------------------------------------------------------------------------
# Public: notices / 자료실, deadline calendar
# ---------------------------------------------------------------------------


def _board_id(board: str) -> str:
    b = _s(board).lower() or "notice"
    aliases = {"notice": "notice", "notices": "notice", "공지": "notice", "공지사항": "notice", "data": "data", "files": "data", "자료실": "data", "자료": "data"}
    if b not in aliases:
        raise security.InputValidationError("board는 notice(공지사항) 또는 data(자료실)야.")
    return aliases[b]


def parse_board_list(html_text: str) -> dict[str, Any]:
    t = html_text or ""
    tb = re.search(r'<table class="t_list">.*?<tbody>(.*?)</tbody>', t, re.S)
    posts = []
    for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", tb.group(1) if tb else "", re.S):
        cells = {k: v for k, v in re.findall(r'<td data-th="([^"]+)"[^>]*>(.*?)</td>', row, re.S)}
        title_html = cells.get("제목", "")
        mid = re.search(r"global\.write\('(\d+)'", title_html)
        if not mid:
            continue
        tit = re.search(r"<a[^>]*>(.*?)</a>", title_html, re.S)
        raw_title = _line(tit.group(1)) if tit else _line(title_html)
        cm = re.search(r"\[(\d+)\]\s*$", raw_title)
        post = {
            "id": mid.group(1),
            "title": re.sub(r"\s*\[\d+\]\s*$", "", raw_title).strip(),
            "author": _line(cells.get("작성자", "")),
            "date": _date(_line(cells.get("작성일", ""))),
            "views": _int(_line(cells.get("조회수", ""))),
            "has_attachment": "ic_file" in title_html,
        }
        if cm:
            post["comments"] = int(cm.group(1))
        if "카테고리" in cells:
            post["category"] = _line(cells["카테고리"])
        posts.append(post)
    current, last = _pager(t)
    return {"posts": posts, "page": current, "last_page": last}


def extra_notices(*, board: str = "notice", query: str = "", search_in: str = "title_content", page: int = 1, client: Any = None) -> dict[str, Any]:
    b = _board_id(board)
    query = _s(query)
    if len(query) > 100:
        raise security.InputValidationError("검색어가 너무 길어.")
    st = {"title_content": "0001", "title": "0002", "author": "0003"}.get(_s(search_in) or "title_content")
    if not st:
        raise security.InputValidationError("search_in은 title_content, title, author 중 하나야.")
    try:
        page_no = max(1, min(int(page or 1), 500))
    except (TypeError, ValueError):
        raise security.InputValidationError("page는 정수로 줘.") from None
    params: dict[str, Any] = {"currentPageNo": str(page_no)}
    if query:
        params.update(searchType=st, searchValue=query)
    c = _public_client(client)
    parsed = parse_board_list(c.get(f"/ptfol/comm/board/{BOARDS[b]}/index.do", params))
    return {"ok": True, "board": b, "board_name": BOARD_NAMES[b], "page": parsed["page"], "last_page": parsed["last_page"],
            "count": len(parsed["posts"]), "posts": parsed["posts"]}


def parse_board_view(html_text: str) -> dict[str, Any]:
    t = html_text or ""
    view = re.search(r'<table class="t_view board_view">(.*?)</table>', t, re.S)
    v = view.group(1) if view else ""
    title = re.search(r'<td class="title">(.*?)</td>', v, re.S)
    author = re.search(r'<li class="f_left">(.*?)</li>', v, re.S)
    when = re.search(r'<li class="f_right">(.*?)</li>', v, re.S)
    body = re.search(r"<div class='ck-contentEditDiv'>(.*)", v, re.S) or re.search(r'<div class="td_box">(.*)', v, re.S)
    files_box = re.search(r'<div class="file_box">(.*?)</div>', t, re.S)
    text = _text(body.group(1)) if body else ""
    return {
        "title": _line(re.sub(r"<!--.*?-->", "", title.group(1), flags=re.S)) if title else "",
        "author": _line(author.group(1)) if author else "",
        "date": _date(_line(when.group(1))) if when else "",
        "body": text[:12000] + (" …(생략)" if len(text) > 12000 else ""),
        "attachments": _files(files_box.group(1) if files_box else ""),
        "images": [ORIGIN + html_lib.unescape(x) for x in re.findall(r'<img[^>]*src="(/comm/cmfile/[^"]+)"', body.group(1) if body else "")][:20],
    }


def extra_notice(post_id: Any, *, board: str = "notice", client: Any = None) -> dict[str, Any]:
    b = _board_id(board)
    pid = _s(post_id)
    if not re.fullmatch(r"\d{1,12}", pid):
        raise security.InputValidationError("글 id는 목록에 나온 숫자로 줘.")
    c = _public_client(client)
    d = parse_board_view(c.get(f"/ptfol/comm/board/{BOARDS[b]}/view.do", {"dataSeq": pid}))
    if not d["title"]:
        raise SiteError("글을 찾지 못했어. id가 맞는지 확인해 줘.")
    out = {"ok": True, "board": b, "board_name": BOARD_NAMES[b], "id": pid}
    out.update(d)
    return out


def parse_calendar_week(html_text: str) -> list[dict[str, Any]]:
    days = []
    for li in re.findall(r'<li class="swiper-slide[^"]*">(.*?)</li>\s*<!-- //일정 한개 -->', html_text or "", re.S):
        day = re.search(r'<span class="day">(.*?)<', li, re.S)
        dday = re.search(r'<span class="dday">(.*?)</span>', li, re.S)
        events = []
        for pid, kind, title in re.findall(r"global\.write\('(PGM\d+)'[^>]*>\s*<dl class=\"[^\"]*\">\s*<dt>(.*?)</dt>\s*<dd>(.*?)</dd>", li, re.S):
            events.append({"id": pid, "kind": _line(kind), "title": _line(title)})
        days.append({"date": _date(_line(day.group(1))) if day else "", "d_day": _line(dday.group(1)) if dday else "", "events": events})
    return days


def parse_calendar_month(html_text: str) -> list[dict[str, Any]]:
    out = []
    con = _between(html_text or "", 'class="main_calendar_con"', ("</ul></div>",))
    for li in re.findall(r'<li class="date\d+">(.*?)</li>', con, re.S):
        title = re.search(r'<p class="ellipsis">(.*?)</p>', li, re.S)
        kind = re.search(r"<span[^>]*>\[(.*?)\]</span>\s*([\d.]+)", li, re.S)
        out.append({"date": _date(kind.group(2)) if kind else "", "kind": kind.group(1) if kind else "", "title": _line(title.group(1)) if title else ""})
    return out


def extra_deadlines(*, view: str = "week", month: str = "", client: Any = None) -> dict[str, Any]:
    """The home page's program calendar: this week's starts/deadlines per day (with program ids), or a
    month's list (`month`=YYYY-MM)."""
    v = _s(view).lower() or "week"
    if v not in ("week", "month"):
        raise security.InputValidationError("view는 week 또는 month야.")
    search_date = ""
    if month:
        m = re.fullmatch(r"(\d{4})-?(\d{1,2})", _s(month))
        if not m or not 1 <= int(m.group(2)) <= 12:
            raise security.InputValidationError("month는 YYYY-MM으로 줘.")
        search_date = f"{m.group(1)}.{int(m.group(2)):02d}.01"
        v = "month"
    c = _public_client(client)
    frag = c.post("/ptfol/main/htmlAdd/calList.do", {"sort": "0001", "type": v, "searchDate": search_date}, referer=ORIGIN + "/index.do")
    if v == "week":
        days = parse_calendar_week(frag)
        return {"ok": True, "view": "week", "days": days, "count": sum(len(d["events"]) for d in days),
                "note": "kind: 시작=신청 시작, 마감=신청 마감. id로 \ue000extra_program\ue001을 부르면 상세가 나와."}
    ym = re.search(r'<span class="cal_mm">\s*(\d{4})\.\s*(\d{1,2})', frag)
    events = parse_calendar_month(frag)
    return {"ok": True, "view": "month", "month": f"{ym.group(1)}-{int(ym.group(2)):02d}" if ym else "", "events": events, "count": len(events),
            "note": "월간 목록은 사이트가 프로그램 id를 주지 않아. 제목으로 \ue000extra_programs keyword=...\ue001를 찾아."}


# ---------------------------------------------------------------------------
# Personal reads: summary, 비교과 활동이력, other 나의 활동 lists
# ---------------------------------------------------------------------------


def parse_my_summary(fragment: str) -> dict[str, Any]:
    t = fragment or ""
    counts: dict[str, Any] = {}
    box = re.search(r'<div class="lica_box">(.*?)</ul>', t, re.S)
    for label, num in re.findall(r"<li>\s*<p>(.*?)</p>.*?<strong>\s*([\d,]+)\s*</strong>", box.group(1) if box else "", re.S):
        counts[_line(label)] = _int(num)
    alarm = re.search(r"<dt>알림</dt>\s*<dd>\s*([\d,]+)", t)
    scraps = re.search(r"<dt>관심프로그램</dt>\s*<dd>\s*([\d,]+)", t)
    multi = len(re.findall(r"<option\b", (re.search(r'name="multUserIdSel"[^>]*>(.*?)</select>', t, re.S) or re.match("()", "")).group(1)))
    out = {
        "programs": counts.get("비교과"),
        "tutoring": counts.get("튜터링"),
        "self_directed": counts.get("학생자율교육"),
        "counselling": counts.get("상담"),
        "unread_alerts": _int(alarm.group(1)) if alarm else None,
        "scraps": _int(scraps.group(1)) if scraps else None,
        "other_counts": {k: v for k, v in counts.items() if k not in ("비교과", "튜터링", "학생자율교육", "상담")},
    }
    if multi > 1:
        out["identities"] = multi
    return out


def extra_my_summary(*, client: Any = None) -> dict[str, Any]:
    c = _personal_client(client)
    frag = c.post("/ptfol/main/htmlAdd/myInfo.do", {"sort": "0001"}, referer=ORIGIN + "/index.do")
    out = {"ok": True}
    out.update(parse_my_summary(frag))
    out["next"] = "목록은 \ue000extra_my_programs\ue001(비교과), \ue000extra_my_list kind=tutoring\ue001(kind: tutoring, self_directed, counselling, scraps, messages, bk, selection, competency, learning_style)."
    return out


def _table_rows(html_text: str) -> tuple[list[str], list[tuple[list[str], str]]]:
    """(headers, [(cell_htmls, row_html)]) of the page's first data table; NO_RESULT rows dropped."""
    tables = re.findall(r"<table\b[^>]*class=\"[^\"]*t_list[^\"]*\"[^>]*>(.*?)</table>", html_text or "", re.S)
    if not tables:
        return [], []
    tb = tables[0]
    head = re.search(r"<thead>(.*?)</thead>", tb, re.S)
    headers = [_line(h) for h in re.findall(r"<th\b[^>]*>(.*?)</th>", head.group(1) if head else "", re.S)]
    body = re.search(r"<tbody>(.*?)</tbody>", tb, re.S)
    rows = []
    for tr in re.findall(r"<tr\b[^>]*>(.*?)</tr>", body.group(1) if body else "", re.S):
        if "NO_RESULT" in tr:
            continue
        cells = re.findall(r"<td\b[^>]*>(.*?)</td>", tr, re.S)
        if cells:
            rows.append((cells, tr))
    return headers, rows


_MY_PROGRAM_BUTTONS = {
    "detailBtn": "detail", "survPcptnBtn": "survey", "survRslBtn": "survey_result", "tkcrsEplgBtn": "review",
    "detailDialogBtn": "application", "attndBtn": "attendance", "tskSbmBtn": "assignment", "certBtn": "certificate",
    "pgmCancelBtn": "cancel", "awardDetailBtn": "award", "alreadyCancelBtn": "cancelled_no_reapply",
}
_MY_PROGRAM_KEYS = {
    "프로그램명": "title", "분반명": "class", "신청일": "applied_on", "상태": "status", "수강취소": "cancel",
    "교육(활동)기간": "activity_period", "수료증": "certificate", "활동시간": "activity_hours", "봉사시간": "volunteer_hours",
    "출석": "attendance", "과제": "assignment", "설문참여": "survey", "상장": "award",
}


def parse_my_programs(html_text: str) -> dict[str, Any]:
    headers, rows = _table_rows(html_text)
    out = []
    for cells, tr in rows:
        rec: dict[str, Any] = {}
        for i, h in enumerate(headers):
            if i >= len(cells):
                break
            key = _MY_PROGRAM_KEYS.get(h, h)
            if h in _PERSONAL_COLUMNS or not key:
                continue
            val = _line(cells[i])
            if key == "activity_period":
                rec[key] = _range(val)
            elif key in ("activity_hours", "volunteer_hours"):
                rec[key] = val
            else:
                rec[key] = val
        actions = []
        seq = ""
        for tag in re.findall(r"<a\b[^>]*>", tr):
            cls = _attr(tag, "class")
            for k, name in _MY_PROGRAM_BUTTONS.items():
                if re.search(rf"\b{k}\b", cls) and name not in actions:
                    actions.append(name)
            p = _data_params(tag)
            seq = seq or _s(p.get("sddpbSeq") or p.get("childDataSeq") or p.get("pgmSeq"))
        m = re.search(r"global\.write\('(PGM\d+)'", tr)
        if m:
            rec["id"] = m.group(1)
        elif re.fullmatch(r"\d{4,12}", seq):
            rec["id"] = "PGM01" + seq
        rec["actions"] = actions
        out.append(rec)
    current, last = _pager(html_text)
    return {"programs": out, "page": current, "last_page": last}


def extra_my_programs(*, page: int = 1, client: Any = None) -> dict[str, Any]:
    """My 교내 비교과 신청내역 / 활동이력 (status, hours, certificate, attendance/assignment/survey flags)."""
    try:
        page_no = max(1, min(int(page or 1), 500))
    except (TypeError, ValueError):
        raise security.InputValidationError("page는 정수로 줘.") from None
    c = _personal_client(client)
    parsed = parse_my_programs(c.get(MY_PROGRAMS_PATH, {"paginationInfo.currentPageNo": str(page_no)}))
    return {
        "ok": True, "page": parsed["page"], "last_page": parsed["last_page"], "count": len(parsed["programs"]),
        "programs": parsed["programs"],
        "actions_legend": {
            "cancel": "수강취소 가능 (\ue000extra_cancel\ue001)", "survey": "만족도 설문 참여 가능", "assignment": "과제(자료) 제출 창", "certificate": "수료증 출력 가능",
            "attendance": "출석 기록 보기", "review": "수강후기 작성", "cancelled_no_reapply": "취소한 프로그램 (재신청 불가)",
        },
    }


def parse_my_table(html_text: str) -> dict[str, Any]:
    headers, rows = _table_rows(html_text)
    out = []
    for cells, tr in rows:
        rec: dict[str, Any] = {}
        for i, h in enumerate(headers):
            if i >= len(cells) or not h or h in _PERSONAL_COLUMNS or h in ("삭제",):
                continue
            key = h if h not in rec else f"{h}_{i}"
            rec[key] = _line(cells[i])
        cancel = re.search(r"fnCancel\s*\(([^)]*)\)", tr)
        if cancel:
            vals = [v for v, _ in _js_args(html_lib.unescape(cancel.group(1)))]
            if vals and re.fullmatch(r"\w{1,40}", vals[0] or ""):
                rec["booking_id"] = vals[0]
                rec["can_cancel"] = True
        pg = re.search(r"global\.write\('(PGM\d+)'", tr)
        if pg:
            rec["program_id"] = pg.group(1)
        out.append(rec)
    current, last = _pager(html_text)
    return {"headers": [h for h in headers if h and h not in _PERSONAL_COLUMNS and h != "삭제"], "rows": out, "page": current, "last_page": last}


def extra_my_list(kind: str, *, page: int = 1, query: str = "", date_from: str = "", date_to: str = "", client: Any = None) -> dict[str, Any]:
    """Other 나의 활동 lists: tutoring, self_directed, counselling, bk, scraps, messages, selection, competency, learning_style."""
    k = _s(kind).lower()
    if k not in MY_LISTS:
        raise security.InputValidationError("kind는 " + ", ".join(MY_LISTS) + " 중 하나야.")
    spec = MY_LISTS[k]
    try:
        page_no = max(1, min(int(page or 1), 500))
    except (TypeError, ValueError):
        raise security.InputValidationError("page는 정수로 줘.") from None
    query = _s(query)
    if len(query) > 100:
        raise security.InputValidationError("검색어가 너무 길어.")
    params: dict[str, Any] = {"currentPageNo": str(page_no)}
    params.update(spec.get("extra") or {})
    if query and k in ("scraps", "messages"):
        params["searchValue"] = query
        if k == "scraps":
            params["searchType"] = "0001"
    if k == "messages" and (date_from or date_to):
        if date_from:
            params["firstDate"] = _dotted(date_from, "date_from")
        if date_to:
            params["lastDate"] = _dotted(date_to, "date_to")
    c = _personal_client(client)
    parsed = parse_my_table(c.get(spec["path"], params))
    out = {"ok": True, "kind": k, "title": spec["title"], "page": parsed["page"], "last_page": parsed["last_page"],
           "count": len(parsed["rows"]), "columns": parsed["headers"], "rows": parsed["rows"]}
    if k == "counselling":
        out["rule"] = "예약완료 상태는 당일 취소가 안 되고, 상담일 하루 전까지만 취소할 수 있어 (사이트 안내). 취소는 \ue000extra_counsel_cancel\ue001."
    return out


# ---------------------------------------------------------------------------
# Apply: form parsing, answer mapping, preview / execute
# ---------------------------------------------------------------------------

_AI_RE = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|생성형|챗\s?GPT|ChatGPT|GPT|LLM", re.I)


def _js_byte_len(s: str) -> int:
    n = 0
    for ch in s or "":
        o = ord(ch)
        n += 1 if o <= 0x7F else 2 if o <= 0x7FF else 3 if o <= 0xFFFF else 6
    return n


def _class_opts(tag: str) -> dict[str, Any]:
    raw = _attr(tag, "class")
    out: dict[str, Any] = {}
    m = re.search(r"['\"]required['\"]\s*:\s*(true|false)", raw)
    if m:
        out["required"] = m.group(1) == "true"
    for key in ("maxByte", "maxlength", "minlength", "minByte"):
        m = re.search(rf"['\"]{key}['\"]\s*:\s*(\d+)", raw)
        if m:
            out[key] = int(m.group(1))
    return out


def _form_elements(form_html: str) -> list[dict[str, Any]]:
    """Named controls of a form in DOM order (what jQuery's serialize walks)."""
    els = []
    for m in re.finditer(r"<(input|select|textarea)\b([^>]*)>", form_html, re.S | re.I):
        tag_name = m.group(1).lower()
        tag = m.group(0)
        name = _attr(tag, "name")
        if not name:
            continue
        el: dict[str, Any] = {"tag": tag_name, "name": name, "pos": m.start(), "type": (_attr(tag, "type") or ("select" if tag_name == "select" else "textarea" if tag_name == "textarea" else "text")).lower(),
                              "value": _attr(tag, "value"), "disabled": bool(re.search(r"\bdisabled\b", tag)), "checked": bool(re.search(r"\bchecked\b", tag)), "raw": tag}
        if tag_name == "select":
            end = form_html.find("</select>", m.end())
            inner = form_html[m.end():end if end > 0 else None]
            el["options"] = []
            for otag, lab in re.findall(r"(<option\b[^>]*>)(.*?)</option>", inner, re.S | re.I):
                has_value = re.search(r"\bvalue\s*=", otag, re.I) is not None
                sk = _attr(otag, "data-skipTo")
                el["options"].append({"value": _attr(otag, "value") if has_value else _line(lab), "label": _line(lab),
                                      "skip_to": _int(sk) if sk else None,
                                      "selected": re.search(r"\sselected\b", otag, re.I) is not None})
        if tag_name == "textarea":
            end = form_html.find("</textarea>", m.end())
            el["value"] = html_lib.unescape(form_html[m.end():end]) if end > 0 else ""
        els.append(el)
    return els


def _div_end(html_text: str, start: int) -> int:
    """End offset of the <div> that opens at `start` (nesting aware)."""
    depth = 0
    for m in re.finditer(r"<div\b|</div\s*>", html_text[start:], re.I):
        depth += -1 if m.group(0).startswith("</") else 1
        if depth == 0:
            return start + m.end()
    return len(html_text)


def parse_apply_form(html_text: str) -> dict[str, Any]:
    t = re.sub(r"<!--.*?-->", "", html_text or "", flags=re.S)
    fm = re.search(r'<form\b[^>]*id="nsbjtPtcptAplForm"[^>]*>(.*?)</form>', t, re.S)
    if not fm:
        raise SiteError("신청 양식을 찾지 못했어. 사이트 구조가 바뀌었거나 신청할 수 없는 상태일 수 있어.")
    form_html = fm.group(1)
    form_start = fm.start(1)
    title = re.search(r'<div class="tit_box">\s*<p>(.*?)</p>', form_html, re.S)
    elements = _form_elements(form_html)
    # form_box spans
    boxes = []
    for m in re.finditer(r'<div class="form_box" id="(\d+)">', form_html):
        boxes.append({"id": int(m.group(1)), "start": m.start()})
    for b in boxes:
        b["end"] = _div_end(form_html, b["start"])
        inner = form_html[b["start"]:b["end"]]
        lab = re.search(r'<p class="form_tit">\s*<label[^>]*>(.*?)</label>', inner, re.S)
        b["label"] = _text(re.sub(r'<span class="star">\*</span>', "", lab.group(1))) if lab else ""
        b["star"] = bool(lab and 'class="star"' in lab.group(1))
    def box_of(pos: int) -> int | None:
        for b in boxes:
            if b["start"] <= pos < b["end"]:
                return b["id"]
        return None
    for el in elements:
        el["box"] = box_of(el["pos"])
    questions: dict[int, dict[str, Any]] = {}
    for el in elements:
        m = re.fullmatch(r"inputTypeADList\[(\d+)\]\.(\w+)", el["name"])
        if not m:
            continue
        qi, field = int(m.group(1)), m.group(2)
        q = questions.setdefault(qi, {"index": qi, "fields": {}})
        if el["type"] == "hidden" and field in ("tableName", "dataSeq", "groupCd", "childCd", "childVal", "childVal2", "adStatus"):
            q["fields"][field] = el["value"]
        elif field in ("childVal6", "childVal11", "checkVal"):
            q.setdefault("controls", []).append(el)
            q["box"] = el["box"]
            q["answer_field"] = field
    oriq = {el["box"]: el["value"] == "Y" for el in elements if el["name"] == "oriReq" and el["box"] is not None}
    qlist = []
    for qi in sorted(questions):
        q = questions[qi]
        qtype = (q["fields"].get("childVal2") or "").upper()
        ctrls = q.get("controls") or []
        opts = _class_opts(ctrls[0]["raw"]) if ctrls else {}
        box = next((b for b in boxes if b["id"] == q.get("box")), None)
        item: dict[str, Any] = {
            "index": qi,
            "id": q["fields"].get("dataSeq", ""),
            "type": qtype or ("CHECK" if q.get("answer_field") == "checkVal" else "MULTI" if q.get("answer_field") == "childVal11" else "TEXT"),
            "question": (box or {}).get("label") or html_lib.unescape(q["fields"].get("childVal", "")),
            "required": bool(oriq.get(q.get("box"))) or bool(opts.get("required")),
            "box": q.get("box"),
            "answer_field": q.get("answer_field", ""),
        }
        if item["type"] == "CODE" and ctrls:
            item["options"] = [{"id": o["value"], "label": o["label"], **({"shows_question_box": o["skip_to"]} if o.get("skip_to") else {})}
                               for o in ctrls[0].get("options", []) if o["value"]]
        elif item["type"] == "CHECK":
            item["options"] = []
            for el in ctrls:
                after = form_html[el["pos"]:el["pos"] + 600]
                lab = re.search(r'<span class="txt">(.*?)</span>', after, re.S)
                item["options"].append({"id": el["value"], "label": _line(lab.group(1)) if lab else el["value"]})
        if opts.get("maxByte"):
            item["max_bytes"] = opts["maxByte"]
            item["max_bytes_note"] = "사이트 계산: 한글 1자=3바이트, 영문·숫자 1자=1바이트"
        if opts.get("maxlength"):
            item["max_length"] = opts["maxlength"]
        qlist.append(item)
    # skip targets: boxes hidden until an option that points at them is chosen
    skip_targets: dict[int, int] = {}
    for q in qlist:
        for o in q.get("options") or []:
            if o.get("shows_question_box"):
                skip_targets[o["shows_question_box"]] = q["index"]
    for q in qlist:
        if q["box"] in skip_targets:
            q["shown_only_if"] = {"question_index": skip_targets[q["box"]],
                                  "option_ids": [o["id"] for o in next(x for x in qlist if x["index"] == skip_targets[q["box"]])["options"] if o.get("shows_question_box") == q["box"]]}
    # consents (outside the form; checked client-side only)
    after_form = t[fm.end():]
    consents = []
    flags = {m.group(3) or "": (m.group(1) == "Y" and m.group(2) == "Y")
             for m in re.finditer(r'if\s*\(\s*"(\w*)"\s*==\s*"Y"\s*&&\s*"(\w*)"\s*==\s*"Y"\s*\)\s*\{\s*var pinfoChk\s*=\s*\$\(\s*"#pinfoChk(02)?"', t)}
    for m in re.finditer(r'<div class="terms_wrap[^"]*">(.*?)</p>\s*</div>', after_form, re.S):
        blk = m.group(1)
        chk = re.search(r'<input type="checkbox"[^>]*id="(pinfoChk\d*)"[^>]*>', blk)
        if not chk:
            continue
        suffix = chk.group(1)[len("pinfoChk"):]
        ttl = re.search(r'<p class="terms_title">(.*?)</p>', blk, re.S)
        box_t = re.search(r'<div class="terms_box">(.*?)</div>', blk, re.S)
        lab = re.search(r'<span class="txt[^"]*">(.*?)</span>', blk[chk.end():], re.S)
        required = flags.get(suffix, "(필수)" in (ttl.group(1) if ttl else ""))
        consents.append({
            "id": "privacy" if not suffix else "third_party" if suffix == "02" else f"consent_{suffix}",
            "title": _line(ttl.group(1)) if ttl else "",
            "text": _text(box_t.group(1))[:4000] if box_t else "",
            "statement": _line(lab.group(1)) if lab else "",
            "required": bool(required),
        })
    problems = []
    pre = re.search(r'name="nsbjAbly2Count"[^>]*value="(\d*)"', t) or re.search(r'value="(\d*)"[^>]*name="nsbjAbly2Count"', t)
    if pre and pre.group(1) == "0" and not re.search(r'if\s*\(\s*"0002"\s*!=\s*"0002"', t):
        problems.append({"code": "pre_survey", "message": "사전 설문(역량진단)에 먼저 참여해야 신청할 수 있대. extra.snu.ac.kr > 역량·학습유형 진단에서 먼저 해 줘."})
    if "srvshRplyDscList" in form_html or re.search(r'class="[^"]*\bparam_group\b', form_html):
        # the page renames/updates these survey blocks right before serialize; not mirrored here
        problems.append({"code": "survey_block", "message": "이 신청서에는 사이트가 보내기 직전에 번호를 다시 매기는 설문 묶음이 있어서, 이 도구로는 정확히 보낼 수 없어. 사이트에서 직접 신청해 줘."})
    files = []
    for tag in re.findall(r"<input[^>]*name=['\"]fileCheck['\"][^>]*>", t):
        if not re.search(r"\bdisabled\b", tag):
            files.append(_attr(tag, "value") or "첨부파일")
    extras = []
    if 'id="resumeBtn"' in t:
        extras.append("이력서 첨부 (포트폴리오 > 이력서 메뉴에 등록한 글)")
    if 'id="selfResumeBtn"' in t:
        extras.append("자기소개서 첨부 (포트폴리오 > 자기소개서 메뉴에 등록한 글)")
    ai_notes = []
    for q in qlist:
        if _AI_RE.search(q["question"]):
            ai_notes.append(q["question"])
    return {
        "program_title": _line(title.group(1)) if title else "",
        "questions": qlist,
        "consents": consents,
        "required_files": files,
        "optional_portfolio_attachments": extras,
        "problems": problems,
        "ai_notices": ai_notes,
        "_elements": elements,
        "_form_start": form_start,
        # document.ready appends <input type="hidden" name="OWASP_CSRFTOKEN"> (this meta's value) to every form
        "_csrf": (re.search(r'<meta\s+name="OWASP_CSRFTOKEN"\s+content="([^"]*)"', t) or [None, ""])[1],
    }


def _public_questions(form: dict[str, Any]) -> list[dict[str, Any]]:
    return [{k: v for k, v in q.items() if k not in ("box", "answer_field")} for q in form["questions"]]


def _pick_option(q: dict[str, Any], value: Any) -> str:
    v = _s(value)
    opts = q.get("options") or []
    for o in opts:
        if v == o["id"]:
            return o["id"]
    nv = _norm(v)
    exact = [o for o in opts if _norm(o["label"]) == nv]
    if len(exact) == 1:
        return exact[0]["id"]
    toks = [o for o in opts if v and v.strip().lower() in re.split(r"[^\w]+", o["label"].lower())]
    if len(toks) == 1:
        return toks[0]["id"]
    part = [o for o in opts if nv and nv in _norm(o["label"])]
    if len(part) == 1:
        return part[0]["id"]
    raise security.InputValidationError(
        f"{q['index']}번 질문의 보기 '{v}'를 고르지 못했어. 보기: " + "; ".join(f"{o['id']}={o['label']}" for o in opts)
    )


def map_answers(form: dict[str, Any], answers: Any) -> tuple[dict[int, Any], list[str]]:
    """Caller's answers -> {question index: option id | [option ids] | text}. Keys may be the question
    index, its id (`dataSeq`), or the answers may be a list in question order."""
    qs = form["questions"]
    by_id = {q["id"]: q for q in qs if q["id"]}
    by_index = {q["index"]: q for q in qs}
    if answers is None:
        answers = {}
    if isinstance(answers, list):
        answers = {str(i): v for i, v in enumerate(answers)}
    if not isinstance(answers, dict):
        raise security.InputValidationError("answers는 {질문 index 또는 id: 답} 객체나 질문 순서대로의 목록으로 줘.")
    if len(answers) > 200:
        raise security.InputValidationError("answers가 너무 많아.")
    out: dict[int, Any] = {}
    problems: list[str] = []
    for key, val in answers.items():
        k = _s(key)
        q = by_id.get(k)
        if q is None and re.fullmatch(r"\d{1,3}", k) and int(k) in by_index:
            q = by_index[int(k)]
        if q is None:
            problems.append(f"'{k}'에 해당하는 질문이 없어.")
            continue
        if val is None or (isinstance(val, str) and not val.strip()) or (isinstance(val, list) and not val):
            continue
        typ = q["type"]
        if typ == "CODE":
            out[q["index"]] = _pick_option(q, val[0] if isinstance(val, list) else val)
        elif typ == "CHECK":
            vals = val if isinstance(val, list) else [val]
            ids = []
            for v in vals:
                oid = _pick_option(q, v)
                if oid not in ids:
                    ids.append(oid)
            out[q["index"]] = ids
        else:
            text = val if isinstance(val, str) else str(val)
            if len(text) > 20000:
                raise security.InputValidationError(f"{q['index']}번 답이 너무 길어.")
            text = text.replace("\r\n", "\n")
            if q.get("max_bytes") and _js_byte_len(text) > q["max_bytes"]:
                problems.append(f"{q['index']}번 답이 사이트 제한 {q['max_bytes']}바이트를 넘어 ({_js_byte_len(text)}바이트, 한글 1자=3바이트).")
            if q.get("max_length") and len(text) > q["max_length"]:
                problems.append(f"{q['index']}번 답이 {q['max_length']}자를 넘어.")
            out[q["index"]] = text
    return out, problems


def _select_default(el: dict[str, Any]) -> str:
    """What an untouched <select> submits: its selected option, else the first one."""
    opts = el.get("options") or []
    sel = next((o for o in opts if o.get("selected")), None) or (opts[0] if opts else None)
    return sel["value"] if sel else ""


def _el_value(el: dict[str, Any], value: Any = None) -> str:
    """A control's submitted value as jQuery's serialize writes it."""
    if value is None:
        value = _select_default(el) if el["tag"] == "select" else el["value"]
    v = str(value)
    if el["tag"] == "input" and el["type"] not in ("hidden", "checkbox", "radio"):
        v = _one_line(v)
    return _crlf(v)


def build_apply_body(form: dict[str, Any], mapped: dict[int, Any], *, csrf: str | None = None) -> tuple[list[tuple[str, str]], list[str], list[int]]:
    """Serialize the form the way the page would after the answers are entered (jQuery serialize, in DOM
    order; boxes a skip rule hides are disabled and left out; line breaks as CRLF; the OWASP_CSRFTOKEN
    field the page appends to the form on load comes last). Returns (pairs, missing, inactive)."""
    qs = {q["index"]: q for q in form["questions"]}
    box_to_q = {q["box"]: q for q in form["questions"] if q.get("box") is not None}
    # which boxes are disabled by skip rules
    disabled_boxes: set[int] = set()
    hidden_boxes: set[int] = set()
    for q in form["questions"]:
        targets = {o["shows_question_box"] for o in q.get("options") or [] if o.get("shows_question_box")}
        if not targets:
            continue
        chosen = mapped.get(q["index"])
        if chosen is None:
            hidden_boxes |= targets
            continue
        pick = next((o.get("shows_question_box") for o in q["options"] if o["id"] == chosen), None)
        for tb in targets:
            if tb != pick:
                disabled_boxes.add(tb)
    inactive = sorted(box_to_q[b]["index"] for b in (disabled_boxes | hidden_boxes) if b in box_to_q)
    missing = []
    for q in form["questions"]:
        if q["index"] in inactive:
            continue
        if q["required"] and q["index"] not in mapped:
            missing.append(f"{q['index']}번 ({q['type']}) {q['question'][:60]}")
    pairs: list[tuple[str, str]] = []
    for el in form["_elements"]:
        if el["disabled"] or (el["box"] is not None and el["box"] in disabled_boxes):
            continue
        m = re.fullmatch(r"inputTypeADList\[(\d+)\]\.(childVal6|childVal11|checkVal)", el["name"])
        if m and el["box"] is not None:
            qi = int(m.group(1))
            ans = mapped.get(qi)
            if el["type"] == "checkbox":
                if isinstance(ans, list) and el["value"] in ans:
                    pairs.append((el["name"], _el_value(el)))
            elif el["type"] == "radio":
                if ans == el["value"]:
                    pairs.append((el["name"], _el_value(el)))
            else:
                pairs.append((el["name"], _el_value(el, ans)))
            continue
        if el["type"] in ("checkbox", "radio"):
            if el["checked"]:
                pairs.append((el["name"], _el_value(el, el["value"] or "on")))
            continue
        if el["type"] in ("button", "submit", "file", "image", "reset"):
            continue
        pairs.append((el["name"], _el_value(el)))
    token = form.get("_csrf", "") if csrf is None else csrf
    if token and not any(el["name"] == "OWASP_CSRFTOKEN" for el in form["_elements"]):
        pairs.append(("OWASP_CSRFTOKEN", token))
    return pairs, missing, inactive


def _redact_pairs(pairs: list[tuple[str, str]], user_id: str) -> list[list[str]]:
    out = []
    for k, v in pairs:
        if k == "OWASP_CSRFTOKEN":
            v = "<CSRF 토큰: 신청서 화면이 폼에 붙여 둔 값 그대로>"
        elif k.endswith(".childCd") or k in ("stuid", "userId", "stuId") or (user_id and v == user_id):
            v = "<학번: 사이트가 넣어 준 값 그대로>"
        out.append([k, v])
    return out


def _norm_confirm(confirm: Any) -> list[str]:
    if confirm is None or confirm == "":
        return []
    if isinstance(confirm, str):
        confirm = [x for x in re.split(r"[,\s]+", confirm) if x]
    if not isinstance(confirm, (list, tuple, set)):
        raise security.InputValidationError("confirm은 확인한 항목 id 목록으로 줘.")
    out = []
    for x in confirm:
        s = _s(x)
        if not re.fullmatch(r"[A-Za-z0-9_\-]{1,40}", s):
            raise security.InputValidationError("confirm 항목 id 형식이 이상해.")
        out.append(s)
    return out


def _try_gate(c: Any, action: str) -> str:
    try:
        c.pass_gate(action)
        return ""
    except sso.SESSION_ERRORS:
        raise
    except Exception as e:  # the browser's NetFunnel library also lets the click through when the queue server fails
        return f"대기열(NetFunnel) {action} 확인에 실패했지만 계속했어: {security.sanitize_error_text(str(e))[:120]}"


def _load_apply(c: Any, key: str) -> tuple[dict[str, Any], dict[str, Any] | None, list[str]]:
    _, detail_html = _detail_html(c, key)
    detail = parse_program_detail(detail_html)
    state = parse_apply_state(detail_html)
    warnings: list[str] = []
    if state["state"] != "can_apply" or detail.get("external_form"):
        return detail, None, warnings
    w = _try_gate(c, "programaply")
    if w:
        warnings.append(w)
    params = state["_apply_params"]
    form_html = c.get(APPLY_FORM_PATH, params, referer=f"{ORIGIN}{DETAIL_PATH}")
    form = parse_apply_form(form_html)
    form["_apply_params"] = params
    return detail, form, warnings


_STATE_MESSAGES = {
    "login_required": "로그인 세션이 아니라서 신청 상태를 못 읽었어.",
    "not_eligible": "모집 대상이 아니래 (사이트: 모집대상이 아닙니다).",
    "not_in_apply_period": "지금은 신청 기간이 아니래.",
    "applied": "이미 신청한 프로그램이야. 취소는 \ue000extra_cancel\ue001.",
    "cancelled_no_reapply": NO_REAPPLY_NOTICE,
    "restricted": "이 프로그램의 신청 제한 대상자래.",
    "closed": "모집이 끝났어.",
    "unknown": "신청 버튼을 찾지 못했어 (모집 마감이거나 신청을 받지 않는 프로그램일 수 있어).",
}


def extra_apply_form(program_id: Any, *, client: Any = None) -> dict[str, Any]:
    """The program's own application form: every question with its type, options and limits, the
    consents the student must make themselves, and anything that blocks applying."""
    key, _ = _program_key(program_id)
    c = _personal_client(client)
    detail, form, warnings = _load_apply(c, key)
    out: dict[str, Any] = {"ok": True, "id": key, "title": detail.get("title", ""), "apply_period": detail.get("apply_period"),
                           "applied": detail.get("applied"), "capacity": detail.get("capacity"), "selection_method": detail.get("selection_method")}
    if form is None:
        st = detail["apply"].get("state")
        out.update(ok=False, status=st, message=_STATE_MESSAGES.get(st, "신청할 수 없는 상태야."))
        if detail.get("external_form"):
            out.update(status="external_form", message="이 프로그램은 별도 양식으로 신청받아. 상세 안내(content)를 확인해.")
        if detail["apply"].get("restriction"):
            out["restriction"] = detail["apply"]["restriction"]
        return out
    out.update({
        "status": "form",
        "questions": _public_questions(form),
        "consents": form["consents"],
        "required_files": form["required_files"],
        "optional_portfolio_attachments": form["optional_portfolio_attachments"],
        "problems": form["problems"],
        "ai_notices": form["ai_notices"] + [ln for ln in (detail.get("content") or "").splitlines() if _AI_RE.search(ln)][:5],
        "how_to_answer": (
            "answers는 {질문 index 또는 id: 답}. CODE는 보기 id나 보기 글, CHECK는 보기 id/글 목록, TEXT·MULTI는 글. "
            "학생 본인 정보(연락처 등)나 본인 생각을 묻는 질문은 학생에게 받은 답을 그대로 넣어. "
            "consents는 학생이 직접 읽고 동의하는 진술이라, 학생이 동의한 항목 id만 confirm으로 넘겨."
        ),
    })
    if warnings:
        out["warnings"] = warnings
    return out


def extra_apply(program_id: Any, *, answers: Any = None, confirm: Any = None, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Apply to a program. Preview (nothing sent) unless `execute=True`."""
    key, seq = _program_key(program_id)
    given = _norm_confirm(confirm)
    c = _personal_client(client)
    detail, form, warnings = _load_apply(c, key)
    result: dict[str, Any] = {"ok": True, "executed": False, "action": "apply", "id": key, "title": detail.get("title", ""),
                              "apply_period": detail.get("apply_period"), "applied": detail.get("applied"), "capacity": detail.get("capacity"),
                              "selection_method": detail.get("selection_method"), "request_verified": False, "request_note": SCREEN_NOTE}
    if form is None:
        st = detail["apply"].get("state")
        result.update(ok=False, status="not_ready", problems=[_STATE_MESSAGES.get(st, "신청할 수 없는 상태야.")])
        if detail.get("external_form"):
            result["problems"] = ["이 프로그램은 별도 양식으로 신청받아. 상세 안내를 확인해."]
        return result
    mapped, problems = map_answers(form, answers)
    pairs, missing, inactive = build_apply_body(form, mapped)
    problems += [p["message"] for p in form["problems"]]
    if form["required_files"]:
        problems.append("필수 첨부파일이 있는 프로그램이야 (" + ", ".join(form["required_files"]) + "). 파일 첨부는 이 도구가 아직 못 해서 사이트에서 직접 신청해야 해.")
    if missing:
        problems.append("필수 질문에 답이 없어: " + " / ".join(missing))
    need = [x for x in form["consents"] if x["required"]]
    lacking = [x["id"] for x in need if x["id"] not in given]
    unknown = [g for g in given if g not in {x["id"] for x in form["consents"]}]
    if unknown:
        problems.append("confirm에 이 양식에 없는 항목 id가 있어: " + ", ".join(unknown))
    ai_notices = form["ai_notices"] + [ln for ln in (detail.get("content") or "").splitlines() if _AI_RE.search(ln)][:5]
    result.update({
        "questions": _public_questions(form),
        "answers_mapped": {str(k): v for k, v in sorted(mapped.items())},
        "inactive_questions": inactive,
        "consents": form["consents"],
        "would_send": {"url": ORIGIN + APPLY_SAVE_PATH, "method": "POST", "form": _redact_pairs(pairs, getattr(c, "user_id", "")),
                       "shape_note": "신청서 화면(#survSaveBtn → NetFunnel programaplyfix → $form.serialize())과 같은 순서·값으로 만들었어. " + SCREEN_NOTE},
    })
    if ai_notices:
        result["ai_notices"] = ai_notices
    if detail.get("capacity") and detail.get("applied") is not None and detail["applied"] >= detail["capacity"]:
        warnings.append("신청 인원이 정원 이상이야. 선착순이면 '모집이 완료되어 추가 참여할 수 없습니다'(-9990)로 거절될 수 있어.")
    if form["optional_portfolio_attachments"]:
        warnings.append("이 양식엔 선택 첨부(" + ", ".join(form["optional_portfolio_attachments"]) + ")가 있어. 이 도구는 첨부 없이 보내.")
    if warnings:
        result["warnings"] = warnings
    if problems:
        result.update(ok=False, status="not_ready", problems=problems)
        return result
    if lacking:
        result.update(ok=False, status="needs_confirmation", missing_confirmations=lacking,
                      message="학생 본인이 동의해야 하는 항목이 남아서 보내지 않았어. consents 문구를 학생에게 보여 주고, 동의한 항목 id를 confirm으로 넘겨.")
        return result
    if not execute:
        result.update(status="preview", message="신청을 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 신청해.")
        return result
    w = _try_gate(c, "programaplyfix")
    if w:
        result.setdefault("warnings", []).append(w)
    form_url = f"{ORIGIN}{APPLY_FORM_PATH}" + ("?" + urllib.parse.urlencode(form["_apply_params"]) if form.get("_apply_params") else "")
    resp = c.post(APPLY_SAVE_PATH, pairs, want="json", referer=form_url)
    code = _s(resp.get("result") if isinstance(resp, dict) else "")
    result["executed"] = True
    result["site_result"] = code
    if code == "-9990":
        result.update(ok=False, status="full", message="모집이 완료되어 추가 참여할 수 없대 (사이트 -9990).")
        return result
    n = _int(code)
    if n is not None and n < 0:
        result.update(ok=False, status="refused", message="비교과 신청에 실패했대 (사이트 응답 " + code + "). 잠시 뒤 다시 해 보거나 사이트에서 확인해 줘.")
        return result
    result.update(status="applied", message="신청을 보냈어.")
    try:
        mine = parse_my_programs(c.get(MY_PROGRAMS_PATH))
        hit = [p for p in mine["programs"] if p.get("id") == key or (result["title"] and _norm(result["title"]) in _norm(p.get("title", "")))]
        result["verified_in_history"] = bool(hit)
        if hit:
            result["history_row"] = hit[0]
        else:
            result["message"] += " 다만 비교과 활동이력에서 바로 확인되지는 않았어. \ue000extra_my_programs\ue001로 다시 확인해 줘."
    except Exception:
        result["verified_in_history"] = None
    return result


# ---------------------------------------------------------------------------
# Cancel, scrap
# ---------------------------------------------------------------------------


def _cancel_from_list(c: Any, key: str, title: str) -> dict[str, Any] | None:
    seq = key[5:]
    for page in range(1, 6):
        html_text = c.get(MY_PROGRAMS_PATH, {"paginationInfo.currentPageNo": str(page)})
        _, rows = _table_rows(html_text)
        for cells, tr in rows:
            btn = re.search(r"<a\b[^>]*class=\"[^\"]*\bpgmCancelBtn\b[^\"]*\"[^>]*>", tr)
            if not btn:
                continue
            p = _data_params(btn.group(0))
            row_seq = _s(p.get("sddpbSeq") or p.get("childDataSeq") or p.get("pgmSeq"))
            row_title = _line(cells[0]) if cells else ""
            if row_seq == seq or (title and _norm(title) == _norm(row_title)):
                p = dict(p)
                # the list page's .pgmCancelBtn handler: params.stuid = '<id>'; params.userId = '<id>';
                for k in ("stuid", "userId"):
                    m = re.search(rf"params\.{k}\s*=\s*'([^']*)'", html_text) or re.search(rf'params\.{k}\s*=\s*"([^"]*)"', html_text)
                    if m:
                        p[k] = m.group(1)
                    elif getattr(c, "user_id", ""):
                        p[k] = c.user_id
                return p
        _, last = _pager(html_text)
        if page >= last:
            break
    return None


def extra_cancel(program_id: Any, *, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Cancel my application (수강취소). Preview unless `execute=True`. The site says a cancelled program
    cannot be applied to again."""
    key, _ = _program_key(program_id)
    c = _personal_client(client)
    _, detail_html = _detail_html(c, key)
    detail = parse_program_detail(detail_html)
    state = parse_apply_state(detail_html)
    result: dict[str, Any] = {"ok": True, "executed": False, "action": "cancel", "id": key, "title": detail.get("title", ""),
                              "warning": NO_REAPPLY_NOTICE, "verified": False, "request_verified": False, "request_note": SCREEN_NOTE}
    params = state.get("_cancel_params")
    source = "detail"
    if not params:
        params = _cancel_from_list(c, key, detail.get("title", ""))
        source = "history"
    if not params:
        st = state.get("state")
        msg = "취소할 신청을 찾지 못했어." if st != "cancelled_no_reapply" else "이미 취소한 프로그램이야. " + NO_REAPPLY_NOTICE
        result.update(ok=False, status="not_ready", problems=[msg])
        return result
    body = [(k, _jq(v)) for k, v in params.items()]  # $.ajax data: the button's data-params object as-is
    referer = f"{ORIGIN}{DETAIL_PATH}" if source == "detail" else f"{ORIGIN}{MY_PROGRAMS_PATH}"
    result["would_send"] = {"url": ORIGIN + APPLY_SAVE_PATH, "method": "POST", "form": _redact_pairs(body, getattr(c, "user_id", "")),
                            "from": source, "shape_note": "요청 모양은 " + ("상세 화면" if source == "detail" else "비교과 활동이력 화면") + "의 .pgmCancelBtn 스크립트와 같아. " + SCREEN_NOTE}
    if not execute:
        result.update(status="preview", message="취소를 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. 취소하면 다시 신청할 수 없어. \ue000execute=true\ue001로 부르면 실제로 취소해.")
        return result
    resp = c.post(APPLY_SAVE_PATH, body, want="json", referer=referer)
    result["executed"] = True
    result["site_result"] = _s(resp.get("result") if isinstance(resp, dict) else "")
    after = parse_apply_state(_detail_html(c, key)[1])
    result["state_after"] = after.get("state")
    if after.get("state") in ("cancelled_no_reapply", "can_apply", "not_in_apply_period", "unknown") and after.get("state") != "applied":
        result.update(status="cancelled", verified=True, message="취소했어. " + NO_REAPPLY_NOTICE)
    else:
        result.update(ok=False, status="unclear", message="취소 요청은 보냈지만 상세 화면에서 아직 신청 상태로 보여. \ue000extra_my_programs\ue001로 확인해 줘.")
    return result


def extra_scrap(program_id: Any, *, on: bool = True, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Save (스크랩, 관심 프로그램) or unsave a program. Preview unless `execute=True`."""
    key, seq = _program_key(program_id)
    c = _personal_client(client)
    _, detail_html = _detail_html(c, key)
    title = parse_program_detail(detail_html).get("title", "")
    tag = re.search(r'<label class="scrap">\s*(<input[^>]*>)', detail_html)
    result: dict[str, Any] = {"ok": True, "executed": False, "action": "scrap" if on else "unscrap", "id": key, "title": title,
                              "request_verified": False, "request_note": SCREEN_NOTE}
    if not tag:
        result.update(ok=False, status="not_ready", problems=["이 프로그램 화면에 스크랩 버튼이 없어."])
        return result
    p = _data_params(tag.group(1))
    if not _jq(p.get("pgmSeq")):
        result.update(ok=False, status="not_ready", problems=["스크랩 버튼의 프로그램 정보를 읽지 못했어."])
        return result
    now_on = bool(re.search(r"\bchecked\b", tag.group(1)))
    result["scrapped_now"] = now_on
    if now_on == bool(on):
        result.update(status="no_change", message="이미 " + ("스크랩돼" if on else "스크랩이 해제돼") + " 있어. 보낼 게 없어.")
        return result
    # scrpChk(obj): {pgmSeq, dataSeq: smsSeq, scrpDivCd: pgmType, stuid: <the student's id written into the page's script>, chkVal}
    sm = re.search(r"function\s+scrpChk\b.*?[\"']stuid[\"']\s*:\s*[\"']([^\"']*)[\"']", detail_html, re.S)
    stuid = sm.group(1) if sm else (_jq(p.get("userId")) or getattr(c, "user_id", "") or "")
    body = {"pgmSeq": _jq(p.get("pgmSeq")), "dataSeq": _jq(p.get("smsSeq")), "scrpDivCd": _jq(p.get("pgmType")), "stuid": stuid, "chkVal": "Y" if on else "N"}
    result["would_send"] = {"url": ORIGIN + SCRAP_PATH, "method": "POST", "form": _redact_pairs(list(body.items()), getattr(c, "user_id", "")),
                            "shape_note": "요청 모양은 상세 화면의 scrpChk 스크립트와 같아. " + SCREEN_NOTE}
    if not execute:
        result.update(status="preview", message="아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 " + ("스크랩해." if on else "스크랩을 해제해."))
        return result
    resp = c.post(SCRAP_PATH, list(body.items()), want="json", referer=f"{ORIGIN}{DETAIL_PATH}")
    n = _int(resp.get("result") if isinstance(resp, dict) else None)
    result["executed"] = True
    if n is not None and n > 0:
        result.update(status="done", message="스크랩했어." if on else "스크랩을 해제했어.")
    else:
        result.update(ok=False, status="refused", message="사이트가 거절했어 (로그인 후 이용해주세요).")
    return result


# ---------------------------------------------------------------------------
# Counselling (학습상담 / 글쓰기상담) calendars, booking, cancel
# ---------------------------------------------------------------------------

_SLOT_CLASSES = {
    "nowBtn": ("available", True), "toDayAl": ("too_soon", False), "cancelWeek": ("beyond_two_weeks", False),
    "cancelTaget": ("not_eligible", False), "nowBtnView": ("mine", False),
}


def _counsel_kind(kind: str) -> tuple[str, str]:
    k = _s(kind).lower()
    aliases = {"learning": "learning", "학습": "learning", "학습상담": "learning", "writing": "writing", "글쓰기": "writing", "글쓰기상담": "writing"}
    if k not in aliases:
        raise security.InputValidationError("kind는 learning(학습상담) 또는 writing(글쓰기상담)이야.")
    return COUNSEL_KINDS[aliases[k]]


def _slot_id(date: str, data_seq: str) -> str:
    import hashlib

    return date.replace("-", "") + "-" + hashlib.sha256(data_seq.encode("utf-8")).hexdigest()[:10]


def parse_counsel_week(html_text: str, base_date: dt.date) -> dict[str, Any]:
    t = html_text or ""
    subtypes = []
    sel = re.search(r"<select name='counslFgSh'[^>]*>(.*?)</select>", t, re.S)
    for v, attrs, lab in re.findall(r"<option value='([^']*)'([^>]*)>(.*?)</option>", sel.group(1) if sel else "", re.S):
        subtypes.append({"code": v, "name": _line(lab), "selected": "selected" in attrs})
    tbl = re.search(r'<table class="week_tbl">(.*?)</table>', t, re.S)
    tb = tbl.group(1) if tbl else ""
    head = re.search(r"<thead>(.*?)</thead>", tb, re.S)
    dates: list[str] = []
    for md in re.findall(r"<th\s*>\s*<p>(\d{1,2}\.\d{1,2})<", head.group(1) if head else ""):
        mo, dd = (int(x) for x in md.split("."))
        year = base_date.year
        if mo < base_date.month - 6:
            year += 1
        elif mo > base_date.month + 6:
            year -= 1
        dates.append(f"{year}-{mo:02d}-{dd:02d}")
    slots = []
    body = re.search(r"<tbody>(.*?)</tbody>", tb, re.S)
    for tr in re.findall(r"<tr>(.*?)</tr>", body.group(1) if body else "", re.S):
        tm = re.search(r'<span class="time">(.*?)</span>', tr)
        tds = re.findall(r"<td\b[^>]*>(.*?)</td>", tr, re.S)
        for col, td in enumerate(tds):
            for a_tag, inner in re.findall(r"(<a\b[^>]*class=\"cou_label[^\"]*\"[^>]*>)(.*?)</a>", td, re.S):
                cls = _attr(a_tag, "class")
                status, bookable = "booked_or_closed", False
                for k2, (st, bk) in _SLOT_CLASSES.items():
                    if re.search(rf"\b{k2}\b", cls):
                        status, bookable = st, bk
                        break
                label = {"col01": "예약가능", "col02": "예약대기", "col03": "예약완료", "col04": "상담완료", "col05": "상담취소"}
                lab = next((v for k2, v in label.items() if re.search(rf"\b{k2}\b", cls)), "")
                p = _data_params(a_tag)
                icon = re.search(r'<span class="cou_icon_w">(.*?)</span>\s*(?:<div|$)', inner, re.S)
                txt = _text(icon.group(1) if icon else inner).splitlines()
                times = [x for x in txt if re.fullmatch(r"\d{1,2}:\d{2}(\s*~\s*\d{1,2}:\d{2})?", x)]
                names = [x for x in txt if x not in times and x not in ("예약가능", "예약대기", "예약완료", "상담완료", "상담취소")]
                date = dates[col] if col < len(dates) else ""
                slot = {
                    "date": date, "time": times[0] if times else (_line(tm.group(1)) if tm else ""),
                    "counsellor": names[0] if names else "", "status": status, "label": lab, "bookable": bookable,
                }
                if p.get("tagetChkMsg"):
                    slot["who_can_book"] = _s(p.get("tagetChkMsg"))
                if p.get("dataSeq"):
                    slot["slot"] = _slot_id(date, _s(p.get("dataSeq")))
                    slot["_data_seq"] = _s(p.get("dataSeq"))
                    slot["_empid"] = _s(p.get("empid"))
                    slot["_params"] = p  # the cell's data-params, as nowBtnFn reads them
                slots.append(slot)
    notes = [_line(x) for x in re.findall(r'<p class="warn">(.*?)</p>', t, re.S)]
    knd = re.search(r'<input[^>]*\bid="cuslKndCd"[^>]*>', t)
    dept = re.search(r"<select name='counslDeptFgSh'[^>]*>(.*?)</select>", t, re.S)
    dept_val = ""
    if dept:
        opts = re.findall(r"<option value='([^']*)'([^>]*)>", dept.group(1))
        sel = next((v for v, a in opts if re.search(r"\bselected\b", a)), None)
        dept_val = sel if sel is not None else (opts[0][0] if opts else "")
    return {"dates": dates, "subtypes": subtypes, "slots": slots, "notes": notes,
            "_cusl_knd_cd": _attr(knd.group(0), "value") if knd else None, "_dept": dept_val}


def _counsel_week(c: Any, code: str, date: str, subtype: str = "") -> tuple[dict[str, Any], dt.date]:
    base = _now().date()
    if date:
        base = dt.date.fromisoformat(_dotted(date, "date").replace(".", "-"))
    params = {"searchDate": base.strftime("%Y.%m.%d"), "type": "week", "cuslKndCd": "", "counslDeptFgShOld": code, "counslDeptFgSh": code, "empid": "", "searchValueSh": ""}
    if subtype:
        if not re.fullmatch(r"[A-Za-z0-9]{4,20}", subtype):
            raise security.InputValidationError("subtype은 상담 종류 코드(예: U170400018)로 줘.")
        params["counslFgSh"] = subtype
    html_text = c.get(f"/ptfol/cusl/cldr/{code}/snu/index.do", params)
    return parse_counsel_week(html_text, base), base


def extra_counsel_slots(kind: str = "learning", *, date: str = "", subtype: str = "", only_bookable: bool = False, client: Any = None) -> dict[str, Any]:
    """Counsellor slots of the week containing `date` (학습상담 or 글쓰기상담)."""
    code, name = _counsel_kind(kind)
    c = _personal_client(client)
    wk, base = _counsel_week(c, code, date, subtype)
    slots = [{k: v for k, v in s.items() if not k.startswith("_")} for s in wk["slots"] if s["bookable"] or not only_bookable]
    return {
        "ok": True, "kind": name, "week_of": base.isoformat(), "dates": wk["dates"], "subtypes": wk["subtypes"],
        "count": len(slots), "slots": slots, "notes": wk["notes"] + ["status too_soon(당일), beyond_two_weeks(2주 넘게 남음), not_eligible(대상 아님)은 예약이 안 돼 (사이트 규칙)."],
        "next": "예약은 \ue000extra_counsel_book\ue001으로 해 (kind, slot=..., answers=..., 기본 미리 보기). 다른 주는 date를 바꿔서 불러.",
    }


def parse_counsel_dialog(html_text: str) -> dict[str, Any]:
    t = re.sub(r"<!--.*?-->", "", html_text or "", flags=re.S)
    fm = re.search(r'<form\b[^>]*id="clMngtForm"[^>]*>(.*?)</form>', t, re.S)
    if not fm:
        raise SiteError("상담 신청 창을 읽지 못했어.")
    form_html = fm.group(1)
    els = _form_elements(form_html)
    for el in els:
        el["box"] = None
    fields = []
    for el in els:
        if el["tag"] == "textarea" or (el["tag"] == "input" and el["type"] == "text"):
            opts = _class_opts(el["raw"])
            fields.append({"name": el["name"], "title": _attr(el["raw"], "title"), "placeholder": _attr(el["raw"], "placeholder"),
                           "required": bool(opts.get("required")), "max_length": opts.get("maxlength")})
    consents = []
    for el in els:
        if el["type"] == "checkbox":
            after = form_html[el["pos"]:el["pos"] + 500]
            lab = re.search(r'<span class="txt">(.*?)</span>', after, re.S)
            consents.append({"id": el["name"], "statement": _line(lab.group(1)) if lab else _attr(el["raw"], "title"),
                             "required": bool(_class_opts(el["raw"]).get("required"))})
    notice = ""
    for th, td in re.findall(r"<th>(.*?)</th>\s*<td[^>]*>(.*?)</td>", form_html, re.S):
        if "공지" in _line(th) or "유의" in _line(th):
            notice = _text(td)[:4000]
    when = re.search(r"<th>상담일자</th>\s*<td>(.*?)</td>.*?상담시간</b>\s*</th>\s*<td>(.*?)</td>", form_html, re.S)
    counsellor = re.search(r"<b>상담자</b>\s*</th>\s*<td>(.*?)<input", form_html, re.S)
    return {"fields": fields, "consents": consents, "notice": notice, "elements": els,
            "date": _date(_line(when.group(1))) if when else "", "time": _line(when.group(2)) if when else "",
            "counsellor": _line(counsellor.group(1)) if counsellor else "", "has_file_widget": "'ime' : 'file'" in form_html}


def extra_counsel_book(
    kind: str,
    slot: str,
    *,
    answers: Any = None,
    confirm: Any = None,
    subtype: str = "",
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Book a counselling slot. `answers` = {field name: text} for the dialog's text fields (for 학습상담:
    counslDmndCtnt 상담신청사유, counslAplyResn 지도받고싶은사항). The dialog's notice checkbox is a statement
    the student makes: pass its id in `confirm`. Preview unless `execute=True`."""
    code, name = _counsel_kind(kind)
    sid = _s(slot)
    if not re.fullmatch(r"\d{8}-[0-9a-f]{10}", sid):
        raise security.InputValidationError("slot은 \ue000extra_counsel_slots\ue001가 준 값(예: 20261217-0a1b2c3d4e)으로 줘.")
    given = _norm_confirm(confirm)
    c = _personal_client(client)
    day = f"{sid[:4]}-{sid[4:6]}-{sid[6:8]}"
    wk, _ = _counsel_week(c, code, day, subtype)
    hit = next((s for s in wk["slots"] if s.get("slot") == sid), None)
    result: dict[str, Any] = {"ok": True, "executed": False, "action": "counsel_book", "kind": name, "slot": sid}
    if hit is None:
        result.update(ok=False, status="not_ready", problems=["그 시간 칸을 찾지 못했어. \ue000extra_counsel_slots\ue001로 다시 확인해 줘."])
        return result
    result.update(date=hit["date"], time=hit["time"], counsellor=hit["counsellor"])
    if not hit["bookable"]:
        result.update(ok=False, status="not_ready", problems=[{"too_soon": "당일(사이트 기준 임박한 날) 상담은 신청할 수 없어.", "beyond_two_weeks": "2주 이내 상담만 예약할 수 있어.",
                                                                "not_eligible": hit.get("who_can_book") or "신청 대상이 아니래.", "mine": "이미 내가 예약한 칸이야."}.get(hit["status"], "예약할 수 없는 칸이야 (" + (hit["label"] or hit["status"]) + ").")])
        return result
    sp = hit.get("_params") or {"dataSeq": hit["_data_seq"], "empid": hit["_empid"]}
    page_url = f"{ORIGIN}/ptfol/cusl/cldr/{code}/snu/index.do"
    # nowBtnFn(obj): $.ajax("./dialog/nowIndex.do") with the site's ajaxSetup (POST, urlencoded)
    open_body = [
        ("cuslKndCd", _jq(sp.get("cuslKndCd")) or _jq(wk.get("_cusl_knd_cd"))),
        ("dataSeq", _jq(sp.get("dataSeq"))),
        ("offCusl", _jq(sp.get("offCusl"))),
        ("empid", _jq(sp.get("empid"))),
        ("cuslTyCd", _jq(sp.get("cuslTyCd"))),
        ("viewType", "false"),
    ]
    dialog_html = c.post(f"/ptfol/cusl/cldr/{code}/snu/dialog/nowIndex.do", open_body, want="html", referer=page_url)
    dlg = parse_counsel_dialog(dialog_html)
    result["request_verified"] = False
    result["request_note"] = SCREEN_NOTE
    result["fields"] = dlg["fields"]
    result["consents"] = [{"id": x["id"], "statement": x["statement"], "required": x["required"]} for x in dlg["consents"]]
    if dlg["notice"]:
        result["notice"] = dlg["notice"]
    ans = answers or {}
    if not isinstance(ans, dict):
        raise security.InputValidationError("answers는 {필드 이름: 글} 객체로 줘.")
    field_names = {f["name"] for f in dlg["fields"]}
    problems = [f"'{k}'는 이 상담 신청 창에 없는 칸이야. 칸: {', '.join(sorted(field_names))}" for k in ans if k not in field_names]
    values: dict[str, str] = {}
    for f in dlg["fields"]:
        v = ans.get(f["name"])
        v = "" if v is None else str(v).replace("\r\n", "\n")
        if f["required"] and not v.strip():
            problems.append(f"{f['name']} ({f['title'] or f['placeholder']}) 칸을 채워야 해.")
        if f.get("max_length") and len(v) > f["max_length"]:
            problems.append(f"{f['name']} 칸은 {f['max_length']}자 이내야.")
        values[f["name"]] = v
    lacking = [x["id"] for x in dlg["consents"] if x["required"] and x["id"] not in given]
    if not any(el["name"].endswith("stuid") for el in dlg["elements"]):
        problems.append("상담 신청 창에 학생 칸(stuid)이 없어 (사이트: [학생] 항목을 등록해주세요).")
    # global.confirm($form, url): $form.serialize() of clMngtForm (the dialog comes after document.ready,
    # so it carries no OWASP_CSRFTOKEN field; the CSRF header still goes with the ajax call)
    pairs = []
    for el in dlg["elements"]:
        if el["disabled"]:
            continue
        if el["name"] in values:
            pairs.append((el["name"], _el_value(el, values[el["name"]])))
        elif el["type"] in ("checkbox", "radio"):
            if el["name"] in given or el["checked"]:
                pairs.append((el["name"], _el_value(el, el["value"] or "on")))
        elif el["type"] not in ("button", "submit", "file", "image", "reset"):
            pairs.append((el["name"], _el_value(el)))
    if _jq(sp.get("offCusl")) == "Y":
        url = "/ptfol/cusl/cldr/dialog/offProc.do"
    else:
        dept = wk.get("_dept") or code
        url = "/ptfol/cusl/cldr/dialog/nowProc.do" if dept == "SY00000001" else f"/ptfol/cusl/cldr/{dept}/snu/dialog/nowProc.do"
    shown = []
    for k, v in pairs:
        if k in ("stuid", "counslOrgnPersNo", "empid"):
            v = "<사이트가 넣어 준 값 그대로>"
        shown.append([k, v])
    result["would_send"] = {"url": ORIGIN + url, "method": "POST", "form": shown,
                            "opened_with": {"url": f"{ORIGIN}/ptfol/cusl/cldr/{code}/snu/dialog/nowIndex.do", "method": "POST",
                                            "form": [[k, v if k not in ("empid", "dataSeq") else "<달력 칸에 사이트가 넣어 둔 값 그대로>"] for k, v in open_body]},
                            "shape_note": "요청 모양은 상담 달력 화면의 nowBtnFn → global.confirm($form.serialize()) 스크립트와 같아. " + SCREEN_NOTE}
    if dlg["has_file_widget"]:
        result["warnings"] = ["신청 창에 선택 첨부파일 칸이 있어. 이 도구는 첨부 없이 보내."]
    if problems:
        result.update(ok=False, status="not_ready", problems=problems)
        return result
    if lacking:
        result.update(ok=False, status="needs_confirmation", missing_confirmations=lacking,
                      message="학생 본인이 확인해야 하는 항목이 있어. notice와 문구를 학생에게 보여 주고, 확인한 항목 id를 confirm으로 넘겨.")
        return result
    if not execute:
        result.update(status="preview", message="상담 예약을 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 예약해.")
        return result
    resp = c.post(url, pairs, want="json", referer=page_url)
    raw = _s(resp.get("result") if isinstance(resp, dict) else "")
    n = _int(raw)
    result["executed"] = True
    result["site_result"] = raw
    if "초 후에 다시 시도" in raw or "너무 깁니다" in raw or "빈값을 넣을 수 없" in raw:
        result.update(ok=False, status="refused", message=raw[:200])
    elif n == -99:
        result.update(ok=False, status="taken", message="해당 시간대에 이미 예약이 되어 있대.")
    elif (n is not None and n > 0) or (n is None and len(raw) > 8):
        result.update(status="booked", message="상담을 예약했어.")
    else:
        result.update(ok=False, status="refused", message="사이트가 요청을 처리하지 못했대.")
    return result


def extra_counsel_cancel(booking_id: str, *, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Cancel a counselling booking listed by `extra_my_list(kind="counselling")` (`booking_id`).
    Site rule: a confirmed booking can be cancelled only until the day before."""
    bid = _s(booking_id)
    if not re.fullmatch(r"\w{1,40}", bid):
        raise security.InputValidationError("booking_id는 상담참여이력의 booking_id로 줘.")
    c = _personal_client(client)
    spec = MY_LISTS["counselling"]
    found = None
    row_rec: dict[str, Any] = {}
    for page in range(1, 6):
        html_text = c.get(spec["path"], {"currentPageNo": str(page), **spec["extra"]})
        headers, rows = _table_rows(html_text)
        for cells, tr in rows:
            m = re.search(r"fnCancel\s*\(([^)]*)\)", tr)
            if not m:
                continue
            args = _js_args(html_lib.unescape(m.group(1)))
            if args and args[0][0] == bid:
                found = args
                row_rec = {h: _line(cells[i]) for i, h in enumerate(headers) if i < len(cells) and h and h not in _PERSONAL_COLUMNS and h not in ("취소", "상담피드백")}
                break
        if found or page >= _pager(html_text)[1]:
            break
    result: dict[str, Any] = {"ok": True, "executed": False, "action": "counsel_cancel", "booking_id": bid,
                              "rule": "예약완료 상태는 당일 취소가 안 되고, 상담일 하루 전까지만 취소할 수 있어 (사이트 안내).",
                              "request_verified": False, "request_note": SCREEN_NOTE}
    if not found:
        result.update(ok=False, status="not_ready", problems=["취소 버튼이 있는 그 예약을 찾지 못했어. \ue000extra_my_list kind=counselling\ue001으로 확인해 줘."])
        return result
    result["booking"] = row_rec
    # fnCancel(dataSeq, grp, parentSeq, type, counslDeptFg) on the 상담참여이력 page
    (data_seq, _), (grp, grp_bare), (parent, _), (typ, _), (dept, _) = (list(found) + [("", True)] * 5)[:5]
    if typ == "psgy":
        url, body = "/ptfol/cusl/unit/stu/psgyDelete.do", {"sclmgSeq": parent, "cuslGrpCd": grp, "dataSeq": data_seq}
    elif typ == "snu":
        if not re.fullmatch(r"[A-Za-z0-9]{4,20}", dept):
            result.update(ok=False, status="not_ready", problems=["상담 부서 코드를 읽지 못했어."])
            return result
        url, body = f"/ptfol/cusl/cldr/{dept}/snu/dialog/nowProc.do", {"sclmgSeq": parent, "cuslGrpCd": grp, "dataSeq": data_seq, "counslAplyStFg": "U171100003"}
    else:
        url = "/ptfol/cusl/unit/stu/proc.do"
        body = {"sclmgSeq": parent, "cuslGrpCd": grp, "dataSeq": data_seq, "cuslStaCd": "0001", "stuid": "0"}
        if _js_loose_eq(grp, grp_bare, "0001"):
            body.update(aplyFileSeq="0", aplyCont="stuResvCncl", title="stuResvCncl")
    result["would_send"] = {"url": ORIGIN + url, "method": "POST", "form": [[k, v] for k, v in body.items()],
                            "shape_note": "요청 모양은 상담참여이력 화면의 fnCancel 스크립트와 같아. " + SCREEN_NOTE}
    if not execute:
        result.update(status="preview", message="상담 취소를 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 취소해.")
        return result
    resp = c.post(url, list(body.items()), want="json", referer=f"{ORIGIN}{spec['path']}")
    raw = _s(resp.get("result") if isinstance(resp, dict) else "")
    n = _int(raw)
    result["executed"] = True
    result["site_result"] = raw
    if (n is not None and n > 0) or (n is None and len(raw) > 10):
        result.update(status="cancelled", message="상담 예약을 취소했어.")
    else:
        result.update(ok=False, status="refused", message="사이트가 취소를 처리하지 못했대 (당일이거나 이미 지난 예약일 수 있어).")
    return result
