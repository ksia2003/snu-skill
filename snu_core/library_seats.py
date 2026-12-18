"""
Library reading-room seats and study rooms (`snu_core.library_seats`).

Two sources:
- Public: the library's facility directory (`lib.snu.ac.kr/using/facility/`), every reading room,
  group study room, carrel and lounge of every SNU library with hours, rules and how it is booked.
  No login; `library_spaces` is `access_tier="public"`.
- Personal: the seat/room booking site of the Central Library (관정관·본관), `k-rsv.snu.ac.kr`
  (WiseNeosco). Every call there needs the student's own session, so reads are
  `access_tier="personal-read"` and acts (book, cancel, return, extend, move) are `access_tier="full"`
  with a preview by default; nothing is sent unless `execute=True`.

Session: the saved SNU SSO cookies open the booking site in a headless browser once
(`SSOweb.jsp` -> `SSOService.do` -> nsso -> `/pc/booking/floorList`); only the `k-rsv.snu.ac.kr`
cookies are kept, in a `0600` file outside the repo tied to the SSO session they came from.

Output is a whitelist: the site's booking answers also carry the student's name, student number,
phone and e-mail; none of these is copied into results. The phone and e-mail the site prefills on the
study-room form are sent back to the site as-is when booking, never printed.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import http.client
import html as html_lib
import itertools
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import auth, clock, mysnu, paths, security

KST = clock.KST

ORIGIN = "https://k-rsv.snu.ac.kr"
BASE = "/NEW_SNU_BOOKING"
ENTRY_URL = f"{ORIGIN}{BASE}/SSOweb.jsp?floor=12"
BOOKING_SITE = f"{ORIGIN}{BASE}/LibLogin1.jsp"
FACILITY_URL = "https://lib.snu.ac.kr/using/facility/"
_SESSION_HOST = "k-rsv.snu.ac.kr"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

RELOGIN_MESSAGE = (
    "서울대 통합 로그인(SSO) 세션이 없거나 만료돼서 도서관 좌석 예약 사이트를 열지 못했어. "
    "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003)으로 다시 로그인한 다음 `snu auth save`로 저장해 줘."
)

# libno -> (name, floor codes). Floor code = libno*10 + floor number (관정관 12 = 2층, 본관 27 = 1층).
LIBRARIES: dict[int, dict[str, Any]] = {
    1: {"name": "관정관", "floors": (11, 12, 13, 14, 16, 17, 18)},
    2: {"name": "본관", "floors": (21, 22, 26, 27)},
}
# Room numbers the site books as rooms (one room for a group, by time slots) rather than seats.
ROOM_TYPE_ROOMS = frozenset({121, 141, 162, 164, 165, 166, 272})
CARREL_ROOMS = frozenset({174, 184})
REMODELING_SECTORS = frozenset({27101, 26101, 26102})
PURPOSES = ("강의", "과제", "동아리활동", "연구", "취업", "기타")

SEAT_OPEN, SEAT_CLOSE = "0700", "2300"  # reading-room slider range on the site
SEAT_MIN_MIN, SEAT_MAX_MIN = 60, 360
ROOM_MIN_MIN, ROOM_MAX_MIN = 30, 180
EXTEND_MAX_MIN = 360

STATUS_NAMES = {1: "승인대기", 2: "예약완료", 3: "사용중", 4: "이용완료", 5: "취소", 6: "만료", 7: "예약취소"}


class SessionExpired(Exception):
    """The booking site answered HTTP 999 or sent a login page instead of the expected page/JSON."""


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------


def _is_session_cookie(c: dict[str, Any]) -> bool:
    host = str(c.get("domain") or "").strip().lstrip(".").lower()
    return host == _SESSION_HOST


def _wait_for_site(browser: Any, *, ticks: int = 25) -> str:
    wait_fn = getattr(browser, "wait", time.sleep)
    nsso_ticks = 0
    for _ in range(ticks):
        cur = browser.get_url() or ""
        p = urllib.parse.urlparse(cur)
        host = (p.hostname or "").lower()
        path = p.path or ""
        if host == "nsso.snu.ac.kr" or host.endswith(".nsso.snu.ac.kr"):
            nsso_ticks += 1
            if auth._is_interactive_nsso_login_page(browser, cur, nsso_ticks=nsso_ticks):
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            wait_fn(1.0)
            continue
        nsso_ticks = 0
        if p.scheme.lower() == "https" and host == _SESSION_HOST and path.startswith((f"{BASE}/pc/", f"{BASE}/mobile/")) and "login" not in path.lower():
            return cur
        wait_fn(1.0)
    raise auth.AuthRequiredError(
        "도서관 좌석 예약 사이트까지 들어가지 못했어. 로그인이 풀렸을 수 있으니 "
        "`snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003) 후 `snu auth save`로 다시 저장해 줘."
    )


_ENTRY_LOGIN_RE = re.compile(r"""let\s+isLogin\s*=\s*["'](true|false)["']""")


def _establish_cookies_http() -> list[dict[str, Any]] | None:
    """Open the booking site's session over plain HTTP; None means "use the browser path".

    With the saved SSO cookies the entry page already knows the student, so `./pc/login/loginSSO`
    opens the session in about two seconds, never touching the page's plain-http:// relay form
    (which Chrome refuses) that a signed-out entry submits. Only the SSO cookies go out, only to
    this site.
    """
    st = paths.read_private_json(paths.browser_state_file()) or {}
    raw = st.get("cookies") if isinstance(st, dict) else None
    sso = [
        c for c in (raw if isinstance(raw, list) else [])
        if isinstance(c, dict) and str(c.get("domain") or "").lower().lstrip(".") in ("snu.ac.kr", "nsso.snu.ac.kr")
    ]
    if not sso:
        return None
    jar = auth._cookie_jar_from_cookies(sso)
    opener = security.build_safe_opener(
        urllib.request.HTTPCookieProcessor(jar), require_https=True, allowed_hosts={_SESSION_HOST}
    )
    headers = {"User-Agent": "Mozilla/5.0 (snu-skill)"}

    def get(url: str, referer: str = "") -> tuple[str, str]:
        req = urllib.request.Request(url, headers={**headers, **({"Referer": referer} if referer else {})})
        with opener.open(req, timeout=25) as resp:
            return resp.geturl() or url, resp.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")

    try:
        cur, text = get(ENTRY_URL)
        m = _ENTRY_LOGIN_RE.search(text)
        if not m:
            return None  # the entry page changed: let the browser path try
        if m.group(1) != "true":
            raise auth.AuthRequiredError(RELOGIN_MESSAGE)
        cur, _ = get(urllib.parse.urljoin(cur, "./pc/login/loginSSO?floor=12"), cur)
        cur, _ = get(f"{ORIGIN}{BASE}/pc/booking/floorList", cur)
    except security.SecurityPolicyError:
        return None  # a hop off the site was refused before it was sent
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
        return None
    p = urllib.parse.urlparse(cur)
    if (p.hostname or "").lower() != _SESSION_HOST or not (p.path or "").startswith(f"{BASE}/pc/") or "login" in (p.path or "").lower():
        return None
    cookies = [
        {"domain": c.domain, "name": c.name, "value": c.value or "", "path": c.path or "/",
         "secure": bool(c.secure), "expires": c.expires if c.expires else -1}
        for c in jar
        if (c.domain or "").lower().lstrip(".") == _SESSION_HOST
    ]
    return cookies if any(c["name"] == "JSESSIONID" for c in cookies) else None


def _establish_cookies() -> list[dict[str, Any]]:
    fast = _establish_cookies_http()
    if fast:
        return fast
    return _establish_cookies_browser()


def _establish_cookies_browser() -> list[dict[str, Any]]:
    from .adapters.browser import get_browser_adapter

    state_fp = paths.browser_state_file()
    if not state_fp.exists():
        raise auth.AuthRequiredError("저장된 서울대 로그인 정보가 없어. `snu auth login --mobile`(휴대폰 승인\ue002, 도구 \ue000auth_mobile_login\ue001 → \ue000auth_save\ue001\ue003)으로 로그인하고 `snu auth save`로 저장해 줘.")
    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        try:
            if not browser.load_state(state_fp):
                raise auth.AuthRequiredError(RELOGIN_MESSAGE)
            browser.open_url(ENTRY_URL, wait_sec=3.0)
            _wait_for_site(browser)
            captured = auth.capture_browser_cookies(browser, label="krsv", site_name="좌석 예약 사이트")
        finally:
            browser.close()
    cookies = [c for c in captured if _is_session_cookie(c)]
    if not any(str(c.get("name")) == "JSESSIONID" for c in cookies):
        raise auth.AuthRequiredError(RELOGIN_MESSAGE)
    return cookies


def _build_opener(cookies: list[dict[str, Any]]) -> urllib.request.OpenerDirector:
    return auth.build_cookie_opener_from_cookies(cookies, require_https=True)


class KrsvClient:
    """Calls the booking site, reopening the session once through SSO when it has ended."""

    def __init__(
        self,
        *,
        establish: Callable[[], list[dict[str, Any]]] | None = None,
        opener_factory: Callable[[list[dict[str, Any]]], Any] | None = None,
    ) -> None:
        self._establish = establish or _establish_cookies
        self._opener_factory = opener_factory or _build_opener
        self._opener: Any = None
        # Reads run in parallel: one thread opens (or reopens) the site session while the others wait
        # for it, and a failed open is shared with them instead of being tried again by each.
        self._lock = threading.RLock()
        self._generation = 0
        # Orders reads against failures. A counter, not the clock: Windows' clock moves in ~15 ms steps,
        # so a read started just after a failure could look like it was waiting for it.
        self._tickets = itertools.count()
        self._failed: tuple[int, int, BaseException] | None = None

    def _load_cached(self) -> list[dict[str, Any]] | None:
        cache = paths.read_private_json(paths.library_seat_state_file())
        if not isinstance(cache, dict):
            return None
        fp = mysnu._sso_fingerprint(paths.browser_state_file())
        if not fp or cache.get("sso_fingerprint") != fp:
            return None
        cookies = [c for c in (cache.get("cookies") or []) if isinstance(c, dict) and _is_session_cookie(c)]
        return cookies or None

    def _save_cache(self, cookies: list[dict[str, Any]], fingerprint: str | None = None) -> None:
        now = mysnu._sso_fingerprint(paths.browser_state_file())
        if fingerprint is not None and fingerprint != now:
            return  # the saved login changed while the site opened: don't tie this session to the new one
        try:
            paths.write_private_json(
                paths.library_seat_state_file(),
                {"sso_fingerprint": now, "saved_at": int(time.time()), "cookies": cookies},
            )
        except Exception:
            pass

    def _drop_cache(self) -> None:
        try:
            paths.library_seat_state_file().unlink()
        except OSError:
            pass

    def _get_opener(self, *, fresh: bool) -> Any:
        since = next(self._tickets)
        with self._lock:
            return self._get_opener_locked(fresh=fresh, since=since)

    def _get_opener_locked(self, *, fresh: bool, since: int) -> Any:
        if self._opener is not None and not fresh:
            return self._opener
        failed = self._failed
        if failed is not None and failed[0] == self._generation and failed[1] > since:
            # it failed while this read was waiting for it: share that instead of trying once per
            # waiting read (a later, independent read tries again)
            raise failed[2]
        try:
            cookies = None if fresh else self._load_cached()
            if cookies is None:
                fingerprint = mysnu._sso_fingerprint(paths.browser_state_file())
                cookies = [c for c in (self._establish() or []) if isinstance(c, dict) and _is_session_cookie(c)]
                self._save_cache(cookies, fingerprint)
            self._opener = self._opener_factory(cookies)
        except BaseException as e:
            self._failed = (self._generation, next(self._tickets), e)
            raise
        self._generation += 1
        return self._opener

    def _send(self, opener: Any, path: str, data: dict[str, Any] | None, os_kind: str, want: str) -> Any:
        url = ORIGIN + path
        body = urllib.parse.urlencode({k: "" if v is None else str(v) for k, v in (data or {}).items()}).encode("utf-8") if data is not None else None
        headers = {
            "User-Agent": "Mozilla/5.0 (snu-skill)",
            "Referer": f"{ORIGIN}{BASE}/pc/booking/floorList",
            "Accept": "application/json, text/javascript, */*; q=0.01" if want == "json" else "text/html,*/*;q=0.8",
        }
        if want == "json":
            headers["X-Requested-With"] = "XMLHttpRequest"
            headers["OS_KIND"] = os_kind
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET", headers=headers)
        try:
            with opener.open(req, timeout=25) as resp:
                final = resp.geturl() or url
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 999):
                raise SessionExpired() from e
            raise RuntimeError(f"도서관 좌석 예약 사이트가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"도서관 좌석 예약 사이트에 연결하지 못했어: {e.reason}") from e
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("도서관 좌석 예약 사이트 응답이 너무 커서 읽지 않았어.")
        fp = urllib.parse.urlparse(final)
        if (fp.hostname or "").lower() != _SESSION_HOST:
            raise SessionExpired()
        text = raw.decode("utf-8", "replace")
        if want == "json":
            try:
                out = json.loads(text)
            except ValueError:
                raise SessionExpired() from None
            if not isinstance(out, dict):
                raise RuntimeError("도서관 좌석 예약 사이트 응답 형식을 알아보지 못했어.")
            return out
        low_path = (fp.path or "").lower()
        if "sso" in low_path or ("login" in low_path and "changelib" not in low_path) or "SSOService.do" in text[:4000] and "tabLogout" not in text:
            raise SessionExpired()
        return text

    def _call(self, path: str, data: dict[str, Any] | None, os_kind: str, want: str) -> Any:
        since = next(self._tickets)
        with self._lock:
            opener = self._get_opener_locked(fresh=False, since=since)
            generation = self._generation
        try:
            return self._send(opener, path, data, os_kind, want)
        except SessionExpired:
            with self._lock:
                if self._generation == generation:  # nobody reopened it meanwhile: this thread does, once
                    failed = self._failed
                    if not (failed is not None and failed[0] == generation and failed[1] > since):
                        self._drop_cache()
                    self._get_opener_locked(fresh=True, since=since)  # raises the shared failure for the others
                opener = self._opener
        try:
            return self._send(opener, path, data, os_kind, want)
        except SessionExpired:
            with self._lock:
                if self._opener is opener:  # a newer session's cache is left alone
                    self._drop_cache()
            raise auth.AuthRequiredError(RELOGIN_MESSAGE) from None

    def json(self, endpoint: str, data: dict[str, Any] | None = None, *, os_kind: str = "WEB") -> dict[str, Any]:
        return self._call(f"{BASE}/json/{endpoint}", data or {}, os_kind, "json")

    def page(self, sub_path: str, data: dict[str, Any] | None = None) -> str:
        return self._call(f"{BASE}/{sub_path.lstrip('/')}", data, "WEB", "html")


def _client(client: Any = None) -> Any:
    return client if client is not None else KrsvClient()


def _ok(resp: dict[str, Any]) -> bool:
    return str(resp.get("successYN") or "").upper() == "Y"


def _msg(resp: dict[str, Any], default: str = "") -> str:
    m = resp.get("msg") or resp.get("errMsg") or default
    return re.sub(r"\s+", " ", str(m)).strip()[:300]


def _need(resp: dict[str, Any], what: str) -> dict[str, Any]:
    if not _ok(resp):
        raise RuntimeError(f"도서관 좌석 예약 사이트가 {what}을(를) 거절했어: {_msg(resp, '이유 없음')}")
    return resp


# ---------------------------------------------------------------------------
# Small helpers: dates, times, text
# ---------------------------------------------------------------------------


def _now() -> dt.datetime:
    return clock.now()


def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _int(v: Any) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _norm(text: str) -> str:
    return re.sub(r"[\s()·\-_/]+", "", (text or "").lower())


def _parse_date(value: str, today: dt.date) -> dt.date:
    v = _s(value).lower()
    if v in ("", "today", "오늘"):
        return today
    if v in ("tomorrow", "내일"):
        return today + dt.timedelta(days=1)
    if v in ("모레",):
        return today + dt.timedelta(days=2)
    m = re.fullmatch(r"\+?(\d)d?", v)
    if m:
        return today + dt.timedelta(days=int(m.group(1)))
    m = re.fullmatch(r"(\d{4})-?(\d{2})-?(\d{2})", v)
    if not m:
        raise security.InputValidationError("날짜는 YYYY-MM-DD, today, tomorrow 중 하나로 줘.")
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise security.InputValidationError(f"없는 날짜야: {value}") from None


def _parse_hhmm(value: str) -> int:
    """'14:30' / '1430' / '9' -> minutes since midnight; must be on the half hour."""
    v = _s(value).replace("시", ":").replace("분", "")
    m = re.fullmatch(r"(\d{1,2})(?::?(\d{2}))?:?", v)
    if not m:
        raise security.InputValidationError("시각은 HH:MM 형식으로 줘 (예: 14:30).")
    h, mi = int(m.group(1)), int(m.group(2) or 0)
    if h > 24 or mi > 59 or (h == 24 and mi):
        raise security.InputValidationError(f"없는 시각이야: {value}")
    if mi not in (0, 30):
        raise security.InputValidationError("예약은 30분 단위라서 시작 시각은 정각이나 30분이어야 해.")
    return h * 60 + mi


def _minutes(hours: Any = None, minutes: Any = None) -> int:
    if minutes not in (None, "", 0):
        try:
            total = int(minutes)
        except (TypeError, ValueError):
            raise security.InputValidationError("minutes는 정수로 줘.") from None
    else:
        try:
            total = int(round(float(hours if hours not in (None, "") else 0) * 60))
        except (TypeError, ValueError):
            raise security.InputValidationError("hours는 숫자로 줘 (예: 2, 1.5).") from None
    if total <= 0 or total % 30:
        raise security.InputValidationError("이용 시간은 30분 단위로 줘 (예: 1.5시간, 90분).")
    return total


def _hm(total_min: int) -> str:
    return f"{total_min // 60:02d}:{total_min % 60:02d}"


def _hhmm(total_min: int) -> str:
    return f"{total_min // 60:02d}{total_min % 60:02d}"


def _clock_to_min(hhmm: str, default: int) -> int:
    v = re.sub(r"\D", "", _s(hhmm))
    if len(v) != 4:
        return default
    return int(v[:2]) * 60 + int(v[2:])


def _strip_tags(fragment: str) -> str:
    t = re.sub(r"<br\s*/?>|</p>|</li>|</div>", "\n", fragment or "", flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = html_lib.unescape(t)
    lines = [re.sub(r"[ \t ]+", " ", ln).strip() for ln in t.splitlines()]
    return "\n".join(ln for ln in lines if ln)


# ---------------------------------------------------------------------------
# Public: facility directory of every SNU library
# ---------------------------------------------------------------------------


def _fetch_facility_html() -> str:
    from .library import _safe_http_get_text

    _, body = _safe_http_get_text(FACILITY_URL, timeout=15)
    return body


def parse_facility_directory(html_text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in re.findall(r"<tr>(.*?)</tr>", html_text or "", re.S):
        info = re.search(r'class="kboard-list-places-info".*?<h3>(.*?)</h3>(.*?)</td>', row, re.S)
        if not info:
            continue
        name = _strip_tags(info.group(1))
        fields: dict[str, str] = {}
        for key in ("location", "floor", "hours", "contact"):
            m = re.search(rf'<div class="{key}">(.*?)</div>', info.group(2), re.S)
            if m:
                fields[key] = re.sub(r"^(place|stairs|schedule|phone)\s*", "", _strip_tags(m.group(1))).strip()
        desc = re.search(r'class="kboard-list-places-desc"[^>]*>(.*?)</td>', row, re.S)
        book = re.search(r'class="kboard-list-places-book"[^>]*>(.*?)</td>', row, re.S)
        book_html = book.group(1) if book else ""
        link = ""
        for href in re.findall(r'href="([^"]+)"', book_html):
            h = html_lib.unescape(href).strip()
            if h.startswith("https://"):
                link = h
                break
        method = re.sub(r"\s+", " ", _strip_tags(re.sub(r"<a\b.*?</a>", " ", book_html, flags=re.S))).strip()
        label = " ".join(_strip_tags(a) for a in re.findall(r"<a\b[^>]*>(.*?)</a>", book_html, re.S)).strip()
        entry: dict[str, Any] = {
            "name": name,
            "library": fields.get("location", ""),
            "floor": fields.get("floor", ""),
            "hours": fields.get("hours", ""),
            "contact": fields.get("contact", ""),
            "rules": _strip_tags(desc.group(1)) if desc else "",
            "booking": " ".join(x for x in (method, label) if x).strip() or "안내 없음",
        }
        if link:
            entry["booking_url"] = link
        if "k-rsv.snu.ac.kr" in link:
            entry["bookable_here"] = True
        out.append(entry)
    return out


def library_spaces(query: str = "", *, library: str = "", fetcher: Callable[[], str] | None = None) -> dict[str, Any]:
    """Every reading room / study room / carrel / lounge of every SNU library (public facility directory)."""
    query = _s(query)
    library = _s(library)
    if len(query) > 100 or len(library) > 60:
        raise security.InputValidationError("검색어가 너무 길어.")
    items = parse_facility_directory((fetcher or _fetch_facility_html)())
    if not items:
        raise RuntimeError("도서관 시설 안내 목록을 읽지 못했어. 사이트 구조가 바뀌었을 수 있어.")
    if library:
        key = _norm(library)
        items = [x for x in items if key in _norm(x["library"]) or key in _norm(x["name"])]
    if query:
        words = [_norm(w) for w in query.split() if w.strip()]
        items = [x for x in items if all(w in _norm(" ".join((x["name"], x["library"], x["floor"], x["rules"], x["booking"]))) for w in words)]
    return {
        "ok": True,
        "source": FACILITY_URL,
        "count": len(items),
        "spaces": items,
        "notes": [
            "관정관·본관 열람실 좌석과 그룹스터디룸은 이 도구의 `library_seat_*`·`library_room_*`로 조회·예약할 수 있어 (본인 로그인 필요).",
            "다른 분관 시설은 각 시설 안내의 예약 방법(현장, 앱, 신청서 링크)을 따라야 해.",
        ],
    }


# ---------------------------------------------------------------------------
# Booking site: sectors and status
# ---------------------------------------------------------------------------


def _sector_kind(sec: dict[str, Any]) -> tuple[str, str]:
    """(kind, note). kind: seat | room | onsite | not_online | closed."""
    sno = _int(sec.get("SECTORNO")) or 0
    rno = _int(sec.get("ROOMNO")) or 0
    typeno = _int(sec.get("TYPENO")) or 0
    if sno in REMODELING_SECTORS:
        return "closed", "SNU Commons 리모델링으로 이용 제한"
    if _s(sec.get("BOOKING_YN")).upper() != "Y":
        if typeno == 10:
            return "not_online", "온라인 예약 불가 구역"
        return "onsite", "현장 배정만 가능"
    if typeno == 22 or rno in CARREL_ROOMS:
        return "not_online", "캐럴은 공지 후 별도 신청 (온라인 예약 불가)"
    if rno in ROOM_TYPE_ROOMS:
        return "room", "방 단위 시간 예약 (그룹)"
    return "seat", "좌석 예약"


_MAX_PARALLEL = 12


def _parallel(fn: Callable[[Any], Any], items: list[Any]) -> list[Any]:
    """`[fn(x) for x in items]` with the independent site reads in flight together, results in order."""
    if len(items) <= 1:
        return [fn(x) for x in items]
    with cf.ThreadPoolExecutor(max_workers=min(_MAX_PARALLEL, len(items))) as ex:
        return list(ex.map(fn, items))


def _sectors(c: Any, libs: tuple[int, ...] = (1, 2)) -> list[dict[str, Any]]:
    cache = getattr(c, "_sector_cache", None)
    if isinstance(cache, dict) and libs in cache:
        return cache[libs]
    floors = [(lib, floor) for lib in libs for floor in LIBRARIES[lib]["floors"]]

    def read(lib_floor: tuple[int, int]) -> dict[str, Any]:
        return c.json("getSectorList", {"libno": lib_floor[0], "floorno": lib_floor[1]})

    # read together instead of half a second each, one after another
    replies = _parallel(read, floors)
    out = []
    for (lib, _floor), resp in zip(floors, replies):
        if not _ok(resp):
            continue
        for sec in resp.get("SectorList") or []:
            if isinstance(sec, dict):
                sec = dict(sec)
                sec["_libno"] = lib
                out.append(sec)
    try:
        if not isinstance(cache, dict):
            cache = {}
            setattr(c, "_sector_cache", cache)
        cache[libs] = out
    except Exception:
        pass
    return out


def _sector_public(sec: dict[str, Any]) -> dict[str, Any]:
    kind, note = _sector_kind(sec)
    d = {
        "sector": _int(sec.get("SECTORNO")),
        "room_no": _int(sec.get("ROOMNO")),
        "library": LIBRARIES.get(sec.get("_libno") or 0, {}).get("name") or _s(sec.get("LIBNAME")),
        "floor": _s(sec.get("FLOORNAME")),
        "room": _s(sec.get("ROOM_NAME")),
        "name": _s(sec.get("NAME")),
        "kind": kind,
        "note": note,
    }
    day_to = _int(sec.get("DAY_TO"))
    if kind in ("seat", "room") and day_to is not None:
        d["book_days_ahead"] = day_to
    return d


def _find_sector(c: Any, sector: Any) -> dict[str, Any]:
    raw = _s(sector)
    if not raw:
        raise security.InputValidationError("구역(sector)을 줘. \ue000library_seat_status\ue001에서 구역 번호를 볼 수 있어.")
    if len(raw) > 60:
        raise security.InputValidationError("구역 이름이 너무 길어.")
    secs = _sectors(c)
    if raw.isdigit():
        for s in secs:
            if _int(s.get("SECTORNO")) == int(raw):
                return s
        raise security.InputValidationError(f"{raw}번 구역은 관정관·본관 예약 사이트에 없어.")
    words = [_norm(w) for w in raw.split() if _norm(w)]
    hits = [s for s in secs if all(w in _norm(f"{s.get('LIBNAME')} {s.get('FLOORNAME')} {s.get('ROOM_NAME')} {s.get('NAME')}") for w in words)]
    exact = [s for s in hits if _norm(_s(s.get("NAME"))) == _norm(raw)]
    if len(exact) == 1:
        hits = exact
    bookable = [s for s in hits if _sector_kind(s)[0] in ("seat", "room")]
    if len(hits) > 1 and len(bookable) == 1:
        hits = bookable
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise security.InputValidationError(f"'{raw}'에 맞는 구역이 없어. \ue000library_seat_status\ue001에서 구역 번호를 골라 줘.")
    names = ", ".join(f"{_int(s.get('SECTORNO'))}({_s(s.get('NAME'))})" for s in hits[:8])
    raise security.InputValidationError(f"'{raw}'에 맞는 구역이 여럿이야: {names}. 구역 번호로 줘.")


def parse_total_status(html_text: str) -> tuple[str, list[dict[str, Any]]]:
    tbody = re.search(r"<tbody>(.*?)</tbody>", html_text or "", re.S)
    if not tbody:
        return "", []
    library = ""
    floor = room = ""
    rows = []
    for tr in re.findall(r"<tr>(.*?)</tr>", tbody.group(1), re.S):
        cells = re.findall(r"<td([^>]*)>(.*?)</td>", tr, re.S)
        numbers = []
        texts = []
        link = re.search(r"goSeatListPage\('(\d+)'\s*,\s*'(\d+)'\)", tr)
        for attrs, inner in cells:
            t = _strip_tags(inner).split("\n")[0] if _strip_tags(inner) else ""
            if "right" in attrs:
                numbers.append(_int(t))
            else:
                texts.append(t)
        if len(numbers) != 3 or not texts:
            continue
        name = texts[-1]
        lead = texts[:-1]
        if len(lead) == 3:
            library, floor, room = lead
        elif len(lead) == 2:
            floor, room = lead
        elif len(lead) == 1:
            room = lead[0]
        row = {"floor": floor, "room": room, "name": name, "free": numbers[0], "used": numbers[1], "total": numbers[2]}
        if link:
            row["sector"] = int(link.group(2))
        rows.append(row)
    return library, rows


def _total_status(c: Any, first_page: str) -> dict[str, list[dict[str, Any]]]:
    """Both libraries' live counts from the one-library-at-a-time status page.

    The view is not switched back: this session is the tool's own (not the student's browser), and
    every other page it reads names the library itself, so the next status read just starts from
    the other library.
    """
    status: dict[str, list[dict[str, Any]]] = {}
    page = first_page
    # Up to two switches: another read on the same site session can switch the view in between,
    # and then the same library comes back twice.
    for i in range(3):
        lib_name, rows = parse_total_status(page)
        short = "본관" if "본관" in lib_name else ("관정관" if "관정관" in lib_name else lib_name)
        if short and short not in status:
            status[short] = rows
        if len(status) == 2 or i == 2:
            break
        c.page("pc/login/changeLib")  # switch and read the other library
        page = c.page("pc/totalstatus/list")
    return status


def library_seat_status(*, client: Any = None) -> dict[str, Any]:
    """Live seat counts of every reading room / room in 관정관 and 본관, with sector numbers and how each is booked."""
    c = _client(client)
    # The sector lists are read alongside the status pages, which stay in order (the site shows one
    # library at a time and changeLib switches it).
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        sectors_job = ex.submit(_sectors, c)
        status = _total_status(c, c.page("pc/totalstatus/list"))
        sectors = [_sector_public(s) for s in sectors_job.result()]
    by_name: dict[tuple[str, str], dict[str, Any]] = {}
    for s in sectors:
        by_name[(s["library"], s["floor"], _norm(s["name"]))] = s
    missing = [lib for lib in ("관정관", "본관") if lib not in status]
    for lib, rows in status.items():
        for r in rows:
            sec = by_name.get((lib, r["floor"], _norm(r["name"])))
            if sec is None and r.get("sector"):
                sec = next((s for s in sectors if s["sector"] == r["sector"]), None)
            if sec is not None:
                sec.update(free=r["free"], used=r["used"], total=r["total"])
    out_notes = []
    if missing:
        out_notes.append(f"{'·'.join(missing)} 좌석 수를 이번에 못 읽었어 (같은 때 다른 조회가 사이트 화면을 바꿨을 수 있어). 다시 부르면 돼.")
    return {
        "ok": True,
        "as_of": _now().strftime("%Y-%m-%d %H:%M"),
        "sectors": sectors,
        **({"missing_libraries": missing} if missing else {}),
        "notes": out_notes + [
            "kind: seat=좌석 예약, room=그룹스터디룸 등 방 단위 시간 예약, onsite=현장 배정만, not_online=온라인 예약 불가, closed=이용 제한.",
            "free/used/total은 지금 이 순간의 좌석 수야 (방 단위 구역은 방 개수).",
            "열람실 예약은 당일만, 최대 6시간(연장 가능). 예약 후 30분 안에 키오스크에서 배정 확인을 안 하면 자동 반납되고, 예약 부도·미반납 5회면 10일간 배정이 막혀.",
            "그룹스터디룸 등은 3일 뒤까지, 최대 3시간, 최소 인원 이상 함께 예약해야 해 (\ue000library_rooms_free\ue001).",
        ],
    }


# ---------------------------------------------------------------------------
# Reading-room seats
# ---------------------------------------------------------------------------


def _seat_window(sec: dict[str, Any], date: str, start: str, hours: Any, minutes: Any, *, for_booking: bool) -> tuple[dt.date, int, int]:
    now = _now()
    day = _parse_date(date, now.date())
    lo = (now.date() + dt.timedelta(days=_int(sec.get("DAY_FROM")) or 0))
    hi = (now.date() + dt.timedelta(days=_int(sec.get("DAY_TO")) or 0))
    if not (lo <= day <= hi):
        span = "오늘만" if lo == hi == now.date() else f"{lo}~{hi}"
        raise security.InputValidationError(f"이 구역은 {span} 예약할 수 있어 (요청: {day}).")
    open_min = _clock_to_min(_s(sec.get("TIME_START")), _clock_to_min(SEAT_OPEN, 420))
    close_min = _clock_to_min(_s(sec.get("TIME_END")), _clock_to_min(SEAT_CLOSE, 1380))
    if open_min == close_min:  # '0000'/'0000' -> the site's slider range
        open_min, close_min = _clock_to_min(SEAT_OPEN, 420), _clock_to_min(SEAT_CLOSE, 1380)
    if _s(start):
        st = _parse_hhmm(start)
    else:
        cur = now.hour * 60 + now.minute
        st = max(open_min, ((cur + 29) // 30) * 30) if day == now.date() else open_min
    explicit = hours not in (None, "") or minutes not in (None, "", 0)
    dur = _minutes(hours if hours not in (None, "") else (None if minutes not in (None, "", 0) else 3), minutes)
    if not _s(start) and st + SEAT_MIN_MIN > close_min:
        raise security.InputValidationError(f"오늘 열람실 예약 시간({_hm(open_min)}~{_hm(close_min)})이 끝났어. 마감 1시간 전부터는 새로 예약할 수 없어.")
    if not explicit and st + dur > close_min:
        dur = (close_min - st) // 30 * 30
    if not (SEAT_MIN_MIN <= dur <= SEAT_MAX_MIN):
        raise security.InputValidationError("열람실 좌석은 1시간~6시간(30분 단위)으로 예약해.")
    if st < open_min or st + dur > close_min:
        raise security.InputValidationError(f"이용 시간은 {_hm(open_min)}~{_hm(close_min)} 안이어야 해 (요청 {_hm(st)}~{_hm(st + dur)}).")
    if for_booking and day == now.date() and st + 30 <= now.hour * 60 + now.minute:
        raise security.InputValidationError("이미 지난 시각이야. 시작 시각을 지금 이후로 줘.")
    return day, st, dur


def _seat_rows(c: Any, sec: dict[str, Any], day: dt.date, st: int, dur: int) -> tuple[list[dict[str, Any]], bool]:
    resp = _need(
        c.json(
            "getSeatBookingList",
            {
                "roomNo": _int(sec.get("ROOMNO")), "sectorNo": _int(sec.get("SECTORNO")), "useTime": dur,
                "bookDate": day.strftime("%Y%m%d"), "bookTime": f"{_hhmm(st)}-{_hhmm(st + dur)}", "seatNo": "", "sMemberJsInfo": "",
            },
        ),
        "좌석 조회",
    )
    operating = str(resp.get("vTimeBookable", "1")) != "0"
    return [r for r in (resp.get("SeatList") or []) if isinstance(r, dict)], operating


def _seat_public(r: dict[str, Any]) -> dict[str, Any]:
    free = _s(r.get("USECNT")) == "0" and _s(r.get("STATUS")) in ("1", "9")  # 9 = 장애인석
    d = {"seat": _s(r.get("VNAME")) or _s(r.get("NAME")), "seat_id": _int(r.get("SEATNO")), "free": free}
    if _s(r.get("STATUS")) == "9":
        d["accessible_seat"] = True
    return d


def _require_kind(sec: dict[str, Any], want: str) -> None:
    kind, note = _sector_kind(sec)
    if kind != want:
        hint = {
            "seat": "열람실 좌석 구역이 아니야. 그룹스터디룸 같은 방 단위 구역은 \ue000library_rooms_free\ue001·\ue000library_room_book\ue001을 써.",
            "room": "방 단위 예약 구역이 아니야. 열람실 좌석은 \ue000library_seats_free\ue001·\ue000library_seat_book\ue001을 써.",
        }[want]
        raise security.InputValidationError(f"{_s(sec.get('NAME'))}({_int(sec.get('SECTORNO'))}): {note}. " + (hint if kind in ("seat", "room") else "온라인으로는 예약할 수 없어."))


def library_seats_free(sector: Any, *, date: str = "", start: str = "", hours: Any = None, minutes: Any = None, limit: int = 80, client: Any = None) -> dict[str, Any]:
    """Free seats of one reading-room sector for a time window (default: from the next half hour, 3 hours)."""
    c = _client(client)
    sec = _find_sector(c, sector)
    _require_kind(sec, "seat")
    day, st, dur = _seat_window(sec, date, start, hours, minutes, for_booking=False)
    rows, operating = _seat_rows(c, sec, day, st, dur)
    seats = [_seat_public(r) for r in rows]
    free = [s for s in seats if s["free"]]
    limit = max(1, min(int(limit or 80), 600))
    return {
        "ok": True,
        "sector": _sector_public(sec),
        "date": day.isoformat(),
        "time": f"{_hm(st)}~{_hm(st + dur)}",
        "operating_day": operating,
        "total": len(seats),
        "free_count": len(free),
        "free_seats": [s["seat"] for s in free if not s.get("accessible_seat")][:limit],
        "free_accessible_seats": [s["seat"] for s in free if s.get("accessible_seat")][:limit],
        "notes": ["좌석 번호(seat)로 \ue000library_seat_book\ue001을 부르면 예약해. 장애인석(accessible)은 해당 이용자만 쓸 수 있어."],
    }


def _pick_seat(rows: list[dict[str, Any]], seat: Any) -> dict[str, Any]:
    raw = _s(seat)
    if not raw or len(raw) > 40:
        raise security.InputValidationError("좌석 번호(seat)를 줘 (예: 3501).")
    for r in rows:
        if raw == _s(r.get("VNAME")) or raw == _s(r.get("SEATNO")) or raw == _s(r.get("NAME")):
            return r
    key = _norm(raw)
    hits = [r for r in rows if _norm(_s(r.get("VNAME"))) == key or _norm(_s(r.get("NAME"))).endswith(key)]
    if len(hits) == 1:
        return hits[0]
    raise security.InputValidationError(f"'{raw}' 좌석을 이 구역에서 찾지 못했어. \ue000library_seats_free\ue001로 좌석 번호를 확인해 줘.")


def _booking_result(resp: dict[str, Any]) -> dict[str, Any]:
    if _ok(resp):
        info = resp.get("bookingResultInfo") or {}
        desc = _s(info.get("USESEATDESC")).split("|")
        return {"ok": True, "status": "booked", "place": " > ".join(x for x in desc if x), "seat": _s(info.get("VNAME"))}
    fail = resp.get("bookingFailInfo") or {}
    out: dict[str, Any] = {"ok": False, "status": "refused", "message": _msg(resp, "예약이 거절됐어.")}
    if fail.get("BSEQNO"):
        desc = _s(fail.get("USESEATDESC")).split("|")
        out["existing_booking"] = {
            "id": _int(fail.get("BSEQNO")),
            "place": " > ".join(x for x in desc if x),
            "seat": _s(fail.get("VNAME")),
            "start": _s(fail.get("USESTART")),
            "end": _s(fail.get("USEEXPIRE")),
        }
    return out


def library_seat_book(
    sector: Any,
    seat: Any,
    *,
    date: str = "",
    start: str = "",
    hours: Any = None,
    minutes: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Book one reading-room seat. Preview (nothing sent) unless `execute=True`."""
    c = _client(client)
    sec = _find_sector(c, sector)
    _require_kind(sec, "seat")
    day, st, dur = _seat_window(sec, date, start, hours, minutes, for_booking=True)
    rows, operating = _seat_rows(c, sec, day, st, dur)
    row = _pick_seat(rows, seat)
    pub = _seat_public(row)
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": "seat_book",
        "sector": _sector_public(sec),
        "seat": pub["seat"],
        "date": day.isoformat(),
        "time": f"{_hm(st)}~{_hm(st + dur)}",
        "rules": [
            "예약 후 30분 안에 열람실 키오스크에서 좌석 배정을 확인해야 해 (안 하면 자동 반납, 예약 부도 1회).",
            "다 쓰면 예약 시간이 끝나기 전에 반납해 (\ue000library_booking_act act=return\ue001). 예약 부도·미반납 5회 누적이면 10일간 배정 불가.",
        ],
    }
    problems = []
    if not operating:
        problems.append("이 날은 운영일이 아니래.")
    if not pub["free"]:
        problems.append(f"{pub['seat']}번 좌석은 그 시간에 이미 예약돼 있어.")
    if pub.get("accessible_seat"):
        result["rules"].insert(0, "장애인석이야. 해당 이용자만 쓸 수 있어.")
    if problems:
        result.update(ok=False, status="not_ready", problems=problems)
        return result
    payload = {
        "roomNo": _int(sec.get("ROOMNO")), "sectorNo": _int(sec.get("SECTORNO")), "useTime": dur,
        "bookDate": day.strftime("%Y%m%d"), "bookTime": f"{_hhmm(st)}-{_hhmm(st + dur)}", "seatNo": _int(row.get("SEATNO")), "sMemberJsInfo": "",
    }
    if not execute:
        result.update(status="preview", message="좌석 예약을 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 예약해.")
        return result
    resp = c.json("setRoomBooking", payload)
    result.update(executed=True, **_booking_result(resp))
    if result["ok"]:
        result["message"] = "예약했어. 30분 안에 키오스크에서 배정을 확인해."
    return result


# ---------------------------------------------------------------------------
# Study rooms (room-type sectors)
# ---------------------------------------------------------------------------


def _slots(abletime: str, day: dt.date) -> list[int]:
    out = []
    pre = day.isoformat()
    for part in _s(abletime).split(","):
        part = part.strip()
        m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}) (\d{2}):(\d{2})(?::\d{2})?", part)
        if m and m.group(1) == pre:
            out.append(int(m.group(2)) * 60 + int(m.group(3)))
    return sorted(set(out))


def _ranges(slots: list[int]) -> list[str]:
    out = []
    start = prev = None
    for s in slots:
        if start is None:
            start = prev = s
        elif s == prev + 30:
            prev = s
        else:
            out.append(f"{_hm(start)}~{_hm(prev + 30)}")
            start = prev = s
    if start is not None:
        out.append(f"{_hm(start)}~{_hm(prev + 30)}")
    return out


def _room_rows(c: Any, sec: dict[str, Any], day: dt.date) -> list[dict[str, Any]]:
    resp = _need(
        c.json("getRoomList", {"searchDate": day.strftime("%Y%m%d"), "roomNo": _int(sec.get("ROOMNO")), "sectorNo": _int(sec.get("SECTORNO")), "libNo": sec.get("_libno") or 1}),
        "스터디룸 조회",
    )
    return [r for r in (resp.get("BookingTimeList") or []) if isinstance(r, dict)]


def _group_size(c: Any, sec: dict[str, Any]) -> tuple[int, int]:
    resp = c.json("getSeatInfoFromList", {"sectorNo": _int(sec.get("SECTORNO"))})
    info = resp.get("seatInfo") or {} if _ok(resp) else {}
    return _int(info.get("GR_MIN")) or 1, _int(info.get("GR_MAX")) or 0


def _room_date(sec: dict[str, Any], date: str) -> dt.date:
    today = _now().date()
    day = _parse_date(date, today)
    lo = today + dt.timedelta(days=_int(sec.get("DAY_FROM")) or 0)
    hi = today + dt.timedelta(days=_int(sec.get("DAY_TO")) or 0)
    if not (lo <= day <= hi):
        raise security.InputValidationError(f"이 구역은 {lo}~{hi} 사이 날짜만 예약할 수 있어 (요청: {day}).")
    return day


def library_rooms_free(*, date: str = "", sector: Any = "", people: int = 0, client: Any = None) -> dict[str, Any]:
    """Free time ranges of every group study room / media room (or one sector) on a date (today..+3 days)."""
    c = _client(client)
    if _s(sector):
        secs = [_find_sector(c, sector)]
        _require_kind(secs[0], "room")
    else:
        secs = [s for s in _sectors(c) if _sector_kind(s)[0] == "room"]
    try:
        people = int(people or 0)
    except (TypeError, ValueError):
        raise security.InputValidationError("people은 정수로 줘.") from None
    groups = []
    now = _now()
    days = [_room_date(sec, date) for sec in secs]  # date errors first, before any read

    # Group sizes first (in parallel), then the free times of only the rooms that fit the group (in
    # parallel), so a room that is left out anyway can't fail the whole lookup.
    sizes = _parallel(lambda i: _group_size(c, secs[i]), list(range(len(secs))))
    keep = [i for i, (gmin, gmax) in enumerate(sizes) if not (people and (people < gmin or (gmax and people > gmax)))]
    rows_by = dict(zip(keep, _parallel(lambda i: _room_rows(c, secs[i], days[i]), keep)))
    for i in keep:
        sec, day, (gmin, gmax), room_rows = secs[i], days[i], sizes[i], rows_by[i]
        rooms = []
        for r in room_rows:
            slots = _slots(_s(r.get("ABLETIME")), day)
            if day == now.date():
                cur = now.hour * 60 + now.minute
                slots = [s for s in slots if s + 30 > cur]
            rooms.append({
                "room": _s(r.get("NAME")),
                "room_id": _int(r.get("SEATNO")),
                "free": _ranges(slots),
                "hours": f"{_hm(_clock_to_min(_s(r.get('OPENTIME')), 540))}~{_hm(_clock_to_min(_s(r.get('CLOSETIME')), 1380))}",
            })
        groups.append({**_sector_public(sec), "date": day.isoformat(), "min_people": gmin, "max_people": gmax, "rooms": rooms})
    return {
        "ok": True,
        "date": _parse_date(date, now.date()).isoformat(),
        "sectors": groups,
        "notes": [
            "free는 그 날 비어 있는 시간대야 (30분 단위). 한 번에 30분~3시간, 연장은 안 돼.",
            "본인 포함 최소 인원(min_people) 이상의 이름·학번이 있어야 예약돼 (\ue000library_room_book\ue001).",
        ],
    }


def _room_form(c: Any, sec: dict[str, Any], row: dict[str, Any], day: dt.date) -> dict[str, Any]:
    """Read the study-room booking form: self entry, prefilled contact (kept private), pledge box."""
    html_text = c.page(
        "pc/booking/roomForm",
        {
            "searchDate": day.strftime("%Y%m%d"), "roomNo": _int(sec.get("ROOMNO")), "sectorNo": _int(sec.get("SECTORNO")),
            "seatNo": _int(row.get("SEATNO")), "TIME_START": _s(row.get("OPENTIME")), "TIME_END": _s(row.get("CLOSETIME")),
            "ABLETIME": _s(row.get("ABLETIME")), "NAME": _s(row.get("NAME")), "sectorName": _s(sec.get("NAME")),
            "roomName": _s(sec.get("ROOM_NAME")), "tab_on": "", "libNo": sec.get("_libno") or 1,
        },
    )

    def var(name: str) -> str:
        m = re.search(rf'var {name}\s*=\s*"([^"]*)"', html_text)
        return m.group(1) if m else ""

    def val(cls: str) -> str:
        m = re.search(rf'<input[^>]*class="{cls}"[^>]*value="([^"]*)"', html_text)
        return html_lib.unescape(m.group(1)).strip() if m else ""

    pledge = ""
    if 'id="chk_pledge"' in html_text:
        m = re.search(r'(?:서약서|서약)(.{0,1200}?)id="chk_pledge"', html_text, re.S)
        pledge = _strip_tags(m.group(0)).replace("\n", " ")[:800] if m else "서약서 동의"
    names = [x for x in var("tmpUserNames").split(",") if x]
    ids = [x for x in var("tmpSchoolNos").split(",") if x]
    if not names or not ids or "bookingFrm" not in html_text:
        raise RuntimeError("스터디룸 예약 화면을 읽지 못했어 (본인 정보가 없음). 사이트 구조가 바뀌었을 수 있어.")
    return {
        "self": (names[0], ids[0]),
        "phone": val("phoneNum"),
        "email": val("eMail"),
        "pledge": pledge,
        "min": _int(var("grSeatMin")),
    }


def _parse_members(members: Any) -> list[tuple[str, str]]:
    if members in (None, ""):
        return []
    if isinstance(members, str):
        members = [m for m in re.split(r"[;\n]", members) if m.strip()]
    if not isinstance(members, list) or len(members) > 30:
        raise security.InputValidationError("members는 30명 이하의 목록으로 줘.")
    out = []
    for m in members:
        if isinstance(m, dict):
            name, sid = _s(m.get("name")), _s(m.get("student_id") or m.get("id"))
        else:
            parts = re.split(r"[:,/ ]+", _s(m), maxsplit=1)
            name, sid = (parts + [""])[:2]
        sid = sid.replace("-", "")
        if not name or len(name) > 40 or not re.fullmatch(r"[0-9A-Za-z]{4,20}", sid or ""):
            raise security.InputValidationError("동반 이용자는 `이름:학번` 형식으로 줘 (예: 홍길동:2099-12345).")
        if any(ch in name for ch in ",|<>\"'"):
            raise security.InputValidationError("이름에 쉼표나 특수문자는 넣을 수 없어.")
        out.append((name, sid))
    if len({sid for _, sid in out}) != len(out):
        raise security.InputValidationError("같은 학번이 두 번 들어 있어.")
    return out


def library_room_book(
    sector: Any,
    room: Any,
    *,
    date: str = "",
    start: str = "",
    hours: Any = None,
    minutes: Any = None,
    purpose: str = "과제",
    members: Any = None,
    phone: str = "",
    email: str = "",
    agree_pledge: bool = False,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Book a group study room / media room for a time range. Preview (nothing sent) unless `execute=True`."""
    purpose = _s(purpose) or "과제"
    if purpose not in PURPOSES:
        raise security.InputValidationError("purpose는 " + ", ".join(PURPOSES) + " 중 하나야.")
    phone, email = _s(phone), _s(email)
    if phone and not re.fullmatch(r"[0-9+\- ]{8,20}", phone):
        raise security.InputValidationError("연락처는 숫자와 - 로 줘.")
    if email and not re.fullmatch(r"[^@\s,]{1,64}@[^@\s,]{1,190}\.[A-Za-z]{2,}", email):
        raise security.InputValidationError("이메일 형식이 이상해.")
    if not _s(start):
        raise security.InputValidationError("시작 시각(start, 예: 14:00)을 줘.")
    st = _parse_hhmm(start)
    dur = _minutes(hours if hours not in (None, "") else (None if minutes not in (None, "", 0) else 2), minutes)
    if not (ROOM_MIN_MIN <= dur <= ROOM_MAX_MIN):
        raise security.InputValidationError("스터디룸은 30분~3시간(30분 단위)으로 예약해.")
    companions = _parse_members(members)
    c = _client(client)
    sec = _find_sector(c, sector)
    _require_kind(sec, "room")
    day = _room_date(sec, date)
    rows = _room_rows(c, sec, day)
    raw_room = _s(room)
    row = next((r for r in rows if raw_room and (raw_room == _s(r.get("NAME")) or raw_room == _s(r.get("SEATNO")))), None)
    if row is None and raw_room:
        hits = [r for r in rows if _norm(raw_room) in _norm(_s(r.get("NAME")))]
        row = hits[0] if len(hits) == 1 else None
    if row is None:
        raise security.InputValidationError(f"'{raw_room}' 방을 이 구역에서 찾지 못했어. \ue000library_rooms_free\ue001로 방 이름을 확인해 줘.")
    gmin, gmax = _group_size(c, sec)
    form = _room_form(c, sec, row, day)
    gmin = form["min"] or gmin
    self_name, self_id = form["self"]
    if any(sid == self_id for _, sid in companions):
        raise security.InputValidationError("본인은 자동으로 들어가니 members에서 빼 줘.")
    total = 1 + len(companions)
    open_min = _clock_to_min(_s(row.get("OPENTIME")), 540)
    close_min = _clock_to_min(_s(row.get("CLOSETIME")), 1380)
    slots = set(_slots(_s(row.get("ABLETIME")), day))
    need = list(range(st, st + dur, 30))
    problems = []
    if st < open_min or st + dur > close_min:
        problems.append(f"이 방은 {_hm(open_min)}~{_hm(close_min)} 안에서만 예약돼.")
    now = _now()
    if day == now.date() and st + 30 <= now.hour * 60 + now.minute:
        problems.append("이미 지난 시각이야.")
    missing = [s for s in need if s not in slots]
    if missing and not problems:
        problems.append(f"{_hm(missing[0])}부터는 이미 예약돼 있어. 빈 시간: " + (", ".join(_ranges(sorted(slots))) or "없음"))
    if total < gmin:
        problems.append(f"본인 포함 최소 {gmin}명이 필요해 (지금 {total}명). members에 이름:학번을 더 줘.")
    if gmax and total > gmax:
        problems.append(f"이 방은 최대 {gmax}명이야 (지금 {total}명).")
    checked = []
    for name, sid in companions:
        resp = c.json("getUserCheck", {"pRoomNo": _int(sec.get("ROOMNO")), "pUserName": name, "pSchoolNo": sid})
        info = resp.get("useCheckInfo") or {}
        if not _ok(resp) or not info.get("SCHOOLNO"):
            problems.append(f"동반 이용자 {name}: {_msg(resp, '확인되지 않았어')}")
        else:
            checked.append((_s(info.get("NAME")) or name, _s(info.get("SCHOOLNO"))))
    use_phone = phone or form["phone"]
    use_email = email or form["email"]
    if not use_phone:
        problems.append("연락처가 학교에 등록돼 있지 않아. phone을 줘.")
    if not use_email:
        problems.append("이메일이 학교에 등록돼 있지 않아. email을 줘.")
    if form["pledge"] and not agree_pledge:
        problems.append("이 방은 서약서 동의가 필요해. 학생이 내용을 보고 동의하면 `agree_pledge=true`로 다시 불러.")
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": "room_book",
        "sector": _sector_public(sec),
        "room": _s(row.get("NAME")),
        "date": day.isoformat(),
        "time": f"{_hm(st)}~{_hm(st + dur)}",
        "people": total,
        "min_people": gmin,
        "max_people": gmax,
        "members": [n for n, _ in companions],
        "purpose": purpose,
        "contact": "직접 준 연락처" if phone or email else "학교에 등록된 연락처·이메일 (출력하지 않음)",
        "rules": ["예약 뒤 연장은 안 돼. 쓰지 않으면 시작 전에 취소해 (\ue000library_booking_act act=cancel\ue001)."],
    }
    if form["pledge"]:
        result["pledge"] = form["pledge"]
    if problems:
        result.update(ok=False, status="not_ready", problems=problems)
        return result
    member_info = ",".join(f"{n},{s}" for n, s in [(self_name, self_id)] + checked)
    payload = {
        "roomNo": _int(sec.get("ROOMNO")), "sectorNo": _int(sec.get("SECTORNO")), "seatNo": _int(row.get("SEATNO")),
        "bookTime": f"{_hhmm(st)}-{_hhmm(st + dur)}", "bookDate": day.strftime("%Y%m%d"), "useDesc": purpose,
        "phoneNum": use_phone, "eMail": use_email, "sMemberJsInfo": member_info,
    }
    if not execute:
        result.update(status="preview", message="스터디룸 예약을 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 예약해.")
        return result
    resp = c.json("setRoomBooking", payload)
    result.update(executed=True, **_booking_result(resp))
    if result["ok"]:
        result["message"] = "스터디룸을 예약했어."
    return result


# ---------------------------------------------------------------------------
# My bookings and acts on them
# ---------------------------------------------------------------------------


def _booking_public(b: dict[str, Any]) -> dict[str, Any]:
    st = _int(b.get("STATUS"))
    d = {
        "id": _int(b.get("BSEQNO")),
        "status": _s(b.get("STATUS_NAME")) or STATUS_NAMES.get(st or 0, ""),
        "status_code": st,
        "library": _s(b.get("LIB_NAME")),
        "place": " > ".join(x for x in (_s(b.get("FLOOR_NAME")), _s(b.get("ROOM_NAME")), _s(b.get("SECTOR_NAME"))) if x),
        "seat": _s(b.get("SEAT_VNAME")) or _s(b.get("SEAT_NAME")),
        "start": _s(b.get("USESTART")),
        "end": _s(b.get("USEEXPIRE")),
        "booked_at": _s(b.get("REGTIME")),
        "sector": _int(b.get("SECTORNO")),
        "can_cancel": st in (1, 2),
        "can_return": st == 3,
        "can_extend": st == 3 and _s(b.get("EXTEND_YN")).upper() == "Y",
        "can_move": st == 3 and _s(b.get("MOVE_YN")).upper() == "Y",
    }
    if _s(b.get("RETURNTIME")):
        d["returned_at"] = _s(b.get("RETURNTIME"))
    if st not in (1, 2, 3) and _s(b.get("EXPIREREASON_NAME")):
        # The site fills this field for live bookings too ("사용중"); it only means why a booking ended.
        d["ended_by"] = _s(b.get("EXPIREREASON_NAME"))
    return d


def _bookings_raw(c: Any, since: dt.date, until: dt.date) -> list[dict[str, Any]]:
    resp = _need(c.json("getMyBookingList", {"start": since.strftime("%Y%m%d"), "end": until.strftime("%Y%m%d")}), "내 예약 조회")
    return [b for b in (resp.get("bookingList") or []) if isinstance(b, dict)]


def library_my_bookings(*, since: str = "", until: str = "", client: Any = None) -> dict[str, Any]:
    """My seat / study-room bookings (default: last 30 days to 7 days ahead), newest first."""
    today = _now().date()
    s = _parse_date(since, today) if _s(since) else today - dt.timedelta(days=30)
    u = _parse_date(until, today) if _s(until) else today + dt.timedelta(days=7)
    if s > u or (u - s).days > 366:
        raise security.InputValidationError("기간은 1년 이내, 시작일이 끝 날보다 앞서야 해.")
    c = _client(client)
    items = [_booking_public(b) for b in _bookings_raw(c, s, u)]
    items.sort(key=lambda x: (x["start"], x["id"] or 0), reverse=True)
    active = [x for x in items if x["status_code"] in (1, 2, 3)]
    return {"ok": True, "since": s.isoformat(), "until": u.isoformat(), "active": active, "bookings": items}


def _find_booking(c: Any, booking_id: Any) -> dict[str, Any]:
    bid = _int(booking_id)
    if not bid or bid <= 0:
        raise security.InputValidationError("예약 번호(id)를 줘. \ue000library_my_bookings\ue001에서 볼 수 있어.")
    today = _now().date()
    for b in _bookings_raw(c, today - dt.timedelta(days=2), today + dt.timedelta(days=7)):
        if _int(b.get("BSEQNO")) == bid:
            return b
    raise security.InputValidationError(f"{bid}번 예약을 최근 예약 목록에서 찾지 못했어.")


ACTIONS = ("cancel", "return", "extend", "move")


def library_booking_act(
    action: str,
    booking_id: Any,
    *,
    minutes: Any = None,
    hours: Any = None,
    seat: Any = "",
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Cancel (before use), return (in use), extend (in use) or move seat (in use) for one of my bookings."""
    action = _s(action).lower()
    if action not in ACTIONS:
        raise security.InputValidationError("action은 cancel, return, extend, move 중 하나야.")
    c = _client(client)
    b = _find_booking(c, booking_id)
    pub = _booking_public(b)
    result: dict[str, Any] = {"ok": True, "executed": False, "action": action, "booking": pub}
    problems: list[str] = []
    payload: dict[str, Any] = {}
    endpoint = ""
    os_kind = "APP"
    bid = pub["id"]
    if action == "cancel":
        if not pub["can_cancel"]:
            problems.append(f"'{pub['status']}' 상태라 취소할 수 없어 (사용 전 예약만 취소돼, 사용 중이면 return).")
        endpoint, payload = "setCancelBooking", {"bseqno": bid}
        done_msg = "예약을 취소했어."
    elif action == "return":
        if not pub["can_return"]:
            problems.append(f"'{pub['status']}' 상태라 반납할 수 없어 (사용 중인 좌석만 반납돼, 사용 전이면 cancel).")
        endpoint = "setReturnSeat"
        payload = {
            "b_SeqNo": bid, "roomNo": "", "sectorNo": "", "seatNo": "", "extendM": "", "issueFrom": "10", "issueDetail": "mobile",
            "searchDate": "", "area": "", "atreatime": "", "USEEXPIRE": "", "USESTART": "",
        }
        done_msg = "좌석을 반납했어."
    elif action == "extend":
        add = _minutes(hours, minutes if minutes not in (None, "", 0) else (None if hours not in (None, "") else 60))
        if add > EXTEND_MAX_MIN:
            problems.append("한 번에 최대 6시간까지 연장할 수 있어.")
        if pub["status_code"] != 3:
            problems.append(f"'{pub['status']}' 상태라 연장할 수 없어 (사용 중인 열람실 좌석만 연장돼).")
        elif not pub["can_extend"]:
            reason = c.json("getNoExtendReason", {"bseqno": bid}, os_kind="APP")
            why = _s((reason.get("reasonInfo") or {}).get("reason")) if _ok(reason) else ""
            problems.append("지금은 연장할 수 없어" + (f": {why}" if why else " (연장 가능 시간이 아니거나 뒤에 예약이 있어)."))
        expire = _s(b.get("USEEXPIRE"))
        m = re.match(r"(\d{4}-\d{2}-\d{2}) (\d{2}):(\d{2})", expire)
        if m and not problems:
            end_min = int(m.group(2)) * 60 + int(m.group(3))
            page = c.page(
                "mobile/mybooking/extend",
                {"b_SeqNo": bid, "roomNo": _int(b.get("ROOMNO")), "sectorNo": _int(b.get("SECTORNO")), "seatNo": _int(b.get("SEATNO")),
                 "USEEXPIRE": expire, "USESTART": _s(b.get("USESTART")), "area": "", "areatime": ""},
            )
            close = re.search(r"var closeTime = getHourMin\('\d{4}-\d{2}-\d{2} (\d{2}):(\d{2})", page)
            close_min = int(close.group(1)) * 60 + int(close.group(2)) if close else 1380
            able = re.search(r"var abletimeList = '([0-9,]*)'", page)
            new_end = end_min + add
            if close_min and close_min != 0 and new_end > close_min:
                problems.append(f"운영 종료({_hm(close_min)})를 넘겨서 연장할 수 없어. 최대 {max(0, close_min - end_min)}분.")
            elif able and able.group(1):
                ok_slots = set(able.group(1).split(","))
                blocked = [t for t in range(end_min, new_end, 30) if _hhmm(t) not in ok_slots]
                if blocked:
                    problems.append(f"{_hm(blocked[0])}부터는 다른 예약이 있어서 그만큼 연장할 수 없어.")
            result["new_end"] = f"{m.group(1)} {_hm(new_end)}"
        endpoint = "setExtend"
        payload = {
            "b_SeqNo": bid, "roomNo": _int(b.get("ROOMNO")), "sectorNo": _int(b.get("SECTORNO")), "extendM": add,
            "issueFrom": "10", "issueDetail": "mobile", "useExpire": expire,
        }
        result["extend_minutes"] = add
        done_msg = "연장했어."
    else:  # move
        if not pub["can_move"]:
            problems.append(f"지금은 좌석을 옮길 수 없어 ('{pub['status']}').")
        target = None
        if not _s(seat):
            raise security.InputValidationError("옮길 좌석 번호(seat)를 줘.")
        sec = _find_sector(c, b.get("SECTORNO"))
        now = _now()
        expire = _s(b.get("USEEXPIRE"))
        m = re.match(r"\d{4}-\d{2}-\d{2} (\d{2}):(\d{2})", expire)
        end_min = int(m.group(1)) * 60 + int(m.group(2)) if m else 1380
        st = (now.hour * 60 + now.minute) // 30 * 30
        if not problems and end_min > st:
            rows, _ = _seat_rows(c, sec, now.date(), st, end_min - st)
            target = _pick_seat(rows, seat)
            tp = _seat_public(target)
            if not tp["free"]:
                problems.append(f"{tp['seat']}번 좌석은 남은 시간에 이미 예약돼 있어.")
            result["to_seat"] = tp["seat"]
        endpoint = "setMove"
        payload = {"bSeqNo": bid, "seatNo": _int(target.get("SEATNO")) if target else "", "issueFrom": "10", "issueDetail": "mobile"}
        done_msg = "좌석을 옮겼어."
    if problems:
        result.update(ok=False, status="not_ready", problems=problems)
        return result
    if not execute:
        result.update(status="preview", message="보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 보내.")
        return result
    resp = c.json(endpoint, payload, os_kind=os_kind)
    result["executed"] = True
    if _ok(resp):
        result.update(status="done", message=done_msg)
        try:
            after = next((x for x in _bookings_raw(c, _now().date() - dt.timedelta(days=2), _now().date() + dt.timedelta(days=7)) if _int(x.get("BSEQNO")) == bid), None)
            if after is not None:
                result["booking_after"] = _booking_public(after)
        except Exception:
            pass
    else:
        result.update(ok=False, status="refused", message=_msg(resp, "사이트가 거절했어."))
    return result
