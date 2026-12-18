"""
SNU sports facilities (`snu_core.sports`).

Two sites:
- athletics.snu.ac.kr (스포츠진흥원 체육시설 예약: 종합운동장, 테니스코트, 71동·71-1동 체육관, 풋살장, 공대 코트 …).
  Facility list with rules, month calendar and per-hour free slots are public JSON
  (`/facility/reservation?mode=facilitylist|calendar|timelist`) -> `access_tier="public"`.
  The calendar also carries other people's names and departments; they are never copied out
  (only counts, times and status).
  Booking needs the site's own login (not the saved SNU SSO browser state). The password-free way is the
  Pass-Ni Smart Login phone approval: `sports_login` asks the site to push an approval to the student's phone
  (`md=reqmobileauthtoken`), `sports_login_check` polls `md=loginmobilauth`; the site cookies are kept in a
  `0600` file in the data dir. Logged-in shapes (booking form, my page, cancel) are not readable without
  logging in, so those tools read the site's own form/page at run time and are marked unverified.
- spolex.snu.ac.kr (포스코스포츠센터: 수영, 헬스, PT, GX, 골프, 스쿼시, 다목적): public info only (hours,
  registration calendar, visible fee tables). Registration is at the front desk / kiosk, never online.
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

from . import auth, clock, paths, security

KST = clock.KST

ATHLETICS = "https://athletics.snu.ac.kr"
SPOLEX = "https://spolex.snu.ac.kr"
_ATH_HOST = "athletics.snu.ac.kr"
_SPOLEX_HOST = "spolex.snu.ac.kr"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
LOGIN_PATH = "/member/login"
RESERVATION_PATH = "/facility/reservation"
PUSH_TIMEOUT_SEC = 180  # the site's own countdown (3 minutes)

# Static fallback when /facility/list cannot be read (idx -> name).
CATEGORIES: dict[int, str] = {
    3: "종합운동장",
    4: "보조운동장",
    5: "본부테니스코트",
    6: "71-1동 체육시설",
    7: "71동 체육시설",
    8: "기숙사 삼거리",
    9: "공대",
    24: "시흥캠퍼스 체육시설",
}

RELOGIN_MESSAGE = (
    "스포츠진흥원 체육시설 예약 사이트에 로그인돼 있지 않거나 로그인이 풀렸어. "
    "\ue000sports_login\ue001(user_id = 서울대 통합 아이디)으로 휴대폰 인증을 시작하고, 휴대폰에서 승인한 뒤 \ue000sports_login_check\ue001를 불러 줘."
)

# Statements the student makes themselves before a booking is sent.
CONFIRM_ITEMS: list[dict[str, Any]] = [
    {
        "id": "members",
        "text": "함께 쓰는 사람들의 이름·학번을 본인 동의를 받고 넣었고, 모두 재학 중인 학생 또는 재직 중인 교직원이며, 사이트가 요구하는 사용자 인증을 거칠 수 있다.",
        "required": True,
    },
    {
        "id": "pledge",
        "text": "체육시설 사용수칙 준수 서약서 내용을 읽었고 지키겠다 (위반하면 사용 제한, 노쇼 시 블랙리스트 등).",
        "required": True,
    },
]

LOGIN_ERRORS = {
    "EAU025": "아직 휴대폰에서 승인하지 않았어 (대기 중).",
    "EAU026": "휴대폰에서 인증 요청을 취소했어.",
    "EAU002": "모바일 인증에 실패했어.",
    "E004": "인증 시간(3분)이 지났어. \ue000sports_login\ue001을 다시 불러 줘.",
    "E005": "앱에서 화면의 번호를 고르지 않았거나 다른 번호를 골랐어. \ue000sports_login\ue001을 다시 불러 줘.",
    "EZ07": "스포츠진흥원 사이트가 '회원가입 후 이용가능'이라고 답했어. 사이트 회원가입은 학생이 직접 해야 해.",
    "EZ03": "스포츠진흥원 사이트가 '서비스 이용 대상이 아님'이라고 답했어.",
    "EZ05": "사이트가 잘못된 접근(CSRF)이라고 답했어. \ue000sports_login\ue001부터 다시 해 줘.",
    "ESY007": "이 아이디는 모바일 인증(Pass-Ni Smart Login)에 등록돼 있지 않아.",
}

MOBILE_REGISTER_HELP = (
    "모바일 인증을 처음 쓰려면 휴대폰에 Pass-Ni Smart Login 앱을 설치하고, 스포츠진흥원 로그인 화면의 "
    "'모바일 인증 신규 등록'에서 본인 인증 후 앱으로 QR을 찍어 한 번 등록해야 해 (학생이 직접)."
)

_LOGIN_PAGE_MARKERS = ("로그인 하신 후 이용가능", "회원전용 페이지", 'self.location="/member/login')
_PERSONAL_HEADER = re.compile(r"이름|성명|성 명|예약자|신청자|사용자|이용자|대표자|동반|학번|사번|연락처|전화|휴대|핸드폰|이메일|e-?mail|학과|소속|부서|아이디|생년", re.I)
_PHONE_RE = re.compile(r"\b01[016-9][-\s.]?\d{3,4}[-\s.]?\d{4}\b")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_STUDENT_NO_RE = re.compile(r"\b(19|20)\d{2}-\d{5}\b")


UNVERIFIED_NOTE = (
    "예약 양식과 내 예약 화면은 사이트 자체 휴대폰(Pass-Ni) 로그인 뒤에만 열려서 아직 한 번도 직접 확인하지 못했어. "
    "이 도구는 그 화면을 실행할 때 읽어서 사이트 스크립트(zenda-site.js의 ajaxform 전송)대로 보내지만, "
    "보낸 뒤에는 \ue000sports_my_reservations\ue001로 결과를 꼭 확인해 줘."
)


class SessionExpired(Exception):
    """The site answered with its login page / alert instead of the expected content."""


# ---------------------------------------------------------------------------
# Small helpers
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
    return re.sub(r"[\s()·\-_/\[\]]+", "", (text or "").lower())


def _strip_tags(fragment: str) -> str:
    t = re.sub(r"<br\s*/?>|</p>|</li>|</div>|</h\d>|</tr>", "\n", fragment or "", flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = html_lib.unescape(t)
    lines = [re.sub(r"[ \t ]+", " ", ln).strip() for ln in t.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _scrub(text: str) -> str:
    t = _PHONE_RE.sub("[연락처]", text or "")
    t = _EMAIL_RE.sub("[이메일]", t)
    return _STUDENT_NO_RE.sub("[학번]", t)


def _parse_date(value: Any, today: dt.date) -> dt.date:
    v = _s(value).lower()
    if v in ("", "today", "오늘"):
        return today
    if v in ("tomorrow", "내일"):
        return today + dt.timedelta(days=1)
    if v == "모레":
        return today + dt.timedelta(days=2)
    m = re.fullmatch(r"\+(\d{1,2})d?", v)
    if m:
        return today + dt.timedelta(days=int(m.group(1)))
    m = re.fullmatch(r"(\d{4})-?(\d{2})-?(\d{2})", v)
    if not m:
        raise security.InputValidationError("날짜는 YYYY-MM-DD, today, tomorrow, +3 중 하나로 줘.")
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise security.InputValidationError(f"없는 날짜야: {value}") from None


def _parse_month(value: Any, today: dt.date) -> dt.date:
    v = _s(value).lower()
    if v in ("", "this", "이번달"):
        return today.replace(day=1)
    if v in ("next", "다음달"):
        return (today.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
    m = re.fullmatch(r"(\d{4})-?(\d{1,2})(?:-?\d{1,2})?", v)
    if not m or not 1 <= int(m.group(2)) <= 12:
        raise security.InputValidationError("달은 YYYY-MM, this, next 중 하나로 줘.")
    return dt.date(int(m.group(1)), int(m.group(2)), 1)


def _parse_hhmm(value: Any) -> int:
    v = _s(value).replace("시", ":").replace("분", "").replace(" ", "")
    m = re.fullmatch(r"(\d{1,2})(?::?(\d{2}))?:?", v)
    if not m:
        raise security.InputValidationError("시각은 HH:MM 형식으로 줘 (예: 19:00).")
    h, mi = int(m.group(1)), int(m.group(2) or 0)
    if h > 24 or mi > 59 or (h == 24 and mi):
        raise security.InputValidationError(f"없는 시각이야: {value}")
    return h * 60 + mi


def _slot_clock(text: str) -> str:
    """'09시 00분' -> '09:00'."""
    m = re.search(r"(\d{1,2})\s*시\s*(\d{1,2})?", text or "")
    if not m:
        m = re.search(r"(\d{1,2}):(\d{2})", text or "")
    if not m:
        return _s(text)
    return f"{int(m.group(1)):02d}:{int(m.group(2) or 0):02d}"


def _clock_min(clock: str) -> int:
    h, _, mi = (clock or "0:0").partition(":")
    return int(h or 0) * 60 + int(mi or 0)


# ---------------------------------------------------------------------------
# HTTP client (public and logged-in)
# ---------------------------------------------------------------------------


def _session_file() -> Path:
    return paths.get_data_dir() / "athletics_session.json"


def _cookie_dicts(jar: http.cookiejar.CookieJar) -> list[dict[str, Any]]:
    out = []
    for c in jar:
        host = (c.domain or "").lstrip(".").lower()
        if host != _ATH_HOST:
            continue
        out.append({"domain": c.domain, "name": c.name, "value": c.value, "path": c.path or "/", "secure": bool(c.secure), "expires": c.expires})
    return out


def _load_cookies(jar: http.cookiejar.CookieJar, cookies: list[dict[str, Any]]) -> None:
    for c in cookies or []:
        if not isinstance(c, dict):
            continue
        domain = _s(c.get("domain"))
        name = _s(c.get("name"))
        if not name or domain.lstrip(".").lower() != _ATH_HOST:
            continue
        exp = c.get("expires")
        jar.set_cookie(
            http.cookiejar.Cookie(
                version=0, name=name, value=str(c.get("value") or ""), port=None, port_specified=False,
                domain=domain.lower(), domain_specified=domain.startswith("."), domain_initial_dot=domain.startswith("."),
                path=_s(c.get("path")) or "/", path_specified=True, secure=bool(c.get("secure")),
                expires=int(exp) if isinstance(exp, (int, float)) and exp > 0 else None,
                discard=not isinstance(exp, (int, float)), comment=None, comment_url=None, rest={}, rfc2109=False,
            )
        )


def _encode(data: Any) -> str:
    """Form encoding: a list of (name, value) pairs goes in its own order with repeats (as jQuery `serialize`
    writes a form); a dict goes key by key, a list value repeating its key."""
    if isinstance(data, list):
        return urllib.parse.urlencode([(k, _s(v)) for k, v in data])
    return urllib.parse.urlencode({k: _s(v) if not isinstance(v, list) else v for k, v in data.items()}, doseq=True)


class SiteClient:
    """Plain HTTPS client for one SNU sports site, with a cookie jar (empty for public reads)."""

    def __init__(self, origin: str = ATHLETICS, *, cookies: list[dict[str, Any]] | None = None) -> None:
        self.origin = origin
        self.host = urllib.parse.urlparse(origin).hostname or ""
        self.jar = http.cookiejar.CookieJar(policy=auth.StrictHostCookiePolicy())
        if cookies:
            _load_cookies(self.jar, cookies)
        self._opener = security.build_safe_opener(
            urllib.request.HTTPCookieProcessor(self.jar), require_https=True, allowed_hosts=frozenset({self.host})
        )

    def cookies(self) -> list[dict[str, Any]]:
        return _cookie_dicts(self.jar)

    def _open(self, path: str, params: Any, data: Any, want: str, referer: str = "") -> Any:
        url = self.origin + path
        if params:
            url += ("&" if "?" in url else "?") + _encode(params)
        body = _encode(data).encode("utf-8") if data is not None else None
        headers = {
            "User-Agent": "Mozilla/5.0 (snu-skill)",
            "Accept": "application/json, text/javascript, */*; q=0.01" if want == "json" else "text/html,*/*;q=0.8",
            "Referer": referer or (self.origin + "/"),
        }
        if want == "json":
            headers["X-Requested-With"] = "XMLHttpRequest"
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
            headers["Origin"] = self.origin
        req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET", headers=headers)
        try:
            with self._opener.open(req, timeout=25) as resp:
                final = resp.geturl() or url
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{self.host}가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"{self.host}에 연결하지 못했어: {e.reason}") from e
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError(f"{self.host} 응답이 너무 커서 읽지 않았어.")
        if (urllib.parse.urlparse(final).hostname or "").lower() != self.host:
            raise RuntimeError(f"{self.host}가 다른 사이트로 넘겨서 읽지 않았어.")
        text = raw.decode("utf-8", "replace")
        if want == "json":
            try:
                return json.loads(text.lstrip("﻿"))
            except ValueError:
                if any(m in text for m in _LOGIN_PAGE_MARKERS):
                    raise SessionExpired() from None
                raise RuntimeError(f"{self.host} 응답을 JSON으로 읽지 못했어.") from None
        return text

    def get_json(self, path: str, params: Any = None) -> Any:
        return self._open(path, params, None, "json")

    def get_html(self, path: str, params: Any = None) -> str:
        return self._open(path, params, None, "html")

    def post(self, path: str, data: Any, *, want: str = "json", referer: str = "") -> Any:
        return self._open(path, None, data, want, referer)


def _public_client(client: Any = None) -> Any:
    return client if client is not None else SiteClient(ATHLETICS)


def _check_errcode(resp: Any, what: str) -> dict[str, Any]:
    if not isinstance(resp, dict):
        raise RuntimeError(f"스포츠진흥원 사이트의 {what} 응답 형식을 알아보지 못했어.")
    if _int(resp.get("errcode")):
        raise RuntimeError(f"스포츠진흥원 사이트가 {what}에서 오류를 돌려줬어: {_s(resp.get('message'))[:200] or resp.get('errcode')}")
    return resp


# ---------------------------------------------------------------------------
# Public: categories, facilities, calendar, slots
# ---------------------------------------------------------------------------


def parse_categories(html_text: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for idx, name in re.findall(r'facility_category_idx=(\d+)"[^>]*>([^<]+)</a>', html_text or ""):
        n = _strip_tags(name)
        if n and int(idx) not in out:
            out[int(idx)] = n
    return out


def _categories(c: Any) -> dict[int, str]:
    cache = getattr(c, "_sports_categories", None)
    if isinstance(cache, dict):
        return cache
    try:
        cats = parse_categories(c.get_html("/facility/list")) or dict(CATEGORIES)
    except Exception:
        cats = dict(CATEGORIES)
    try:
        setattr(c, "_sports_categories", cats)
    except Exception:
        pass
    return cats


_PERIOD_LABEL = {"h": "2주마다 예약", "w": "매주마다 예약"}
_LIMIT_LABEL = {"d": "매일", "w": "매주"}


def _window_end(f: dict[str, Any], which: str) -> str:
    """Rebuild '화요일 09:30' from c_reservation_<which>_date (1=Sun..7=Sat) and _time when the label is missing."""
    day = _int(f.get(f"c_reservation_{which}_date"))
    clock = _s(f.get(f"c_reservation_{which}_time"))
    if not day or not 1 <= day <= 7:
        return ""
    return f"{'일월화수목금토'[day - 1]}요일 {clock}".strip()


def _is_admin_item(f: dict[str, Any]) -> bool:
    return _s(f.get("c_name")).startswith("[관리자]") or _s(f.get("c_useyn")).lower() == "n"


def _facility_public(f: dict[str, Any], category: str = "") -> dict[str, Any]:
    unit = _int(f.get("c_unit_time")) or 60
    max_units = _int(f.get("c_max_count")) or 0
    price = _int(f.get("c_unit_price")) or 0
    out: dict[str, Any] = {
        "facility": _int(f.get("c_facility_idx")),
        "name": _s(f.get("c_name")),
        "category": _s(f.get("c_category_name")) or category,
        "category_id": _int(f.get("c_facility_category_idx")),
        "open": _s(f.get("c_start_time")),
        "close": _s(f.get("c_end_time")),
        "unit_minutes": unit,
        "max_minutes_per_booking": max_units * unit if max_units else None,
        "min_people": _int(f.get("c_member_count")),
        "booking_cycle": _s(f.get("reservation_period")) or _PERIOD_LABEL.get(_s(f.get("c_reservation_period")), ""),
        "booking_window": " ~ ".join(x for x in (_s(f.get("reservation_start")) or _window_end(f, "start"), _s(f.get("reservation_end")) or _window_end(f, "end")) if x),
        "limit": " ".join(x for x in (_s(f.get("limit_period")) or _LIMIT_LABEL.get(_s(f.get("c_limit_period")), ""), f"{_int(f.get('c_limit_count'))}회" if _int(f.get("c_limit_count")) else "") if x),
        "weekend": _s(f.get("c_weekend")).lower() == "y",
        "lottery": _s(f.get("c_lottery")).lower() == "y",
        "fee": "무료" if price == 0 else f"{price:,}원/{unit}분",
        "url": f"{ATHLETICS}/facility/list?mode=view&facility_idx={_int(f.get('c_facility_idx'))}",
    }
    info = _strip_tags(_s(f.get("c_information")))
    if info and info.lower() not in ("test",):
        out["notice"] = info[:1500]
    return out


def _facilities_raw(c: Any, category: int | None = None) -> list[dict[str, Any]]:
    cache = getattr(c, "_sports_facilities", None)
    if not isinstance(cache, dict):
        cache = {}
        try:
            setattr(c, "_sports_facilities", cache)
        except Exception:
            pass
    cats = _categories(c)
    ids = [category] if category is not None else list(cats)
    out = []
    for cid in ids:
        if cid not in cache:
            resp = c.get_json(RESERVATION_PATH, {"mode": "facilitylist", "category_idx": cid, "ajax": "y"})
            if isinstance(resp, dict) and _int(resp.get("errcode")):
                resp = {"datalist": []}
            items = [dict(x, _category=cats.get(cid, "")) for x in ((resp or {}).get("datalist") or []) if isinstance(x, dict)]
            cache[cid] = items
        out += cache[cid]
    return out


def _find_category(c: Any, category: Any) -> int | None:
    raw = _s(category)
    if not raw:
        return None
    cats = _categories(c)
    if raw.isdigit():
        if int(raw) in cats:
            return int(raw)
        raise security.InputValidationError(f"{raw}번 시설 분류는 없어. 분류: " + ", ".join(f"{k}({v})" for k, v in cats.items()))
    hits = [k for k, v in cats.items() if _norm(raw) in _norm(v)]
    if len(hits) == 1:
        return hits[0]
    raise security.InputValidationError(f"'{raw}'에 맞는 시설 분류를 하나로 고르지 못했어. 분류: " + ", ".join(f"{k}({v})" for k, v in cats.items()))


def sports_facilities(category: Any = "", query: str = "", *, client: Any = None) -> dict[str, Any]:
    """Every bookable facility of 스포츠진흥원 with hours, min people, booking window and limits (public)."""
    query = _s(query)
    if len(query) > 60 or len(_s(category)) > 40:
        raise security.InputValidationError("검색어가 너무 길어.")
    c = _public_client(client)
    cid = _find_category(c, category)
    items = [_facility_public(f, f.get("_category", "")) for f in _facilities_raw(c, cid) if not _is_admin_item(f)]
    if query:
        words = [_norm(w) for w in query.split() if _norm(w)]
        items = [x for x in items if all(w in _norm(f"{x['name']} {x['category']}") for w in words)]
    cats = _categories(c)
    return {
        "ok": True,
        "source": f"{ATHLETICS}/facility/list",
        "categories": [{"id": k, "name": v} for k, v in cats.items()],
        "count": len(items),
        "facilities": items,
        "notes": [
            "모든 시설은 최소 예약 인원 이상의 사용자 정보(재학생·재직 교직원)를 넣고 인증받아야 하고, 체육시설 사용수칙 준수 서약이 필요해.",
            "날짜별 예약 가능 여부는 \ue000sports_calendar\ue001, 시간대별 빈 시간은 \ue000sports_slots\ue001로 봐. 예약은 \ue000sports_login\ue001 후 \ue000sports_book\ue001.",
        ],
    }


def _resolve_facility(c: Any, facility: Any) -> tuple[int, dict[str, Any] | None]:
    raw = _s(facility)
    if not raw:
        raise security.InputValidationError("시설(facility)을 줘. 번호나 이름 (\ue000sports_facilities\ue001에서 확인).")
    if len(raw) > 60:
        raise security.InputValidationError("시설 이름이 너무 길어.")
    if raw.isdigit():
        return int(raw), None
    items = [f for f in _facilities_raw(c) if not _is_admin_item(f)]
    words = [_norm(w) for w in raw.split() if _norm(w)]
    hits = [f for f in items if all(w in _norm(f"{f.get('c_name')} {f.get('c_category_name') or f.get('_category')}") for w in words)]
    exact = [f for f in hits if _norm(_s(f.get("c_name"))) == _norm(raw)]
    if len(exact) == 1:
        hits = exact
    if len(hits) == 1:
        return int(hits[0]["c_facility_idx"]), hits[0]
    if not hits:
        raise security.InputValidationError(f"'{raw}'에 맞는 시설이 없어. \ue000sports_facilities\ue001에서 번호를 골라 줘.")
    names = ", ".join(f"{f.get('c_facility_idx')}({_s(f.get('c_name'))})" for f in hits[:10])
    raise security.InputValidationError(f"'{raw}'에 맞는 시설이 여럿이야: {names}. 번호로 줘.")


_KIND_LABEL = {"r": "고정 일정(수업·정기 대관 등)", "n": "개인·단체 예약"}


def _day_public(d: dict[str, Any]) -> dict[str, Any]:
    bookings = []
    for b in d.get("datalist") or []:
        if not isinstance(b, dict):
            continue
        # Whitelist: times and kind only. c_name / c_department (other people) are never copied.
        bookings.append({"start": _s(b.get("c_start_time")), "end": _s(b.get("c_end_time")), "kind": _KIND_LABEL.get(_s(b.get("c_reservation_type")), "예약")})
    bookings.sort(key=lambda x: x["start"])
    return {
        "date": _s(d.get("date")),
        "weekday": "일월화수목금토"[(_int(d.get("dayofweek")) or 1) - 1] if 1 <= (_int(d.get("dayofweek")) or 0) <= 7 else "",
        "bookable": _s(d.get("can_reservation")).lower() == "y",
        "booked_count": len(bookings) if bookings else (_int(d.get("reservation_count")) or 0),
        "booked": bookings,
    }


def _calendar_raw(c: Any, idx: int, first: dt.date) -> dict[str, Any]:
    resp = _check_errcode(c.get_json(RESERVATION_PATH, {"mode": "calendar", "target_date": first.isoformat(), "facility_idx": idx, "ajax": "y"}), "달력")
    cal = resp.get("calendar")
    if not isinstance(cal, dict):
        raise RuntimeError("스포츠진흥원 달력 응답에 달력이 없어.")
    return cal


def _calendar_days(cal: dict[str, Any], *, month_only: bool = True) -> list[dict[str, Any]]:
    days = []
    for w in cal.get("weeklist") or []:
        for d in (w or {}).get("week") or []:
            if isinstance(d, dict) and (not month_only or _s(d.get("curmonth")).lower() != "n"):
                days.append(d)
    return days


def sports_calendar(facility: Any, *, month: str = "", bookable_only: bool = False, client: Any = None) -> dict[str, Any]:
    """Month calendar of one facility: bookable days and how many bookings each day has (times only, public)."""
    c = _public_client(client)
    today = _now().date()
    first = _parse_month(month, today)
    idx, f = _resolve_facility(c, facility)
    cal = _calendar_raw(c, idx, first)
    raw_days = _calendar_days(cal)
    days = [_day_public(d) for d in raw_days]
    name = _s((f or {}).get("c_name"))
    if not name:
        for d in raw_days:
            for b in d.get("datalist") or []:
                if isinstance(b, dict) and b.get("c_facility_name"):
                    name = _s(b.get("c_facility_name"))
                    break
            if name:
                break
    if bookable_only:
        days = [d for d in days if d["bookable"]]
    bookable = [d["date"] for d in days if d["bookable"]]
    return {
        "ok": True,
        "facility": idx,
        "name": name,
        "month": f"{_s(cal.get('year')) or first.year}-{int(_s(cal.get('month')) or first.month):02d}",
        "bookable_dates": bookable,
        "days": days,
        "notes": [
            "예약 가능(bookable) 날짜에만 예약할 수 있어. 2주 단위로 열리는 시설은 예약 기간(booking_window)에 다음 2주가 열려.",
            "다른 사람의 예약은 시간과 종류만 보여 주고 이름·소속은 넣지 않았어.",
        ],
        "url": f"{ATHLETICS}/facility/list?mode=view&facility_idx={idx}",
    }


def _timelist(c: Any, idx: int, day: dt.date) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    resp = _check_errcode(c.get_json(RESERVATION_PATH, {"mode": "timelist", "facility_idx": idx, "date": day.isoformat(), "ajax": "y"}), "시간표")
    slots = []
    for s in resp.get("datalist") or []:
        if not isinstance(s, dict):
            continue
        slots.append({
            "start": _slot_clock(_s(s.get("stime"))),
            "end": _slot_clock(_s(s.get("etime"))),
            "free": _s(s.get("used")).lower() != "y",
            "value": _s(s.get("value")),
        })
    fac = resp.get("facility") if isinstance(resp.get("facility"), dict) else {}
    return slots, fac


def _day_bookable(c: Any, idx: int, day: dt.date) -> bool | None:
    try:
        cal = _calendar_raw(c, idx, day.replace(day=1))
    except Exception:
        return None
    for d in _calendar_days(cal, month_only=False):
        if _s(d.get("date")) == day.isoformat():
            return _s(d.get("can_reservation")).lower() == "y"
    return None


def sports_slots(facility: Any, *, date: str = "", free_only: bool = False, client: Any = None) -> dict[str, Any]:
    """Hourly slots of one facility on one date and whether each is free (public)."""
    c = _public_client(client)
    today = _now().date()
    day = _parse_date(date, today)
    idx, f = _resolve_facility(c, facility)
    slots, fac = _timelist(c, idx, day)
    if not slots and not fac:
        raise security.InputValidationError(f"{idx}번 시설의 시간표가 없어. 시설 번호를 \ue000sports_facilities\ue001에서 확인해 줘.")
    info = _facility_public(fac or f or {}, "") if (fac or f) else {}
    bookable = _day_bookable(c, idx, day)
    shown = [s for s in slots if s["free"]] if free_only else slots
    out: dict[str, Any] = {
        "ok": True,
        "facility": idx,
        "name": info.get("name", ""),
        "date": day.isoformat(),
        "bookable_date": bookable,
        "free_count": sum(1 for s in slots if s["free"]),
        "slots": [{k: v for k, v in s.items() if k != "value"} for s in shown],
        "rules": {k: info.get(k) for k in ("open", "close", "unit_minutes", "max_minutes_per_booking", "min_people", "booking_window", "limit", "fee") if k in info},
    }
    notes = []
    if bookable is False:
        notes.append("이 날짜는 지금 예약할 수 없는 날이야 (예약 기간 밖이거나 막힌 날). 빈 시간이 있어도 예약이 안 돼.")
    notes.append("예약은 \ue000sports_book\ue001(로그인 필요)으로 해. 최소 인원 이상 함께 쓰는 사람 정보와 사용수칙 서약이 필요해.")
    out["notes"] = notes
    return out


# ---------------------------------------------------------------------------
# Login: Pass-Ni Smart Login phone approval (site's own login)
# ---------------------------------------------------------------------------


def _read_state() -> dict[str, Any] | None:
    st = paths.read_private_json(_session_file())
    return st if isinstance(st, dict) else None


def session_id(state: dict[str, Any] | None = None) -> str:
    """Which sports-site login is saved, without its secrets: a digest of its cookies ("" for none)."""
    import hashlib

    st = _read_state() if state is None else state
    if not st or st.get("stage") != "logged_in":
        return ""
    parts = sorted(f"{c.get('name')}={c.get('value')}" for c in st.get("cookies") or [] if isinstance(c, dict))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:16]


def _write_state(state: dict[str, Any]) -> None:
    with paths.login_state_lock():  # the lock a command's start reads every login under
        paths.write_private_json(_session_file(), state)


def _drop_state() -> None:
    with paths.login_state_lock():
        try:
            _session_file().unlink()
        except OSError:
            pass


def _csrf_from_login_page(html_text: str) -> str:
    m = re.search(r'id="csrftoken"[^>]*value="([0-9a-fA-F]{16,128})"', html_text or "") or re.search(
        r'name="csrftoken"[^>]*value="([0-9a-fA-F]{16,128})"', html_text or ""
    )
    return m.group(1) if m else ""


def _is_logged_in_page(html_text: str) -> bool | None:
    m = re.search(r"var\s+isLogin\s*=\s*(true|false)", html_text or "")
    if m:
        return m.group(1) == "true"
    if any(x in (html_text or "") for x in _LOGIN_PAGE_MARKERS):
        return False
    return None


def _valid_user_id(user_id: Any) -> str:
    uid = _s(user_id)
    if not uid:
        raise security.InputValidationError("서울대 통합 아이디(user_id)를 줘. 학생에게 직접 물어봐야 해.")
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,40}", uid):
        raise security.InputValidationError("아이디 형식이 이상해 (영문·숫자·._- 2~40자).")
    return uid


def sports_login(user_id: str, *, client: Any = None) -> dict[str, Any]:
    """Ask the site to push a login approval to the student's Pass-Ni Smart Login app (no password)."""
    uid = _valid_user_id(user_id)
    c = client if client is not None else SiteClient(ATHLETICS)
    page = c.get_html(LOGIN_PATH)
    token = _csrf_from_login_page(page)
    if not token:
        raise RuntimeError("스포츠진흥원 로그인 화면에서 보안 토큰을 찾지 못했어. 사이트 구조가 바뀌었을 수 있어.")
    resp = c.post(LOGIN_PATH, {"md": "reqmobileauthtoken", "user_id": uid, "csrftoken": token}, referer=ATHLETICS + LOGIN_PATH)
    if not isinstance(resp, dict):
        raise RuntimeError("스포츠진흥원 로그인 응답을 알아보지 못했어.")
    if not resp.get("result"):
        code = _s(resp.get("error_code"))
        msg = LOGIN_ERRORS.get(code, f"모바일 인증 요청이 거절됐어 [{code or '이유 없음'}].")
        out = {"ok": False, "status": "rejected", "error_code": code, "message": msg}
        if code == "ESY007":
            out["help"] = MOBILE_REGISTER_HELP
        return out
    number = _s(resp.get("crtfc_no"))
    started = int(time.time())
    _write_state({
        "stage": "pending",
        "csrftoken": token,
        "cookies": c.cookies(),
        "started_at": started,
        "expires_at": started + PUSH_TIMEOUT_SEC,
    })
    return {
        "ok": True,
        "status": "waiting_for_phone",
        "number": number,
        "expires_in_sec": PUSH_TIMEOUT_SEC,
        "message": (
            f"학생 휴대폰의 Pass-Ni Smart Login 앱에 알림을 보냈어. 앱을 열고 화면에 나온 번호 중 {number}을(를) 고른 뒤 "
            "생체·패턴·PIN으로 승인해 달라고 해. 3분 안에 해야 하고, 승인했으면 \ue000sports_login_check\ue001를 불러."
        ),
        "verified": False,
    }


def sports_login_check(*, wait_sec: int = 0, client: Any = None, sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Check whether the student approved the phone login; on success keep the site cookies (0600)."""
    st = _read_state()
    if not st:
        return {"ok": False, "status": "not_started", "message": "진행 중인 로그인이 없어. \ue000sports_login\ue001부터 불러 줘."}
    if st.get("stage") == "logged_in":
        return {"ok": True, "status": "logged_in", "message": "이미 스포츠진흥원 사이트에 로그인돼 있어."}
    if int(time.time()) > int(st.get("expires_at") or 0) + 30:
        _drop_state()
        return {"ok": False, "status": "expired", "message": LOGIN_ERRORS["E004"]}
    c = client if client is not None else SiteClient(ATHLETICS, cookies=st.get("cookies") or [])
    wait_sec = max(0, min(int(wait_sec or 0), 90))
    deadline = time.time() + wait_sec
    while True:
        resp = c.post(LOGIN_PATH, {"md": "loginmobilauth", "csrftoken": _s(st.get("csrftoken"))}, referer=ATHLETICS + LOGIN_PATH)
        if not isinstance(resp, dict):
            raise RuntimeError("스포츠진흥원 로그인 확인 응답을 알아보지 못했어.")
        if resp.get("result"):
            break
        code = _s(resp.get("error_code"))
        if code == "EAU025":
            if time.time() + 3 <= deadline:
                sleep(3.0)
                continue
            return {"ok": True, "status": "waiting_for_phone", "message": LOGIN_ERRORS[code] + " 승인한 뒤 다시 \ue000sports_login_check\ue001를 불러 줘."}
        _drop_state()
        out = {"ok": False, "status": "failed", "error_code": code, "message": LOGIN_ERRORS.get(code, f"로그인에 실패했어 [{code or '이유 없음'}].")}
        if code == "EZ07":
            out["status"] = "needs_site_membership"
            out["message"] += " 학생이 사이트에서 직접 진행한 뒤 다시 \ue000sports_login\ue001을 불러 줘."
        return out
    confirmed: bool | None = None
    try:
        confirmed = _is_logged_in_page(c.get_html("/"))
    except Exception:
        confirmed = None
    if confirmed is False:
        _drop_state()
        return {"ok": False, "status": "failed", "message": "승인은 됐다고 했는데 사이트 첫 화면이 여전히 로그아웃 상태야. \ue000sports_login\ue001부터 다시 해 줘."}
    _write_state({"stage": "logged_in", "cookies": c.cookies(), "saved_at": int(time.time())})
    return {
        "ok": True,
        "status": "logged_in",
        "logged_in_confirmed": bool(confirmed),
        "message": "스포츠진흥원 체육시설 예약 사이트에 로그인했어. 이제 \ue000sports_book\ue001, \ue000sports_my_reservations\ue001를 쓸 수 있어.",
        "verified": False,
    }


def sports_logout_local() -> dict[str, Any]:
    """Forget the saved site cookies (local only; sends nothing)."""
    existed = _session_file().exists()
    _drop_state()
    return {"ok": True, "removed": existed, "message": "저장된 스포츠진흥원 로그인 정보를 지웠어." if existed else "저장된 스포츠진흥원 로그인 정보가 없었어."}


def _authed_client(client: Any = None) -> Any:
    if client is not None:
        return client
    st = _read_state()
    if not st or st.get("stage") != "logged_in" or not st.get("cookies"):
        raise auth.AuthRequiredError(RELOGIN_MESSAGE)
    # the sports site's own login saved when the command started: a booking checked under one
    # student's login is never sent under another's saved meanwhile
    from . import sso

    sso.current().hold_value("sports_session", session_id(st))
    return SiteClient(ATHLETICS, cookies=st.get("cookies") or [])


def _authed_html(c: Any, path: str, params: dict[str, Any] | None = None) -> str:
    text = c.get_html(path, params)
    if _is_logged_in_page(text) is False or any(m in text for m in _LOGIN_PAGE_MARKERS):
        _drop_state()
        raise auth.AuthRequiredError(RELOGIN_MESSAGE)
    return text


# ---------------------------------------------------------------------------
# Logged-in pages: generic form / table readers (shapes unverified)
# ---------------------------------------------------------------------------


def _attrs(tag: str) -> dict[str, str]:
    return {k.lower(): html_lib.unescape(v if v is not None else (v2 or "")) for k, v, v2 in re.findall(r'([\w:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', tag)}


_FIELD_RE = re.compile(
    r"<(input)\b([^>]*)>|<(select)\b([^>]*)>(.*?)</select\s*>|<(textarea)\b([^>]*)>(.*?)</textarea\s*>", re.S | re.I)


def _has_attr(attr_text: str, name: str) -> bool:
    return bool(re.search(r"(?:^|\s)" + re.escape(name) + r"(?:\s*=|\s|/|$)", attr_text, re.I))


def parse_forms(html_text: str) -> list[dict[str, Any]]:
    """Every <form> with its action, its raw method attribute, its data-precheck/data-callback and its fields
    in document order (HTML comments skipped), each as the page holds it: name, type, value (a select's
    selected option, else its first; a textarea's text), checked, disabled, required, title, label and the
    zFormUtil check attributes (email, number, date, maxbyte)."""
    forms = []
    src = re.sub(r"<!--.*?-->", "", html_text or "", flags=re.S)
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", src, re.S | re.I):
        a = _attrs(m.group(1))
        body = m.group(2)
        labels = {}
        for lm in re.finditer(r'<label\b[^>]*for="([^"]+)"[^>]*>(.*?)</label>', body, re.S | re.I):
            labels[lm.group(1)] = _strip_tags(lm.group(2))
        fields = []
        for im in _FIELD_RE.finditer(body):
            tag = (im.group(1) or im.group(3) or im.group(6)).lower()
            raw = im.group(2) if tag == "input" else im.group(4) if tag == "select" else im.group(7)
            fa = _attrs(raw)
            name = fa.get("name", "")
            if not name:
                continue
            if tag == "select":
                opts = []
                for om in re.finditer(r"<option\b([^>]*)>(.*?)(?=<option\b|</select|$)", im.group(5), re.S | re.I):
                    oa = _attrs(om.group(1))
                    val = oa["value"] if "value" in oa else re.sub(r"\s+", " ", _strip_tags(om.group(2))).strip()
                    opts.append({"value": val, "selected": _has_attr(om.group(1), "selected"),
                                 "disabled": _has_attr(om.group(1), "disabled")})
                pick = next((o for o in opts if o["selected"]), opts[0] if opts else None)
                ftype, value = "select", (pick["value"] if pick else "")
            elif tag == "textarea":
                ftype, value = "textarea", html_lib.unescape(im.group(8)).lstrip("\n")
            else:
                ftype, value = (fa.get("type") or "text").lower(), fa.get("value", "")
            entry: dict[str, Any] = {"name": name, "type": ftype, "value": value,
                                     "checked": ftype in ("checkbox", "radio") and _has_attr(raw, "checked")}
            if tag == "select":
                entry["options"] = [o["value"] for o in opts]
            if _has_attr(raw, "disabled"):
                entry["disabled"] = True
            if _has_attr(raw, "required"):
                entry["required"] = True
            for k in ("email", "number", "date"):
                if _has_attr(raw, k):
                    entry[k] = True
            if fa.get("maxbyte", "").isdigit():
                entry["maxbyte"] = int(fa["maxbyte"])
            if fa.get("title"):
                entry["title"] = fa["title"]
            if fa.get("id") in labels:
                entry["label"] = labels[fa["id"]]
            fields.append(entry)
        forms.append({
            "name": a.get("name", ""), "id": a.get("id", ""), "action": a.get("action", ""),
            "method": (a.get("method") or "get").lower(), "method_attr": a.get("method"),
            "precheck": a.get("data-precheck", ""), "callback": a.get("data-callback", ""),
            "fields": fields, "text": _strip_tags(body)[:3000],
        })
    return forms


def parse_tables(html_text: str) -> list[dict[str, Any]]:
    """Tables as header + rows, with rowspan/colspan expanded. Personal columns are dropped by callers."""
    out = []
    for tm in re.finditer(r"<table\b[^>]*>(.*?)</table>", html_text or "", re.S | re.I):
        body = tm.group(1)
        cap = re.search(r"<caption\b[^>]*>(.*?)</caption>", body, re.S | re.I)
        grid: list[list[str]] = []
        links: list[list[str]] = []
        pending: dict[int, tuple[str, int]] = {}
        for rm in re.finditer(r"<tr\b[^>]*>(.*?)</tr>", body, re.S | re.I):
            row: list[str] = []
            row_links: list[str] = []
            cells = re.findall(r"<(t[hd])\b([^>]*)>(.*?)</t[hd]>", rm.group(1), re.S | re.I)
            col = 0
            ci = 0
            while ci < len(cells) or col in pending:
                if col in pending:
                    text, left = pending[col]
                    row.append(text)
                    if left <= 1:
                        del pending[col]
                    else:
                        pending[col] = (text, left - 1)
                    col += 1
                    continue
                _tag, attr, inner = cells[ci]
                ci += 1
                ca = _attrs(attr)
                text = re.sub(r"\s+", " ", _strip_tags(inner)).strip()
                row_links += re.findall(r"""(?:href|onclick)\s*=\s*["']([^"']+)["']""", inner)
                span = max(1, min(_int(ca.get("colspan")) or 1, 20))
                rspan = max(1, min(_int(ca.get("rowspan")) or 1, 60))
                for _ in range(span):
                    if rspan > 1:
                        pending[col] = (text, rspan - 1)
                    row.append(text)
                    col += 1
            if row:
                grid.append(row)
                links.append(row_links)
        if grid:
            out.append({"caption": _strip_tags(cap.group(1)) if cap else "", "rows": grid, "links": links})
    return out


def _personal_cols(rows: list[list[str]]) -> set[int]:
    header = rows[0] if rows else []
    return {i for i, h in enumerate(header) if _PERSONAL_HEADER.search(h or "")}


def _clean_row(row: list[str], drop: set[int]) -> list[str]:
    return [_scrub(v) for i, v in enumerate(row) if i not in drop]


def _clean_table(t: dict[str, Any]) -> dict[str, Any]:
    drop = _personal_cols(t["rows"])
    return {"caption": t.get("caption", ""), "rows": [_clean_row(r, drop) for r in t["rows"]]}


_CANCEL_HINT = re.compile(r"cancel|취소|del", re.I)


def sports_my_reservations(*, client: Any = None) -> dict[str, Any]:
    """My reservations from the site's my page (shape unverified; personal columns removed)."""
    c = _authed_client(client)
    text = _authed_html(c, "/mypage")
    tables = parse_tables(text)
    items = []
    for t in tables:
        clean = _clean_table(t)
        items.append(clean)
    cancel_links = []
    for t in tables:
        drop = _personal_cols(t["rows"])
        for row, links in zip(t["rows"], t.get("links") or []):
            for ln in links:
                if _CANCEL_HINT.search(ln):
                    ids = re.findall(r"\d{2,}", ln)
                    cancel_links.append({"reservation": ids[-1] if ids else "", "row": _clean_row(row, drop)[:8]})
    return {
        "ok": True,
        "tables": items,
        "cancel_candidates": cancel_links,
        "verified": False,
        "notes": [
            "내 예약 화면의 구조는 로그인 없이는 확인할 수 없어서, 사이트 표를 그대로 읽고 이름·학번·연락처 같은 칸은 뺐어 (확인 안 된 형식).",
            "취소는 \ue000sports_cancel\ue001로 해. 사이트 화면에 있는 취소 버튼을 그대로 따라 보내.",
        ],
    }


# ---------------------------------------------------------------------------
# Booking (shape read from the logged-in form at run time; unverified)
# ---------------------------------------------------------------------------


def _norm_confirm(confirm: Any) -> set[str]:
    if confirm in (None, ""):
        return set()
    if isinstance(confirm, str):
        confirm = [x for x in re.split(r"[,\s]+", confirm) if x]
    if not isinstance(confirm, (list, tuple, set)):
        raise security.InputValidationError("confirm은 확인한 항목 id 목록으로 줘.")
    out = set()
    for x in confirm:
        v = _s(x)
        if len(v) > 80:
            raise security.InputValidationError("확인 항목 id가 너무 길어.")
        if v:
            out.add(v)
    return out


def _parse_members(members: Any) -> list[dict[str, str]]:
    if not members:
        return []
    if not isinstance(members, list) or len(members) > 30:
        raise security.InputValidationError("members는 30명 이하의 목록으로 줘.")
    out = []
    for m in members:
        if not isinstance(m, dict):
            raise security.InputValidationError('members 항목은 {"name": "이름", "student_id": "학번"}으로 줘.')
        name = _s(m.get("name"))
        sid = _s(m.get("student_id"))
        if not name or len(name) > 40 or not sid or not re.fullmatch(r"[0-9A-Za-z-]{4,20}", sid):
            raise security.InputValidationError("동반 이용자 이름과 학번(또는 사번)을 제대로 줘.")
        out.append({"name": name, "student_id": sid})
    return out


def _pick_slots(slots: list[dict[str, Any]], start_min: int, minutes: int) -> list[dict[str, Any]]:
    want_end = start_min + minutes
    chosen = [s for s in slots if _clock_min(s["start"]) >= start_min and _clock_min(s["end"] if s["end"] != "00:00" else "24:00") <= want_end]
    covered = sum(_clock_min(s["end"] if s["end"] != "00:00" else "24:00") - _clock_min(s["start"]) for s in chosen)
    if not chosen or _clock_min(chosen[0]["start"]) != start_min or covered != minutes:
        raise security.InputValidationError("그 시각·시간에 맞는 시간 칸이 없어. \ue000sports_slots\ue001에서 시작 시각을 확인해 줘.")
    for a, b in zip(chosen, chosen[1:]):
        if a["end"] != b["start"]:
            raise security.InputValidationError("고른 시간이 이어지지 않아.")
    busy = [s for s in chosen if not s["free"]]
    if busy:
        raise security.InputValidationError("이미 예약된 시간이 있어: " + ", ".join(f"{s['start']}~{s['end']}" for s in busy))
    return chosen


_SLOT_FIELD = re.compile(r"time|unit|slot|value|rsv|reserv", re.I)
_MEMBER_NAME_FIELD = re.compile(r"name|nm", re.I)
_MEMBER_ID_FIELD = re.compile(r"hakbun|stdno|std_no|student|num|no\b|_no|sabun|userid|user_id|member_id", re.I)


def _booking_form(forms: list[dict[str, Any]]) -> dict[str, Any] | None:
    best = None
    for f in forms:
        score = 0
        names = " ".join(x["name"] for x in f["fields"])
        if "facility_idx" in names:
            score += 2
        if re.search(r"date", names):
            score += 1
        if any(x["type"] == "checkbox" for x in f["fields"]):
            score += 1
        if re.search(r"login|search", f["name"] + f["id"], re.I):
            score -= 5
        if best is None or score > best[0]:
            best = (score, f)
    return best[1] if best and best[0] > 0 else None


def _form_public(f: dict[str, Any]) -> dict[str, Any]:
    return {
        "action": f.get("action"),
        "method": f.get("method"),
        "fields": [
            {k: (v if k != "value" or x["type"] in ("hidden", "checkbox", "radio") else ("(값 있음)" if v else "")) for k, v in x.items()}
            for x in f.get("fields") or []
            if not _PERSONAL_HEADER.search(x.get("label", ""))
        ],
    }


_UNSENT_TYPES = ("submit", "button", "image", "reset", "file")


def _js_bytes(text: str) -> int:
    """zenda String.getByte: the length plus one per character `escape` writes as %uXXXX."""
    return sum(1 if ord(ch) <= 0xFF else 2 if ord(ch) <= 0xFFFF else 4 for ch in text)


def _js_is_number(text: str) -> bool:
    """zenda String.isNumber."""
    v = text.strip()
    if v.find("+") > 0 or v.find("-") > 0:
        return False
    v = v.replace(".", "", 1).replace(",", "").replace("-", "", 1).replace("+", "", 1)
    return not v or bool(re.fullmatch(r"[0-9]+", v))


def _form_check(fields: list[dict[str, Any]], sent: list[tuple[dict[str, Any], str]]) -> list[str]:
    """zFormUtil.formcheck on the values about to go: required, email, number and maxbyte, for every enabled
    field (the page stops at the first failure; here every failure is listed)."""
    probs = []
    sent_ids = {id(f): v for f, v in sent}
    checked_radio = {f["name"] for f, _v in sent if f["type"] == "radio"}
    for f in fields:
        if f.get("disabled"):
            continue
        if f["type"] in ("checkbox", "radio"):
            val = sent_ids.get(id(f), "")
        else:
            val = sent_ids.get(id(f), _s(f.get("value")))
        title = f.get("title") or f.get("label") or f["name"]
        if f.get("required"):
            if f["type"] == "radio":
                ok = f["name"] in checked_radio
            elif f["type"] == "checkbox":
                ok = id(f) in sent_ids
            else:
                ok = bool(val.strip())
            if not ok:
                probs.append(f"필수 항목 [{title}]이 비어 있어")
        v = val.strip()
        if f.get("email") and v and not re.fullmatch(r".+@.+\..{2,3}", v):
            probs.append(f"[{title}]은 이메일 형식이어야 해")
        if f.get("number") and not _js_is_number(val):
            probs.append(f"[{title}]은 숫자만 돼")
        if f.get("maxbyte") and _js_bytes(val) > f["maxbyte"]:
            probs.append(f"[{title}]은 {f['maxbyte']}바이트 이하여야 해")
    return probs


def _precheck_body(page: str, name: str) -> str:
    """The source of the page's `window[name]` precheck function, if the page defines it inline."""
    if not name or not re.fullmatch(r"[A-Za-z_$][\w$]{0,60}", name):
        return ""
    m = re.search(r"function\s+" + re.escape(name) + r"\s*\(|\b" + re.escape(name) + r"\s*=\s*function\s*\(", page or "")
    if not m:
        return ""
    i = page.find("{", m.end())
    depth = 0
    for j in range(i, min(len(page), i + 20000)):
        if page[j] == "{":
            depth += 1
        elif page[j] == "}":
            depth -= 1
            if depth == 0:
                return page[m.start(): j + 1]
    return page[m.start(): i + 2000]


_FIELD_WRITE = re.compile(r"""\.val\(\s*[^)\s]|\.prop\(\s*['"](?:checked|value)|\.attr\(\s*['"](?:checked|value)['"]\s*,|\.(?:checked|value)\s*=[^=]""")


def _form_request(form: dict[str, Any], plan: dict[str, Any], mem: list[dict[str, str]], given: set[str], *,
                  idx: int, day: dt.date, page: str) -> dict[str, Any]:
    """The request the page's form sends, built like the site's own scripts: zenda-site.js submits
    `form[name='ajaxform']` through `submitAjax` with `$(form).serialize()` (document order; disabled,
    unchecked and file/button fields left out; line breaks as CRLF) by the form's method, and adds
    `ajax=y` only when that method is exactly "GET"; any other form is a normal browser submit."""
    slot_vals = set(plan["slot_values"])
    fields = form["fields"]
    name_fields = [x for x in fields if x["type"] in ("text", "input") and _MEMBER_NAME_FIELD.search(x["name"]) and not _MEMBER_ID_FIELD.search(x["name"])]
    id_fields = [x for x in fields if x["type"] in ("text", "input") and _MEMBER_ID_FIELD.search(x["name"])]
    sent: list[tuple[dict[str, Any], str]] = []
    ni = ii = 0
    for x in fields:
        n, t, v = x["name"], x["type"], _s(x.get("value"))
        if x.get("disabled") or t in _UNSENT_TYPES:
            continue
        if t in ("checkbox", "radio"):
            if re.fullmatch(r"\d+(,\d+)*", v) and (_SLOT_FIELD.search(n) or v in slot_vals):
                if v in slot_vals:
                    sent.append((x, v))
                continue
            if t == "checkbox" and (f"box:{n}" in given or (x.get("checked") and not x.get("required"))):
                sent.append((x, v or "on"))
            elif t == "radio" and x.get("checked"):
                sent.append((x, v or "on"))
            continue
        if t == "select" and not x.get("options"):
            continue  # jQuery: a select without options has no value
        if any(x is f for f in name_fields):
            v = mem[ni]["name"] if ni < len(mem) else v
            ni += 1
        elif any(x is f for f in id_fields):
            v = mem[ii]["student_id"] if ii < len(mem) else v
            ii += 1
        sent.append((x, v))
    pairs = [(f["name"], re.sub(r"\r?\n", "\r\n", v)) for f, v in sent]
    out: dict[str, Any] = {"pairs": pairs, "problems": _form_check(fields, sent), "precheck_note": "", "error": None}
    if len(mem) > max(len(name_fields), len(id_fields)):
        out["problems"].append(f"예약 양식의 동반 이용자 칸은 {max(len(name_fields), len(id_fields))}명분인데 members가 {len(mem)}명이야")
    if not any(v in slot_vals for _n, v in pairs):
        out["error"] = ("slot_field_unknown", "예약 양식에서 시간 칸 입력을 찾지 못해서 보내지 않았어 (사이트 구조 확인 필요).")
    action = form.get("action") or RESERVATION_PATH
    ap = urllib.parse.urlparse(urllib.parse.urljoin(f"{ATHLETICS}{RESERVATION_PATH}?mode=form&facility_idx={idx}&date={day.isoformat()}", action))
    if (ap.hostname or "").lower() != _ATH_HOST:
        out["error"] = ("bad_action", "예약 양식이 다른 사이트로 보내게 돼 있어서 보내지 않았어.")
    ajax = form.get("name") == "ajaxform"
    raw_method = form.get("method_attr")
    method = (raw_method or "GET").upper()
    if ajax and raw_method == "GET":
        pairs.append(("ajax", "y"))
    out.update(method=method, path=ap.path + (("?" + ap.query) if ap.query else ""), want="json" if ajax else "html")
    if ajax and form.get("precheck"):
        body = _precheck_body(page, form["precheck"])
        if not body:
            out["precheck_note"] = f"사이트가 보내기 전에 부르는 검사 함수({form['precheck']})의 내용을 화면에서 찾지 못했어."
            out["error"] = out["error"] or ("precheck_unknown", out["precheck_note"] + " 그 검사를 재현할 수 없어서 보내지 않았어. 사이트에서 직접 예약해 줘.")
        elif _FIELD_WRITE.search(body):
            out["precheck_note"] = f"사이트의 보내기 전 검사 함수({form['precheck']})가 양식 값을 바꿔."
            out["error"] = out["error"] or ("precheck_unknown", out["precheck_note"] + " 그 값을 재현할 수 없어서 보내지 않았어. 사이트에서 직접 예약해 줘.")
        else:
            alerts = re.findall(r"alert\(\s*['\"](.*?)['\"]\s*\)", body)
            out["precheck_note"] = (f"사이트가 보내기 전에 {form['precheck']} 검사를 해 (양식 값은 바꾸지 않아)."
                                    + (" 그 검사의 안내: " + _scrub(" / ".join(alerts))[:300] if alerts else ""))
    return out


def sports_book(
    facility: Any,
    *,
    date: str,
    start: str,
    hours: Any = 1,
    members: Any = None,
    confirm: Any = None,
    execute: bool = False,
    client: Any = None,
    public_client: Any = None,
) -> dict[str, Any]:
    """Book a facility. Preview by default; `execute=True` submits the site's own form (unverified shape)."""
    pc = _public_client(public_client if public_client is not None else client)
    today = _now().date()
    day = _parse_date(date, today)
    start_min = _parse_hhmm(start)
    try:
        minutes = int(round(float(hours) * 60))
    except (TypeError, ValueError):
        raise security.InputValidationError("hours는 숫자로 줘 (예: 1, 2).") from None
    idx, _f = _resolve_facility(pc, facility)
    slots, fac = _timelist(pc, idx, day)
    info = _facility_public(fac or _f or {}, "")
    unit = info.get("unit_minutes") or 60
    if minutes <= 0 or minutes % unit:
        raise security.InputValidationError(f"이 시설은 {unit}분 단위로 예약해.")
    max_min = info.get("max_minutes_per_booking")
    if max_min and minutes > max_min:
        raise security.InputValidationError(f"이 시설은 한 번에 최대 {max_min}분까지 예약할 수 있어.")
    chosen = _pick_slots(slots, start_min, minutes)
    bookable = _day_bookable(pc, idx, day)
    if bookable is False:
        raise security.InputValidationError(f"{day.isoformat()}은 지금 예약할 수 없는 날이야 (예약 기간: {info.get('booking_window') or '사이트 확인'}).")
    mem = _parse_members(members)
    min_people = info.get("min_people") or 1
    problems = []
    if len(mem) + 1 < min_people:
        problems.append(f"최소 {min_people}명이 필요해: 본인 말고 {min_people - 1}명 이상을 members에 넣어 줘 (지금 {len(mem)}명).")
    given = _norm_confirm(confirm)
    plan: dict[str, Any] = {
        "facility": idx,
        "name": info.get("name", ""),
        "date": day.isoformat(),
        "start": chosen[0]["start"],
        "end": chosen[-1]["end"],
        "minutes": minutes,
        "slot_values": [s["value"] for s in chosen],
        "members_count": len(mem),
        "min_people": min_people,
        "limit": info.get("limit"),
    }
    out: dict[str, Any] = {"ok": True, "plan": plan, "needs_confirmation": CONFIRM_ITEMS, "verified": False}

    form = None
    form_note = ""
    ac: Any = None
    page = ""
    try:
        ac = _authed_client(client)
        page = _authed_html(ac, RESERVATION_PATH, {"mode": "form", "facility_idx": idx, "date": day.isoformat()})
        form = _booking_form(parse_forms(page))
        if form:
            out["site_form"] = _form_public(form)
            pledge = re.search(r"서약[^\n]{0,40}\n?(.{0,1500})", form.get("text") or "", re.S)
            if pledge:
                out["pledge_text"] = _scrub(pledge.group(0))[:1500]
            extra = [x for x in form["fields"] if x["type"] == "checkbox" and not x.get("disabled")
                     and not re.fullmatch(r"\d+(,\d+)*", x.get("value", ""))]
            for x in extra:
                cid = f"box:{x['name']}"
                if not any(i["id"] == cid for i in out["needs_confirmation"]):
                    out["needs_confirmation"] = out["needs_confirmation"] + [{"id": cid, "text": x.get("label") or x.get("title") or x["name"], "required": bool(x.get("required"))}]
        else:
            form_note = "로그인한 예약 화면에서 예약 양식을 찾지 못했어 (사이트 구조 확인 필요)."
    except auth.AuthRequiredError:
        form_note = "아직 스포츠진흥원 사이트에 로그인하지 않아서 예약 양식은 못 읽었어. 실제로 보내려면 \ue000sports_login\ue001 → \ue000sports_login_check\ue001 먼저."
    if form_note:
        out["form_note"] = form_note

    req = _form_request(form, plan, mem, given, idx=idx, day=day, page=page) if form else None
    if req:
        out["request"] = {"method": req["method"], "path": req["path"], "fields": [n for n, _v in req["pairs"]]}
        if req["problems"]:
            out["form_problems"] = req["problems"]
        if req["precheck_note"]:
            out["precheck_note"] = req["precheck_note"]

    missing = [i["id"] for i in out["needs_confirmation"] if i.get("required") and i["id"] not in given]
    if problems:
        out["problems"] = problems
    if not execute:
        out["status"] = "preview"
        out["note"] = UNVERIFIED_NOTE
        out["message"] = (
            "미리 보기야. 아무것도 보내지 않았어. 학생에게 needs_confirmation 문구를 보여 주고, 학생이 확인한 id만 confirm으로 넘긴 뒤 \ue000execute=true\ue001로 불러."
        )
        return out
    if problems:
        out.update(ok=False, status="invalid", message=" ".join(problems))
        return out
    if missing:
        out.update(ok=False, status="needs_confirmation", missing_confirmations=missing,
                   message="학생 본인이 확인해야 하는 항목이 남아서 보내지 않았어. 문구를 보여 주고 확인한 id를 confirm으로 넘겨.")
        return out
    if not form or not req:
        out.update(ok=False, status="no_form", message=form_note or "예약 양식을 찾지 못해서 보내지 않았어.")
        return out
    if req["error"]:
        out.update(ok=False, status=req["error"][0], message=req["error"][1])
        return out
    if req["problems"]:
        out.update(ok=False, status="form_check_failed",
                   message="사이트 화면이 보내기 전에 막는 입력이 있어서 보내지 않았어: " + "; ".join(req["problems"]))
        return out
    referer = f"{ATHLETICS}{RESERVATION_PATH}?mode=form&facility_idx={idx}&date={day.isoformat()}"
    if req["method"] == "GET":
        resp = (ac.get_json if req["want"] == "json" else ac.get_html)(req["path"], req["pairs"])
    else:
        resp = ac.post(req["path"], req["pairs"], want=req["want"], referer=referer)
    out["status"] = "sent"
    if isinstance(resp, dict):
        err = _int(resp.get("errcode"))
        out["ok"] = not err and resp.get("result", True) is not False
        out["site_message"] = _scrub(_s(resp.get("message") or resp.get("msg")))[:300]
    else:
        alerts = re.findall(r"alert\(\s*['\"](.*?)['\"]\s*\)", resp or "")
        out["site_message"] = _scrub(" / ".join(alerts))[:300]
        out["ok"] = not re.search(r"실패|오류|불가|없습니다|초과|인증", out["site_message"] or "")
    out["message"] = "예약 요청을 보냈어. \ue000sports_my_reservations\ue001로 예약이 들어갔는지 꼭 확인해 줘." if out["ok"] else "사이트가 예약을 받지 않았어: " + (out.get("site_message") or "이유 없음")
    return out


def sports_cancel(reservation: Any, *, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Cancel one of my reservations by following the cancel control on my page (unverified shape)."""
    rid = _s(reservation)
    if not re.fullmatch(r"\d{1,12}", rid):
        raise security.InputValidationError("예약 번호(reservation)는 \ue000sports_my_reservations\ue001의 cancel_candidates 번호로 줘.")
    c = _authed_client(client)
    text = _authed_html(c, "/mypage")
    target = None
    for t in parse_tables(text):
        drop = _personal_cols(t["rows"])
        for row, links in zip(t["rows"], t.get("links") or []):
            for ln in links:
                if _CANCEL_HINT.search(ln) and rid in re.findall(r"\d{1,12}", ln):
                    target = (_clean_row(row, drop), ln)
    out: dict[str, Any] = {"ok": True, "reservation": rid, "verified": False}
    if not target:
        out.update(ok=False, status="not_found", message="내 예약 화면에서 그 번호의 취소 버튼을 찾지 못했어.")
        return out
    row, link = target
    out["row"] = row[:8]
    url = None
    m = re.search(r"""(?:location(?:\.href)?\s*=\s*|^)['"]?(/[^'"\s)]+)""", link)
    if link.startswith("/") or link.startswith("http"):
        url = link
    elif m:
        url = m.group(1)
    if not url:
        out.update(ok=False, status="js_only", control=link[:200], message="취소 버튼이 스크립트로만 동작해서 이 도구가 따라 보낼 수 없어. 사이트 '마이페이지'에서 직접 취소해 줘.")
        return out
    p = urllib.parse.urlparse(urllib.parse.urljoin(ATHLETICS + "/mypage", url))
    if (p.hostname or "").lower() != _ATH_HOST:
        out.update(ok=False, status="bad_action", message="취소 링크가 다른 사이트를 가리켜서 따르지 않았어.")
        return out
    out["request"] = {"method": "GET", "path": p.path + ("?" + p.query if p.query else "")}
    if not execute:
        out.update(status="preview", note=UNVERIFIED_NOTE, message="미리 보기야. 아무것도 보내지 않았어. \ue000execute=true\ue001면 사이트의 취소 링크를 그대로 열어.")
        return out
    resp = c.get_html(out["request"]["path"])
    alerts = re.findall(r"alert\(\s*['\"](.*?)['\"]\s*\)", resp or "")
    out["status"] = "sent"
    out["site_message"] = _scrub(" / ".join(alerts))[:300]
    out["message"] = "취소 요청을 보냈어. \ue000sports_my_reservations\ue001로 취소됐는지 확인해 줘."
    return out


# ---------------------------------------------------------------------------
# spolex.snu.ac.kr — POSCO sports center (public info only)
# ---------------------------------------------------------------------------

POSCO_TOPICS: dict[str, tuple[str, str]] = {
    "hours": ("/receipt/receipt01.php", "이용시간·접수 일정·접수 안내"),
    "procedure": ("/receipt/receipt02.php", "접수 절차·환급/변경/연기 규정"),
    "locker": ("/receipt/receipt03.php", "사물함 요금"),
    "package": ("/program/program01.php", "패키지(헬스+수영)"),
    "swim": ("/program/program02.php", "수영(강습·자유수영)"),
    "golf": ("/program/program03.php", "골프"),
    "squash": ("/program/program04.php", "스쿼시"),
    "fitness": ("/program/program05.php", "헬스·PT·GX"),
    "multi": ("/program/program06.php", "다목적(발레·댄스 등)"),
}
_ARROW_KIND = {"blue": "당월회원 재접수", "pink": "당월회원 반변경", "yellow": "교직원 접수", "green": "신규회원 접수"}
_WEEK_HEADS = {"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"}
POSCO_REGISTRATION = (
    "포스코스포츠센터는 온라인 접수·예약이 없어. 신규 회원은 1층 안내데스크(평일 09:00~18:00)에 신분증(학생증 등)을 가지고 가서 "
    "신청서를 내고 결제하고, 기존 회원 재등록은 센터 키오스크에서 해. 헬스·자유수영은 수시 접수, 강습은 접수 일정에 맞춰."
)


def _contarea(html_text: str) -> str:
    t = re.sub(r"<!--.*?-->", "", html_text or "", flags=re.S)  # hidden (commented-out) tables are ignored
    t = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", "", t, flags=re.S | re.I)
    i = t.find('id="contArea"')
    if i < 0:
        return t
    j = t.find('id="footer"', i)
    return t[i : j if j > 0 else None]


def _registration_schedule(area: str, today: dt.date) -> list[dict[str, Any]]:
    out = []
    title = ""
    month = None
    for m in re.finditer(r'<h3 class="tit">(.*?)</h3>|<div class="arrow ([a-z]+)">\s*(\d{1,2})\s*</div>', area):
        if m.group(1) is not None:
            title = _strip_tags(m.group(1))
            mm = re.match(r"\s*(\d{1,2})\s*월", title)
            month = int(mm.group(1)) if mm else None
            continue
        if not month:
            continue
        year = today.year + (1 if month < today.month - 6 else 0) - (1 if month > today.month + 6 else 0)
        try:
            d = dt.date(year, month, int(m.group(3)))
        except ValueError:
            continue
        out.append({"date": d.isoformat(), "kind": _ARROW_KIND.get(m.group(2), m.group(2)), "calendar": title})
    return out


def parse_posco_page(html_text: str, *, today: dt.date | None = None) -> dict[str, Any]:
    area = _contarea(html_text)
    sections: list[dict[str, Any]] = []
    parts = re.split(r"(<h3\b[^>]*>.*?</h3>)", area, flags=re.S | re.I)
    head = ""
    for part in parts:
        hm = re.match(r"<h3\b([^>]*)>(.*?)</h3>", part, re.S | re.I)
        if hm:
            if 'class="tit"' in hm.group(1):
                continue  # registration-calendar month titles
            head = _strip_tags(hm.group(2))
            continue
        tables = []
        for t in parse_tables(part):
            rows = t["rows"]
            if rows and _WEEK_HEADS.issuperset({c.strip().upper() for c in rows[0] if c.strip()}) and rows[0]:
                continue  # month calendar grid -> registration_schedule
            header = rows[0] if rows else []
            drop = {i for i, h in enumerate(header) if h.strip() == "강사"}
            width = len(header)
            clean_rows = []
            for r in rows:
                r = [_scrub(v) for i, v in enumerate(r) if i not in drop]
                if len(set(r)) == 1:
                    r = r[:1]  # a note spanning the whole row
                while len(r) > max(1, width - len(drop)) and r[-1] == r[-2]:
                    r = r[:-1]  # colspan overflow past the header
                clean_rows.append(r)
            tables.append({"caption": t.get("caption") or head, "rows": clean_rows})
        rest = re.sub(r"<table\b.*?</table>", "\n", part, flags=re.S | re.I)
        notes = [_scrub(x) for x in _strip_tags(rest).splitlines() if len(x) > 1 and not x.startswith(('id="', "<"))]
        if not head and not tables and not notes:
            continue
        if not tables and not notes:
            continue
        sections.append({"heading": head, "tables": tables, "notes": notes[:40]})
    return {"sections": sections, "registration_schedule": _registration_schedule(area, today or _now().date())}


def sports_posco_info(topic: str = "hours", *, fetcher: Callable[[str], str] | None = None) -> dict[str, Any]:
    """포스코스포츠센터 public info: hours, registration calendar, visible fee tables (no online signup)."""
    t = _s(topic).lower() or "hours"
    if t not in POSCO_TOPICS and t != "all":
        raise security.InputValidationError("topic은 " + ", ".join([*POSCO_TOPICS, "all"]) + " 중 하나야.")
    topics = list(POSCO_TOPICS) if t == "all" else [t]
    if fetcher is None:
        sc = SiteClient(SPOLEX)
        fetcher = sc.get_html
    pages = []
    schedule: list[dict[str, Any]] = []
    for k in topics:
        path, title = POSCO_TOPICS[k]
        parsed = parse_posco_page(fetcher(path))
        if not parsed["sections"] and not parsed["registration_schedule"]:
            raise RuntimeError(f"포스코스포츠센터 '{title}' 페이지를 읽지 못했어. 사이트 구조가 바뀌었을 수 있어.")
        pages.append({"topic": k, "title": title, "url": SPOLEX + path, "sections": parsed["sections"]})
        schedule += parsed["registration_schedule"]
    out: dict[str, Any] = {"ok": True, "pages": pages, "registration": POSCO_REGISTRATION}
    if schedule:
        out["registration_schedule"] = schedule
        out["schedule_note"] = "표시된 날짜는 각 접수의 시작일이고, 그 달 말일까지 접수할 수 있어."
    out["notes"] = [
        "요금은 사이트에 보이는 표만 옮겼어 (학생/교직원/동창 순).",
        "GX 시간표·강사 배정표는 매달 센터 공지(community01)에 올라와.",
        "학교 공식 사이트: " + SPOLEX,
    ]
    return out
