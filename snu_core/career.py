"""
SNU Career Development Center (경력개발센터, `career.snu.ac.kr`) (`snu_core.career`).

Server-rendered PHP site; every list, detail and calendar is HTML scraped here.

- Public (no login): center notices, center events calendar, recruiting-events calendar (채용설명회·상담),
  job statistics pages.
- Personal (the student's own SSO session): job postings of every board with every filter, program groups
  (G01..G11) and which are open, booking calendars (개인상담, 진로검사 해석상담, VR 면접, ...), the student's
  own applications, alumni mentoring.
- Acts (`access_tier="full"`, preview by default, `execute=True` sends): apply to a program (renders the
  site's own form, lists every question so the caller answers them; personal-information consent is a
  statement the student makes and must be passed back explicitly), book a VR interview room, edit an
  application, cancel a program or VR application, post or delete a mentoring question.

Session: the saved SNU SSO cookies open `career.snu.ac.kr` once in a headless browser; only that host's
cookies (`user_data` carries the login) are kept in a `0600` file inside the data folder, tied to the SSO
session they came from. Logged-out gated pages answer HTTP 200 with a tiny `location.href=login` script.

Output is a whitelist: forms carry the student's name, student number, phone and e-mail prefilled by the
site; they are sent back to the site as-is when applying, never printed. Mentors' names are already masked
by the site.
"""

from __future__ import annotations

import datetime as dt
import html as html_lib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from . import auth, clock, paths, security, sso

KST = clock.KST

ORIGIN = "https://career.snu.ac.kr"
_HOST = "career.snu.ac.kr"
ENTRY_URL = f"{ORIGIN}/student/login/login"
MAX_RESPONSE_BYTES = 6 * 1024 * 1024
SESSION_MAX_AGE_SEC = 23 * 3600  # `user_data` lives ~24 h

RELOGIN_MESSAGE = sso.RELOGIN_MESSAGE


class SessionExpired(Exception):
    """The site answered with its login redirect instead of the page."""


class SiteTimeout(RuntimeError):
    """The site did not answer in time (GETs are retried once)."""


def state_file() -> Path:
    """Cached career.snu.ac.kr cookies (`0600`), tied to the SSO session they came from."""
    return paths.get_data_dir() / "career_state.json"


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------


def _is_session_cookie(c: dict[str, Any]) -> bool:
    host = str(c.get("domain") or "").strip().lstrip(".").lower()
    return host == _HOST


_CACHE = sso.SessionCache(state_file, _is_session_cookie, max_age=SESSION_MAX_AGE_SEC)


def _establish_cookies() -> list[dict[str, Any]]:
    """A new career-center session, handed over from the saved SSO login without a browser."""
    cookies = [c for c in sso.enter(sso.CAREER) if _is_session_cookie(c)]
    if not any(str(c.get("name")) == "user_data" for c in cookies):
        sso.lost(sso.CAREER.name, "로그인 정보(user_data)를 받지 못했어")
    return cookies


def _build_opener(cookies: list[dict[str, Any]]) -> urllib.request.OpenerDirector:
    return auth.build_cookie_opener_from_cookies(cookies, require_https=True)


def _is_login_gate(text: str) -> bool:
    head = text[:3000]
    return "/student/login/login?redirect_url=" in head and len(text) < 2000


def _crlf(v: str) -> str:
    return re.sub(r"\r\n|\r|\n", "\r\n", v)


def _encode_multipart(fields: list[tuple[str, Any]], files: list[tuple[str, dict[str, Any]]] | None = None) -> tuple[bytes, str]:
    """multipart/form-data the way a browser encodes `new FormData(form)`: entries in order (a dict value is a
    file part, in place), line breaks in names and values as CRLF, and `"` CR LF in names/filenames as
    %22 %0D %0A."""
    boundary = "----snuskill" + uuid.uuid4().hex

    def _q(s: str) -> str:
        return _crlf(s).replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")

    parts: list[bytes] = []
    for field, f in list(fields) + list(files or []):
        if not isinstance(f, dict):
            v = "" if f is None else _crlf(str(f))
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{_q(field)}"\r\n\r\n{v}\r\n'.encode("utf-8"))
            continue
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{_q(field)}"; filename="{_q(f["name"])}"\r\n'
            f'Content-Type: {f.get("content_type") or "application/octet-stream"}\r\n\r\n'.encode("utf-8")
        )
        parts.append(f["data"])
        parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class CareerClient:
    """Fetches career.snu.ac.kr pages; logged-in calls reopen the session once through SSO when it has ended."""

    def __init__(
        self,
        *,
        establish: Callable[[], list[dict[str, Any]]] | None = None,
        opener_factory: Callable[[list[dict[str, Any]]], Any] | None = None,
    ) -> None:
        self._login = sso.current()  # the login this action belongs to (shared within one command)
        self._establish = establish or _establish_cookies
        self._opener_factory = opener_factory or _build_opener
        self._opener: Any = None
        self._anon: Any = None
        self.csrf = ""

    # -- cookie cache -------------------------------------------------------
    def _drop_cache(self) -> None:
        _CACHE.drop(self._login.fp)

    def _get_opener(self, *, fresh: bool) -> Any:
        if self._opener is not None and not fresh:
            return self._opener
        opened_from = self._login.hold()
        cookies = None if fresh else _CACHE.load(opened_from)
        if cookies is None:
            with self._login.active():  # entered with this action's login, whatever was saved since
                cookies = [c for c in (self._establish() or []) if isinstance(c, dict) and _is_session_cookie(c)]
            _CACHE.save(cookies, opened_from)
        self._opener = self._opener_factory(cookies)
        return self._opener

    # -- transport ----------------------------------------------------------
    def _send(
        self,
        opener: Any,
        path: str,
        params: dict[str, Any] | None,
        *,
        data: bytes | None = None,
        content_type: str = "",
        referer: str = "",
        want: str = "html",
        check_login: bool = True,
    ) -> Any:
        url = ORIGIN + path
        if params:
            q = urllib.parse.urlencode([(k, "" if v is None else str(v)) for k, v in params.items()])
            url += ("&" if "?" in url else "?") + q
        headers = {
            "User-Agent": "Mozilla/5.0 (snu-skill)",
            "Accept": "application/json, text/javascript, */*; q=0.01" if want == "json" else "text/html,*/*;q=0.8",
            "Referer": referer or f"{ORIGIN}/student",
        }
        if data is not None:
            headers["Content-Type"] = content_type
            headers["X-Requested-With"] = "XMLHttpRequest"
            headers["Origin"] = ORIGIN
            if self.csrf:
                headers["X-CSRF-TOKEN"] = self.csrf
                headers["csrfToken"] = self.csrf
        req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET", headers=headers)
        try:
            with opener.open(req, timeout=30) as resp:
                final = resp.geturl() or url
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403) and check_login:
                raise SessionExpired() from e
            raise RuntimeError(f"경력개발센터 사이트가 HTTP {e.code}로 응답했어.") from e
        except urllib.error.URLError as e:
            if isinstance(e.reason, (TimeoutError, OSError)) and "timed out" in str(e.reason):
                raise SiteTimeout("경력개발센터 사이트가 응답하지 않았어 (연결 시간 초과). 잠시 뒤 다시 해 줘.") from e
            raise RuntimeError(f"경력개발센터 사이트에 연결하지 못했어: {e.reason}") from e
        except (TimeoutError, OSError) as e:
            raise SiteTimeout(f"경력개발센터 사이트가 응답하지 않았어 ({type(e).__name__}). 잠시 뒤 다시 해 줘.") from e
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("경력개발센터 사이트 응답이 너무 커서 읽지 않았어.")
        fp = urllib.parse.urlparse(final)
        host = (fp.hostname or "").lower()
        if host != _HOST:
            if check_login:
                raise SessionExpired()
            raise RuntimeError("경력개발센터 사이트가 다른 주소로 보냈어.")
        text = raw.decode("utf-8", "replace")
        if check_login and (_is_login_gate(text) or "/student/login/login" in (fp.path or "")):
            raise SessionExpired()
        if want == "json":
            try:
                out = json.loads(text.strip().lstrip("﻿"))
            except ValueError:
                if _is_login_gate(text):
                    raise SessionExpired() from None
                raise RuntimeError("경력개발센터 사이트 응답을 JSON으로 읽지 못했어: " + _plain(text)[:200]) from None
            if not isinstance(out, dict):
                raise RuntimeError("경력개발센터 사이트 응답 형식을 알아보지 못했어.")
            return out
        m = re.search(r'<meta\s+name="X-CSRF-TOKEN"\s+content="([^"]*)"', text[:20000])
        if m:
            self.csrf = m.group(1)
        return text

    def _call(self, path: str, params: dict[str, Any] | None, **kw: Any) -> Any:
        try:
            return self._send(self._get_opener(fresh=False), path, params, **kw)
        except SessionExpired:
            self._drop_cache()
        try:
            return self._send(self._get_opener(fresh=True), path, params, **kw)
        except SessionExpired:
            self._drop_cache()
            sso.lost(sso.CAREER.name, "새로 들어가도 세션이 바로 끊겼어")

    def page(self, path: str, params: dict[str, Any] | None = None, *, login: bool = True) -> str:
        """GET an HTML page. `login=False` fetches it without any cookie (public pages)."""
        for attempt in (0, 1):
            try:
                if not login:
                    if self._anon is None:
                        self._anon = _build_opener([])
                    return self._send(self._anon, path, params, check_login=False)
                return self._call(path, params)
            except SiteTimeout:
                if attempt:
                    raise
        raise RuntimeError("unreachable")

    def form_html(self, path: str, fields: list[tuple[str, str]], *, referer: str = "", login: bool = False) -> str:
        """POST a read-only form (the site's own AJAX fragment loaders) and return the HTML fragment."""
        body = urllib.parse.urlencode(fields).encode("utf-8")
        ctype = "application/x-www-form-urlencoded; charset=UTF-8"
        if not login:
            if self._anon is None:
                self._anon = _build_opener([])
            return self._send(self._anon, path, None, data=body, content_type=ctype, referer=referer, check_login=False)
        return self._call(path, None, data=body, content_type=ctype, referer=referer)

    def post(
        self,
        path: str,
        fields: list[tuple[str, str]],
        *,
        files: list[tuple[str, dict[str, Any]]] | None = None,
        multipart: bool = True,
        referer: str = "",
    ) -> dict[str, Any]:
        """POST to an `/api/...` endpoint with the CSRF headers of the last page read; never retried."""
        if multipart:
            body, ctype = _encode_multipart(fields, files or [])
        else:
            body = urllib.parse.urlencode(fields).encode("utf-8")
            ctype = "application/x-www-form-urlencoded; charset=UTF-8"
        try:
            return self._send(self._get_opener(fresh=False), path, None, data=body, content_type=ctype, referer=referer, want="json")
        except SessionExpired:
            self._drop_cache()
            sso.lost(sso.CAREER.name, "새로 들어가도 세션이 바로 끊겼어")


def _client(client: Any = None) -> Any:
    return client if client is not None else CareerClient()


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------


def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _int(v: Any) -> int | None:
    try:
        return int(re.sub(r"[,\s]", "", str(v)))
    except (TypeError, ValueError):
        return None


def _plain(fragment: str) -> str:
    t = re.sub(r"<!--.*?-->", " ", fragment or "", flags=re.S)
    t = re.sub(r"<(script|style)\b.*?</\1>", " ", t, flags=re.S | re.I)
    t = re.sub(r"<br\s*/?>|</p>|</li>|</div>|</tr>|</h\d>|</dd>|</dt>", "\n", t, flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = html_lib.unescape(t)
    lines = [re.sub(r"[ \t ​]+", " ", ln).strip() for ln in t.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _one(fragment: str) -> str:
    return re.sub(r"\s+", " ", _plain(fragment)).strip()


def _attr(tag: str, name: str) -> str:
    m = re.search(rf'\b{name}\s*=\s*("([^"]*)"|\'([^\']*)\'|([^\s>]+))', tag or "", re.I)
    if not m:
        return ""
    return html_lib.unescape(m.group(2) if m.group(2) is not None else m.group(3) if m.group(3) is not None else m.group(4) or "")


def _nocomment(text: str) -> str:
    return re.sub(r"<!--.*?-->", " ", text or "", flags=re.S)


def _section(page: str) -> str:
    """Main content of a full page (between <section> and </section>), comments removed."""
    t = _nocomment(page)
    i = t.find("<section")
    if i < 0:
        return t
    j = t.find("</section>", i)
    return t[i : j if j > 0 else len(t)]


def _abs(href: str) -> str:
    h = html_lib.unescape(_s(href))
    if not h or h.lower().startswith(("javascript", "#")):
        return ""
    if h.startswith("//"):
        h = "https:" + h
    if h.startswith("/"):
        return ORIGIN + h
    if h.lower().startswith(("http://", "https://")):
        return h
    return ""


def _now() -> dt.datetime:
    return clock.now()


def _parse_date(value: Any, *, default: dt.date | None = None) -> dt.date:
    v = _s(value).lower()
    today = _now().date()
    if v in ("", "today", "오늘"):
        if v == "" and default is not None:
            return default
        return today
    if v in ("tomorrow", "내일"):
        return today + dt.timedelta(days=1)
    if v == "모레":
        return today + dt.timedelta(days=2)
    m = re.fullmatch(r"(\d{4})[-./]?(\d{1,2})[-./]?(\d{1,2})", v)
    if not m:
        raise security.InputValidationError("날짜는 YYYY-MM-DD, today, tomorrow 중 하나로 줘.")
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise security.InputValidationError(f"없는 날짜야: {value}") from None


def _parse_month(value: Any) -> dt.date:
    """'2026-12' / '202612' / '2026-12-05' / '' (this month) / 'next' -> first day of that month."""
    v = _s(value).lower()
    today = _now().date()
    if v in ("", "this", "이번달", "이번 달"):
        return today.replace(day=1)
    if v in ("next", "다음달", "다음 달"):
        return (today.replace(day=1) + dt.timedelta(days=32)).replace(day=1)
    m = re.fullmatch(r"(\d{4})[-./]?(\d{1,2})(?:[-./]?\d{1,2})?", v)
    if not m or not 1 <= int(m.group(2)) <= 12:
        raise security.InputValidationError("달은 YYYY-MM 형식으로 줘 (예: 2026-12).")
    return dt.date(int(m.group(1)), int(m.group(2)), 1)


def _page_no(page: Any) -> int:
    p = _int(page) if page not in (None, "") else 1
    if p is None or p < 1 or p > 100000:
        raise security.InputValidationError("page는 1 이상의 정수로 줘.")
    return p


def _last_page(html_text: str) -> int | None:
    m = re.search(r'class="[^"]*last_btn[^"]*"\s*>\s*<a href="[^"]*[?&]page=(\d+)', html_text)
    if m:
        return int(m.group(1))
    pages = [int(x) for x in re.findall(r'<li class="[^"]*"><a href="[^"]*[?&]page=(\d+)"', html_text)]
    return max(pages) if pages else None


def _total(html_text: str) -> int | None:
    m = re.search(r'class="list_top[^"]*"\s*>\s*<p>\s*총\s*<span>([\d,]+)</span>', html_text)
    if not m:
        m = re.search(r"총게시물</b>(?:&nbsp;|\s)*<span>([\d,]+)</span>", html_text)
    return _int(m.group(1)) if m else None


def _rows(table_html: str) -> list[str]:
    m = re.search(r"<tbody[^>]*>(.*?)</tbody>", table_html, re.S)
    body = m.group(1) if m else table_html
    return re.findall(r"<tr\b[^>]*>(.*?)</tr>", body, re.S)


def _files(fragment: str) -> list[dict[str, str]]:
    out = []
    for href, inner in re.findall(r'<a\s+href="([^"]*)"[^>]*class="file"[^>]*>(.*?)</a>', fragment or "", re.S):
        url = _abs(href)
        if url:
            out.append({"name": _one(inner) or "첨부파일", "url": url})
    return out


def _prev_next(fragment: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for kind, href, title in re.findall(
        r'<span class="(prev|next)">.*?<a href="([^"]*)"\s*>\s*<p>(.*?)</p>', fragment or "", re.S
    ):
        url = _abs(href)
        if url:
            out[kind] = {"title": _one(title), "url": url}
    return out


# ---------------------------------------------------------------------------
# Public: notices
# ---------------------------------------------------------------------------

NOTICE_FIELDS = {"all": "SBJT,NM_WRTPRSN,CNTS", "title": "SBJT", "author": "NM_WRTPRSN", "content": "CNTS"}


def parse_notice_list(html_text: str) -> dict[str, Any]:
    items = []
    t = _nocomment(html_text)
    tm = re.search(r'<table class="t_list".*?</table>', t, re.S)
    for row in _rows(tm.group(0) if tm else t):
        a = re.search(r'<a href="([^"]*notice/view\?no=(\d+)[^"]*)"[^>]*class="tit"[^>]*>(.*?)</a>', row, re.S)
        if not a:
            continue
        pinned = 'class="noti"' in row
        num = re.search(r'<td class="num">\s*(\d+)\s*</td>', row)
        date = re.search(r'<td class="date">\s*<span>([\d.\-]+)</span>', row)
        views = re.search(r'<td class="view">\s*<span>([\d,]+)</span>', row)
        author = re.search(r'<td class="name">(.*?)</td>', row, re.S)
        items.append({
            "no": a.group(2),
            "title": _one(a.group(3)),
            "pinned": pinned,
            "number": _int(num.group(1)) if num else None,
            "author": _one(author.group(1)) if author else "",
            "date": (date.group(1).replace(".", "-") if date else ""),
            "views": _int(views.group(1)) if views else None,
            "url": f"{ORIGIN}/center/community/notice/view?no={a.group(2)}",
        })
    pages = re.search(r"페이지</b>(?:&nbsp;|\s)*<span>\s*(\d+)\s*/\s*(\d+)\s*</span>", t)
    return {"total": _total(t), "last_page": int(pages.group(2)) if pages else _last_page(t), "items": items}


def career_notices(page: Any = 1, *, keyword: str = "", field: str = "all", client: Any = None) -> dict[str, Any]:
    """Career center notices (공지사항), newest first, 10 per page. Public."""
    p = _page_no(page)
    keyword = _s(keyword)
    if len(keyword) > 100:
        raise security.InputValidationError("검색어가 너무 길어.")
    sf = NOTICE_FIELDS.get(_s(field) or "all")
    if sf is None:
        raise security.InputValidationError("field는 all|title|author|content 중 하나야.")
    params: dict[str, Any] = {"page": p}
    if keyword:
        params.update(search_field=sf, q=keyword)
    data = parse_notice_list(_client(client).page("/center/community/notice", params, login=False))
    return {"ok": True, "page": p, **data, "source": f"{ORIGIN}/center/community/notice"}


def parse_notice_view(html_text: str) -> dict[str, Any]:
    t = _nocomment(html_text)
    tm = re.search(r'<table class="t_view".*?</table>', t, re.S)
    if not tm:
        raise RuntimeError("공지 내용을 찾지 못했어. 없는 글 번호일 수 있어.")
    tb = tm.group(0)
    head: dict[str, str] = {}
    for th, td in re.findall(r"<th>(.*?)</th>\s*<td[^>]*>(.*?)</td>", tb, re.S):
        head[_one(th)] = _one(td)
    body = re.search(r'<td colspan="6" class="(?:con_box )?bt_none">(.*?)</td>\s*</tr>', tb, re.S)
    return {
        "title": head.get("제목", ""),
        "author": head.get("작성자", ""),
        "date": head.get("작성일", ""),
        "views": _int(head.get("조회수")),
        "body": _plain(body.group(1))[:12000] if body else "",
        "images": [_abs(s) for s in re.findall(r'<img[^>]+src="([^"]+)"', body.group(1) if body else "") if _abs(s)][:20],
        "attachments": _files(tb),
        **_prev_next(tb),
    }


def career_notice(no: Any, *, client: Any = None) -> dict[str, Any]:
    """One career center notice: body as text, attachment download links. Public."""
    n = re.sub(r"\D", "", _s(no))
    if not n or len(n) > 10:
        raise security.InputValidationError("공지 번호(no)를 숫자로 줘.")
    n = n.zfill(10)
    data = parse_notice_view(_client(client).page("/center/community/notice/view", {"no": n}, login=False))
    return {"ok": True, "no": n, "url": f"{ORIGIN}/center/community/notice/view?no={n}", **data}


# ---------------------------------------------------------------------------
# Public: recruiting-events and center-events calendars
# ---------------------------------------------------------------------------

EVENT_KINDS = {
    "recruit": ("/student/employment/schedule", "채용설명회·채용상담 일정"),
    "center": ("/center/community/schedule", "경력개발센터 행사일정"),
}
_RECRUIT_PARTS = {"CA20": "상담", "CA30": "설명회"}


def _split_dd(fragment: str) -> list[str]:
    return [_one(x) for x in re.split(r"<br\s*/?>", fragment or "", flags=re.I) if _one(x)]


def parse_event_month(html_text: str, kind: str) -> list[dict[str, Any]]:
    t = _nocomment(html_text)
    starts = [(m.start(), m.group(1)) for m in re.finditer(r"<div class=['\"][^'\"]*popup_view[^'\"]*['\"]\s+data-date=['\"](\d{4}-\d{2}-\d{2})['\"]", t)]
    days = []
    for idx, (pos, date) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(t)
        block = t[pos:end]
        cut = re.search(r"</td>", block)
        if cut:
            block = block[: cut.start()]
        events: list[dict[str, Any]] = []
        if kind == "recruit":
            heads = list(re.finditer(r"<p class=['\"]type txt title(?: part_(\w+))?['\"]>(.*?)</p>", block, re.S))
            for hi, h in enumerate(heads):
                seg = block[h.end() : heads[hi + 1].start() if hi + 1 < len(heads) else len(block)]
                parts = _split_dd(h.group(2))
                label = parts[0].strip("[]") if parts else ""
                dds = re.findall(r"<dd>(.*?)</dd>", seg, re.S)
                ev: dict[str, Any] = {
                    "type": _RECRUIT_PARTS.get(h.group(1) or "", label),
                    "company": " ".join(parts[1:]) if len(parts) > 1 else "",
                }
                if dds:
                    if len(dds) >= 2:
                        ev["target"] = _one(dds[0])
                        tp = _split_dd(dds[1])
                    else:
                        tp = _split_dd(dds[0])
                    if tp:
                        ev["time"] = tp[0]
                    if len(tp) > 1:
                        ev["place"] = " ".join(tp[1:])
                events.append(ev)
        else:
            label = re.search(r"<p class=['\"]type['\"]>(.*?)</p>", block, re.S)
            for li in re.findall(r"<li>(.*?)</li>", block, re.S):
                events.append({"type": _one(label.group(1)).strip("[]") if label else "", "title": _one(li)})
        if events:
            days.append({"date": date, "events": events})
    return days


def parse_event_day(html_text: str, kind: str) -> list[dict[str, Any]]:
    t = _nocomment(html_text)
    out: list[dict[str, Any]] = []
    for m in re.finditer(r'<div class="title">\s*<span class="txt">(.*?)</span>\s*<p>(.*?)</p>\s*</div>', t, re.S):
        seg_end = t.find('<div class="title">', m.end())
        seg = t[m.end() : seg_end if seg_end > 0 else len(t)]
        ev: dict[str, Any] = {"type": _one(m.group(1)).strip("[]")}
        ev["company" if kind == "recruit" else "title"] = _one(m.group(2))
        pairs = re.findall(r"<dl>\s*(?:<dt>(.*?)</dt>)?\s*<dd>(.*?)</dd>\s*</dl>", seg, re.S)
        for dt_txt, dd in pairs:
            key = _one(dt_txt or "")
            if key:
                val = " ".join(_split_dd(dd))
                ev[{"시간": "time", "장소": "place", "비고": "note"}.get(key, key)] = val
            else:
                tp = _split_dd(dd)
                if tp and re.search(r"\d", tp[0]) and ("time" not in ev):
                    ev["time"] = tp[0]
                    if len(tp) > 1:
                        ev["place"] = " ".join(tp[1:])
                elif tp:
                    ev["target"] = " ".join(tp)
        out.append({k: v for k, v in ev.items() if v != ""})
    return out


def career_events(kind: str = "recruit", *, month: str = "", date: str = "", client: Any = None) -> dict[str, Any]:
    """Recruiting-events (채용설명회·상담) or center-events (행사) calendar: a whole month, or one day's details. Public."""
    kind = _s(kind) or "recruit"
    if kind not in EVENT_KINDS:
        raise security.InputValidationError("kind는 recruit(채용설명회·상담) 또는 center(센터 행사)야.")
    path, label = EVENT_KINDS[kind]
    c = _client(client)
    if _s(date):
        day = _parse_date(date)
        events = parse_event_day(c.page(path + "/view", {"thisDate": day.isoformat()}, login=False), kind)
        return {"ok": True, "kind": kind, "calendar": label, "date": day.isoformat(), "count": len(events), "events": events}
    first = _parse_month(month)
    days = parse_event_month(c.page(path, {"searchDate": first.isoformat()}, login=False), kind)
    days = [d for d in days if d["date"].startswith(first.strftime("%Y-%m"))]
    return {
        "ok": True,
        "kind": kind,
        "calendar": label,
        "month": first.strftime("%Y-%m"),
        "count": sum(len(d["events"]) for d in days),
        "days": days,
        "source": f"{ORIGIN}{path}?searchDate={first.isoformat()}",
    }


# ---------------------------------------------------------------------------
# Public: job statistics (취업 현황)
# ---------------------------------------------------------------------------


def _js_json(html_text: str, var: str = "graphData") -> Any:
    m = re.search(rf"\b{var}\s*=\s*'(.*?)';", html_text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except ValueError:
        return None


def _rate(part: Any, total: int) -> float | None:
    n = _int(part)
    return round(n * 100.0 / total, 1) if n is not None and total else None


def career_job_stats(level: str = "univ", *, year: Any = "", college: str = "", client: Any = None) -> dict[str, Any]:
    """Graduates' employment / further-study statistics by college and department (취업 현황). Public."""
    level = _s(level) or "univ"
    if level not in ("univ", "grad"):
        raise security.InputValidationError("level은 univ(학부) 또는 grad(대학원)이야.")
    if len(_s(college)) > 60:
        raise security.InputValidationError("college 이름이 너무 길어.")
    c = _client(client)
    page = _nocomment(c.page(f"/student/jobstat/{level}", None, login=False))
    years = [(v, y) for v, y in re.findall(r"<option value='(\d+)' data-year=\"(\d{4})\"", page)]
    if not years:
        raise RuntimeError("취업 현황 연도 목록을 읽지 못했어. 사이트 구조가 바뀌었을 수 있어.")
    want = _s(year)
    stat = next((v for v, y in years if y == want), None) if want else years[0][0]
    if stat is None:
        raise security.InputValidationError(f"{want}년 통계는 없어. 있는 연도: {', '.join(y for _, y in years)}")
    survey_year = next(y for v, y in years if v == stat)
    try:
        lst = c.form_html(f"/student/jobstat/{level}_list", [("statNo", stat)], referer=f"{ORIGIN}/student/jobstat/{level}")
    except RuntimeError as e:
        if "HTTP 5" not in str(e):
            raise
        lst = ""  # the site's own page shows nothing here either (its loader answers a server error)
    colleges = []
    for raw in re.findall(r"data-params='([^']*)'", lst):
        try:
            colleges.append(_s(json.loads(raw).get("cate")))
        except (ValueError, AttributeError):
            continue
    colleges = [x for x in colleges if x]
    out: dict[str, Any] = {
        "ok": True,
        "level": level,
        "year": survey_year,
        "available_years": [y for _, y in years],
        "survey": f"조사대상: {survey_year}년 2월·{int(survey_year) - 1}년 8월 졸업자, 기준일 {survey_year}년 12월 31일",
        "colleges": colleges,
        "source": f"{ORIGIN}/student/jobstat/{level}",
    }
    if not colleges:
        out["message"] = "이 연도에는 공개된 통계가 없어."
        return out
    if not _s(college):
        out["message"] = "college에 단과대학 이름을 주면 학과별 취업·진학 수치를 보여 줄게."
        return out
    key = re.sub(r"\s+", "", _s(college))
    match = [x for x in colleges if re.sub(r"\s+", "", x) == key] or [x for x in colleges if key in re.sub(r"\s+", "", x)]
    if not match:
        raise security.InputValidationError(f"'{college}' 단과대학을 찾지 못했어. 있는 곳: {', '.join(colleges)}")
    cate = match[0]
    fields = [("statNo", stat), ("cate", cate)]
    v1 = _js_json(c.form_html(f"/student/jobstat/{level}_view1", fields, referer=f"{ORIGIN}/student/jobstat/{level}")) or []
    v4 = _js_json(c.form_html(f"/student/jobstat/{level}_view4", fields, referer=f"{ORIGIN}/student/jobstat/{level}")) or {}
    depts = []
    for d in v1 if isinstance(v1, list) else []:
        if not isinstance(d, dict):
            continue
        b, cc, h = (_int(d.get(k)) or 0 for k in ("B", "C", "H"))
        base = b + cc + h
        depts.append({
            "department": _s(d.get("CATE")),
            "graduates": _int(d.get("A")),
            "employed": b,
            "further_study": cc,
            "other": h,
            "employed_pct": _rate(b, base),
            "further_study_pct": _rate(cc, base),
            "other_pct": _rate(h, base),
        })
    out["college"] = cate
    out["departments"] = depts
    if isinstance(v4, dict) and v4:
        def pct(k: str) -> float | None:
            try:
                return round(float(v4.get(k)) * 100, 1)
            except (TypeError, ValueError):
                return None
        out["college_rates"] = {
            "all": {"employed_pct": pct("B_T"), "further_study_pct": pct("C_T"), "other_pct": pct("H_T")},
            "male": {"employed_pct": pct("B_M"), "further_study_pct": pct("C_M"), "other_pct": pct("H_M")},
            "female": {"employed_pct": pct("B_W"), "further_study_pct": pct("C_W"), "other_pct": pct("H_W")},
        }
    out["notes"] = ["비율은 (취업+진학+기타) 중 비율이야 (사이트 그래프와 같은 계산)."]
    return out


# ---------------------------------------------------------------------------
# Personal: job postings (채용정보)
# ---------------------------------------------------------------------------

JOB_BOARDS: dict[str, dict[str, Any]] = {
    "open": {"category": 2, "label": "공개채용"},
    "recommend": {"category": 1, "label": "추천채용"},
    "internship": {"category": 3, "label": "인턴십"},
    "alba": {"category": 4, "label": "아르바이트"},
    "service": {"category": 7, "label": "기타"},
}
JOB_SEARCH_FIELDS = {"all": "T2.COMPANY_NAME,T1.TITLE", "title": "T1.TITLE", "company": "T2.COMPANY_NAME"}
DEADLINE_TYPES = {"": "", "all": "", "until_filled": "1", "채용시까지": "1", "rolling": "2", "상시": "2", "상시/수시채용": "2", "수시": "2"}
# Small fixed code tables (the site's own select boxes); region, industry and job type come from the page.
REGIONS = {
    "1": "강원", "2": "경기", "3": "경남", "4": "경북", "5": "광주", "6": "대구", "7": "대전", "8": "부산", "9": "서울", "10": "세종",
    "11": "울산", "12": "인천", "13": "전남", "14": "전북", "15": "제주", "16": "충남", "17": "충북", "18": "전국", "19": "재택근무 가능",
    "20": "중국홍콩", "21": "미국", "22": "일본", "23": "아시아", "24": "북미", "25": "중남미", "26": "유럽", "27": "오세아니아", "28": "아프리카", "29": "기타",
}
COMPANY_CLASSES = {"001": "대기업", "002": "중소기업", "003": "공공/정부기관", "004": "학교", "005": "외국계기업", "006": "병원", "007": "기타"}
WORK_STYLES = {"001": "정규직", "002": "계약직", "003": "인턴", "004": "프리랜서", "005": "병역특례", "006": "아르바이트", "007": "기타"}
_FILTER_PARAMS = {
    "region": "WORKAREA_LARGE",
    "business_type": "BUSINESS_TYPE",
    "job_type": "JOB_TYPE",
    "company_class": "CO_CLSF",
    "work_style": "WORK_STYLE",
}


def _board(board: Any) -> str:
    b = _s(board).lower() or "open"
    alias = {"공개채용": "open", "추천채용": "recommend", "인턴": "internship", "인턴십": "internship", "아르바이트": "alba", "알바": "alba", "기타": "service", "etc": "service"}
    b = alias.get(b, b)
    if b not in JOB_BOARDS:
        raise security.InputValidationError("board는 open(공개채용)|recommend(추천채용)|internship(인턴십)|alba(아르바이트)|service(기타) 중 하나야.")
    return b


def parse_select_options(html_text: str) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {}
    for name, inner in re.findall(r'<select[^>]*\bname="([A-Za-z_]+)"[^>]*>(.*?)</select>', _nocomment(html_text), re.S):
        opts = []
        for val, label in re.findall(r'<option(?:\s+value=["\']([^"\']*)["\'])?[^>]*>(.*?)</option>', inner, re.S):
            opts.append({"code": html_lib.unescape(val or ""), "name": _one(label)})
        out[name] = opts
    return out


def _resolve_code(value: Any, options: list[dict[str, str]], what: str) -> str:
    v = _s(value)
    if not v:
        return ""
    for o in options:
        if o["code"] and o["code"] == v:
            return v
    key = re.sub(r"\s+", "", v).lower()
    exact = [o for o in options if o["code"] and re.sub(r"\s+", "", o["name"]).lower() == key]
    if exact:
        return exact[0]["code"]
    part = [o for o in options if o["code"] and key in re.sub(r"\s+", "", o["name"]).lower()]
    if len(part) == 1:
        return part[0]["code"]
    names = ", ".join(f"{o['code']}={o['name']}" for o in options if o["code"])[:600]
    if part:
        raise security.InputValidationError(f"{what} '{v}'에 맞는 게 여러 개야: " + ", ".join(o["name"] for o in part[:10]))
    raise security.InputValidationError(f"{what} '{v}'를 찾지 못했어. 가능한 값: {names}")


def parse_job_list(html_text: str) -> dict[str, Any]:
    t = _nocomment(html_text)
    tm = re.search(r'<table class="t_list".*?</table>', t, re.S)
    items = []
    for row in _rows(tm.group(0) if tm else ""):
        cells = {k: v for k, v in re.findall(r'<td data-th="([^"]+)"[^>]*>(.*?)</td>', row, re.S)}
        a = re.search(r'<a href="([^"]*/view\?[^"]*)"[^>]*class="tit"[^>]*>(.*?)</a>', row, re.S)
        if not a:
            continue
        href = html_lib.unescape(a.group(1))
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(href).query))
        title_m = re.search(r"<p>(.*?)</p>", a.group(2), re.S)
        deadline = _one(cells.get("마감일", ""))
        item = {
            "id": _int(q.get("id")),
            "category": _int(q.get("category")),
            "title": _one(title_m.group(1) if title_m else a.group(2)),
            "new": 'class="new"' in a.group(2),
            "company_class": _one(cells.get("기업분류", "")),
            "posted": _one(cells.get("작성일", "")),
            "deadline": deadline,
            "views": _int(_one(cells.get("조회수", ""))),
            "url": _abs(href),
        }
        for k, v in cells.items():
            if k not in ("번호", "제목", "기업분류", "작성일", "마감일", "조회수"):
                item[k] = _one(v)
        items.append(item)
    return {"total": _total(t), "last_page": _last_page(t), "items": items}


def _deadline_open(deadline: str, today: dt.date) -> bool:
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", deadline or "")
    if not m:
        return True  # 채용시까지 / 상시
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))) >= today
    except ValueError:
        return True


def _job_options(c: Any, board: str) -> dict[str, list[dict[str, str]]]:
    cache = getattr(c, "_career_job_options", None)
    if isinstance(cache, dict) and cache:
        return cache
    opts = parse_select_options(c.page(f"/student/employment/{board}", {"page": 1}))
    try:
        setattr(c, "_career_job_options", opts)
    except Exception:
        pass
    return opts


def career_job_filters(board: str = "open", *, client: Any = None) -> dict[str, Any]:
    """Every filter code of the job boards (region, industry, job type, company class, work style, deadline type)."""
    b = _board(board)
    opts = _job_options(_client(client), b)
    names = {"WORKAREA_LARGE": "region", "BUSINESS_TYPE": "business_type", "JOB_TYPE": "job_type", "CO_CLSF": "company_class", "WORK_STYLE": "work_style", "END_DATE_TYPE": "deadline_type"}
    out = {}
    for site_name, arg in names.items():
        out[arg] = [o for o in opts.get(site_name, []) if o["code"]]
    if not out["region"]:
        out["region"] = [{"code": k, "name": v} for k, v in REGIONS.items()]
    if not out["company_class"]:
        out["company_class"] = [{"code": k, "name": v} for k, v in COMPANY_CLASSES.items()]
    if not out["work_style"]:
        out["work_style"] = [{"code": k, "name": v} for k, v in WORK_STYLES.items()]
    return {"ok": True, "filters": out, "search_field": list(JOB_SEARCH_FIELDS), "note": "필터 값은 code나 이름으로 줄 수 있어."}


def career_jobs(
    board: str = "open",
    *,
    page: Any = 1,
    keyword: str = "",
    search_field: str = "all",
    region: Any = "",
    deadline_type: str = "",
    business_type: Any = "",
    job_type: Any = "",
    company_class: Any = "",
    work_style: Any = "",
    only_open: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Job postings of one board with every filter the site offers (10 per page). Login required."""
    b = _board(board)
    p = _page_no(page)
    keyword = _s(keyword)
    if len(keyword) > 100:
        raise security.InputValidationError("검색어가 너무 길어.")
    sf = JOB_SEARCH_FIELDS.get(_s(search_field) or "all")
    if sf is None:
        raise security.InputValidationError("search_field는 all|title|company 중 하나야.")
    dtype = DEADLINE_TYPES.get(_s(deadline_type))
    if dtype is None:
        if _s(deadline_type) in ("1", "2"):
            dtype = _s(deadline_type)
        else:
            raise security.InputValidationError("deadline_type은 until_filled(채용시까지)|rolling(상시/수시) 중 하나야.")
    c = _client(client)
    given = {"region": region, "business_type": business_type, "job_type": job_type, "company_class": company_class, "work_style": work_style}
    codes: dict[str, str] = {}
    fixed = {"region": REGIONS, "company_class": COMPANY_CLASSES, "work_style": WORK_STYLES}
    need_lookup = any(_s(v) and not re.fullmatch(r"\d{1,3}", _s(v)) for k, v in given.items() if k not in fixed)
    opts = _job_options(c, b) if need_lookup else {}
    for arg, val in given.items():
        v = _s(val)
        if not v:
            codes[arg] = ""
            continue
        site_opts = opts.get(_FILTER_PARAMS[arg]) or [{"code": k, "name": n} for k, n in fixed.get(arg, {}).items()]
        if re.fullmatch(r"\d{1,3}", v):
            codes[arg] = v.zfill(3) if arg in ("company_class", "work_style") else v
        else:
            codes[arg] = _resolve_code(v, site_opts, arg)
    params = {
        "page": p,
        "WORKAREA_LARGE": codes["region"],
        "END_DATE_TYPE": dtype,
        "BUSINESS_TYPE": codes["business_type"],
        "JOB_TYPE": codes["job_type"],
        "CO_CLSF": codes["company_class"],
        "WORK_STYLE": codes["work_style"],
        "search_field": sf,
        "keyword": keyword,
    }
    data = parse_job_list(c.page(f"/student/employment/{b}", params))
    items = data["items"]
    if only_open:
        today = _now().date()
        items = [i for i in items if _deadline_open(i["deadline"], today)]
    applied = {k: v for k, v in {**codes, "deadline_type": dtype, "keyword": keyword}.items() if v}
    return {
        "ok": True,
        "board": b,
        "board_label": JOB_BOARDS[b]["label"],
        "page": p,
        "total": data["total"],
        "last_page": data["last_page"],
        "filters": applied,
        "count": len(items),
        "items": items,
        "notes": ["마감된 공고도 목록에 남아 있어. only_open=true면 이 페이지에서 마감일이 지난 것을 빼." if not only_open else "이 페이지에서 마감일이 지난 공고는 뺐어."],
    }


def parse_job_view(html_text: str) -> dict[str, Any]:
    t = _nocomment(html_text)
    tables = re.findall(r'<table class="t_view">.*?</table>', t, re.S)
    if len(tables) < 2:
        raise RuntimeError("채용 공고 내용을 찾지 못했어. 없는 공고이거나 게시판(board)이 다를 수 있어.")
    info: dict[str, str] = {}
    apply_url = ""
    for th, td in re.findall(r"<th>(.*?)</th>\s*<td[^>]*>(.*?)</td>", tables[0], re.S):
        key = _one(th)
        if key == "채용URL":
            a = re.search(r'<a href="([^"]+)"', td)
            apply_url = html_lib.unescape(a.group(1)).strip() if a else ""
            info[key] = apply_url or _one(td)
        else:
            info[key] = _one(td)
    detail = tables[1]
    title = re.search(r"<th>제목</th>\s*<td[^>]*>(.*?)</td>", detail, re.S)
    body = re.search(r'<td colspan="6" class="con_box[^"]*">(.*?)</td>\s*</tr>', detail, re.S)
    body_html = body.group(1) if body else ""
    fields_map = {
        "기업명": "company", "등록일": "posted", "마감일": "deadline", "기업분류": "company_class", "업종": "business_type",
        "직종": "job_type", "채용형태": "work_style", "근무지역": "region", "접수방법": "how_to_apply", "이메일": "apply_email",
        "채용URL": "apply_url", "사업자번호": "business_number",
    }
    out: dict[str, Any] = {}
    for k, v in info.items():
        key = fields_map.get(k, k)
        if v in ("-", ""):
            continue
        out[key] = v
    if apply_url and not apply_url.lower().startswith(("http://", "https://")):
        out["apply_url"] = apply_url
    out["title"] = _one(title.group(1)) if title else ""
    out["body"] = _plain(body_html)[:15000]
    imgs = [_abs(s) for s in re.findall(r'<img[^>]+src="([^"]+)"', body_html)]
    out["images"] = [i for i in imgs if i][:20]
    links = []
    for href in re.findall(r'<a[^>]+href="([^"]+)"', body_html):
        u = html_lib.unescape(href).strip()
        if u.lower().startswith(("http://", "https://")) and u not in links:
            links.append(u)
    out["links_in_body"] = links[:20]
    out["attachments"] = _files(detail)
    out.update(_prev_next(detail))
    return out


def career_job(board: str = "open", job_id: Any = None, *, client: Any = None) -> dict[str, Any]:
    """One job posting: company fields, body as text, attachments, apply URL / e-mail. Login required."""
    b = _board(board)
    jid = _int(job_id)
    if not jid or jid < 1:
        raise security.InputValidationError("공고 번호(job_id)를 숫자로 줘.")
    cat = JOB_BOARDS[b]["category"]
    data = parse_job_view(_client(client).page(f"/student/employment/{b}/view", {"category": cat, "parent": b, "id": jid}))
    return {
        "ok": True,
        "board": b,
        "id": jid,
        "url": f"{ORIGIN}/student/employment/{b}/view?category={cat}&parent={b}&id={jid}",
        **data,
        "notes": ["경력개발센터 사이트에는 공고 지원·스크랩 기능이 없어. 지원은 apply_url(채용 홈페이지)이나 apply_email로 해."],
    }


# ---------------------------------------------------------------------------
# Personal: programs (G01..G11), booking calendars
# ---------------------------------------------------------------------------

PROGRAM_GROUPS: dict[str, dict[str, Any]] = {
    "G01": {"name": "진로검사 (MBTI·STRONG, 해석상담 선택)", "pages": ["/student/program/exam"], "regist": "/student/program/exam/regist"},
    "G02": {"name": "개인상담 (진로·심리)", "pages": ["/student/program/consulting"], "regist": "/student/program/consulting/regist"},
    "G03": {"name": "자기탐색 집단 심리상담", "pages": ["/student/program/group"], "regist": "/student/program/group/regist"},
    "G04": {"name": "진로설계 프로그램 (진로주간·진로콘서트·AI진로캠프)·SNU 커리어기자단", "pages": ["/student/program/program", "/student/program/reporter"], "regist": ""},
    "G05": {"name": "취업컨설팅 (1:1)", "pages": ["/student/domestic/consulting"], "regist": "",
            "external": "https://extra.snu.ac.kr/ptfol/cusl/asignProf/index.do?cuslKndCd=1000053"},
    "G06": {"name": "온라인 입사지원서 클리닉 (국문·영문 첨삭)", "pages": ["/student/domestic/clinic"], "regist": "/student/domestic/clinic/regist"},
    "G07": {"name": "취업지원 프로그램 (취업캠프·모의직무적성검사·공개특강·기업탐방·실전취준·취업솔루션·NAIM)", "pages": ["/student/domestic/program"], "regist": "/student/domestic/program/regist"},
    "G09": {"name": "해외 인턴십 지원금", "pages": ["/student/overseas/internship"], "regist": "/student/overseas/internship/regist"},
    "G10": {"name": "외국계 취업 역량 강화 캠프·외국인 유학생 취업캠프", "pages": ["/student/overseas/ability"], "regist": "/student/overseas/ability/regist"},
    "G11": {"name": "VR 면접의 신 (VR 면접 체험실 예약)", "pages": ["/student/vr/vr"], "regist": "/student/vr/vr/regist"},
}
# Booking calendars: month page (thisDate = first day of month) and what a slot looks like.
SLOT_CALENDARS: dict[str, dict[str, Any]] = {
    "G02": {"path": "/student/program/consulting/month", "params": {"GROUP_CODE": "G02", "this_group_code": "G02", "timeCd": "TB00", "thisTime": "", "selectDate": ""}, "program_param": True, "label": "개인상담"},
    "G01": {"path": "/student/program/schedule/exam", "params": {"thisTime": "", "GROUP_CODE": "G01", "timeCd": "TB00", "selectDate": "", "vr_room": "undefined"}, "program_param": True, "label": "진로검사 해석상담"},
    "G11": {"path": "/student/vr/vr/month", "params": {"GROUP_CODE": "G11", "type": "php", "this_group_code": "G11", "timeCd": "VT00", "thisTime": "", "selectDate": "", "vr_room": ""}, "program_param": False, "label": "VR 면접 체험실"},
}
VR_ROOMS = {"VR10": "VR 면접 체험실 1", "VR20": "VR 면접 체험실 2"}
_SLOT_STATUS = {"on": "available", "close": "full", "off": "unavailable"}


def _group(group: Any) -> str:
    g = _s(group).upper()
    alias = {
        "EXAM": "G01", "CAREER_TEST": "G01", "진로검사": "G01", "COUNSELING": "G02", "CONSULTING": "G02", "개인상담": "G02",
        "GROUP": "G03", "집단상담": "G03", "PROGRAM": "G04", "JOB_CONSULTING": "G05", "취업컨설팅": "G05", "CLINIC": "G06",
        "클리닉": "G06", "입사지원서": "G06", "JOB_PROGRAM": "G07", "OVERSEAS_INTERNSHIP": "G09", "ABILITY": "G10", "VR": "G11", "VR면접": "G11",
    }
    g = alias.get(g, alias.get(_s(group), g))
    if re.fullmatch(r"G\d", g):
        g = "G0" + g[1]
    if g not in PROGRAM_GROUPS:
        raise security.InputValidationError("group은 " + ", ".join(f"{k}({v['name'].split(' (')[0]})" for k, v in PROGRAM_GROUPS.items()) + " 중 하나야.")
    return g


def parse_program_page(html_text: str, group: str) -> dict[str, Any]:
    sec = _section(html_text)
    heads = [(m.start(), _one(m.group(1))) for m in re.finditer(r"<h2[^>]*>(.*?)</h2>", sec, re.S)]
    items = []
    for m in re.finditer(r"onclick=\"program\.(regist|month|vrMonth)\(([^)]*)\)", sec):
        args = [a.strip().strip("'\"") for a in m.group(2).split(",")]
        prior = [h for pos, h in heads if pos < m.start()]
        title = prior[-1] if prior else PROGRAM_GROUPS[group]["name"]
        kind = m.group(1)
        code = args[1] if len(args) > 1 else ""
        play = args[2] if len(args) > 2 else "Y"
        if kind == "vrMonth":
            status, how = "open", "calendar"
        elif play == "N":
            status, how = "not_eligible", ""
        elif code and code not in ("0",):
            status, how = "open", "calendar" if kind == "month" else "form"
        else:
            status, how = "not_in_period", ""
        items.append({"title": title, "program_code": code, "status": status, "apply_by": how})
    if len(items) == 1:
        items[0]["title"] = PROGRAM_GROUPS[group]["name"]
    move = re.search(r'<form[^>]*id="registMoveForm"[^>]*action="([^"]+)"', sec)
    extra = sorted(set(re.findall(r"https?://extra\.snu\.ac\.kr[^\"'<\s]*", sec)))
    return {
        "headings": [h for _, h in heads],
        "items": items,
        "regist_path": move.group(1) if move else "",
        "extra_links": extra,
        "text": _plain(re.sub(r'<div class="tabs[^"]*">.*?</ul>\s*</div>', " ", sec, flags=re.S))[:6000],
    }


_STATUS_KO = {"open": "신청 가능", "not_in_period": "신청기간 아님", "not_eligible": "신청 대상 아님", "closed": "신청 버튼 없음(안내만)", "external": "SNU 비교과(extra.snu.ac.kr)에서 신청"}


def career_programs(group: str = "", *, include_text: bool = False, client: Any = None) -> dict[str, Any]:
    """Career center programs: which are open for applications now, how to apply, and (with a group) the full description."""
    c = _client(client)
    groups = [_group(group)] if _s(group) else list(PROGRAM_GROUPS)
    out = []
    for g in groups:
        spec = PROGRAM_GROUPS[g]
        entry: dict[str, Any] = {"group": g, "name": spec["name"], "pages": [ORIGIN + p for p in spec["pages"]], "items": []}
        texts = []
        for path in spec["pages"]:
            try:
                parsed = parse_program_page(c.page(path), g)
            except sso.SESSION_ERRORS:
                raise
            except RuntimeError as e:
                entry.setdefault("errors", []).append(str(e)[:200])
                continue
            entry["items"].extend(parsed["items"])
            if parsed["regist_path"] and not entry.get("regist_path"):
                entry["regist_path"] = parsed["regist_path"]
            if parsed["extra_links"]:
                entry.setdefault("extra_links", [])
                entry["extra_links"] = sorted(set(entry["extra_links"]) | set(parsed["extra_links"]))
            texts.append(parsed["text"])
            entry.setdefault("sections", []).extend(parsed["headings"])
        if spec.get("external"):
            entry["status"] = "external"
            entry["apply_at"] = spec["external"]
        elif any(i["status"] == "open" for i in entry["items"]):
            entry["status"] = "open"
        elif entry["items"]:
            entry["status"] = entry["items"][0]["status"]
        elif entry.get("extra_links"):
            entry["status"] = "external"
            entry["apply_at"] = entry["extra_links"][0]
        else:
            entry["status"] = "closed"
        entry["status_text"] = _STATUS_KO.get(entry["status"], entry["status"])
        if g in SLOT_CALENDARS:
            entry["calendar"] = f"\ue000career_slots group={g}\ue001"
        if include_text or len(groups) == 1:
            entry["description"] = "\n\n".join(texts)[:8000]
        out.append(entry)
    return {
        "ok": True,
        "count": len(out),
        "open_now": [e["group"] for e in out if e["status"] == "open"],
        "programs": out,
        "notes": [
            "신청은 \ue000career_program_apply\ue001로 해. 먼저 미리 보기로 부르면 그 프로그램 신청서의 모든 문항과 필수 항목을 보여 줘.",
            "취업컨설팅(G05)과 진로설계 프로그램(G04) 등은 SNU 비교과 사이트(extra.snu.ac.kr)에서 신청받아.",
        ],
    }


def parse_slots(html_text: str) -> list[dict[str, Any]]:
    out = []
    for cls, param, text in re.findall(r"<label class=\"([^\"]*)\"\s*data-param='([^']*)'\s*>([^<]*)</label>", _nocomment(html_text)):
        try:
            p = json.loads(html_lib.unescape(param))
        except ValueError:
            continue
        first = (cls.split() or [""])[0]
        slot = {
            "date": _s(p.get("ymd")),
            "time": _s(p.get("time")),
            "time_code": _s(p.get("timecd")),
            "status": _SLOT_STATUS.get(first, first or "unknown"),
            "label": _one(text),
        }
        if p.get("vrRoom"):
            slot["room"] = _s(p.get("vrRoom"))
            slot["room_name"] = VR_ROOMS.get(slot["room"], slot["room"])
        out.append(slot)
    return out


def _program_code_for(c: Any, g: str) -> str:
    if g == "G11":
        return ""
    cache = getattr(c, "_career_program_codes", None)
    if not isinstance(cache, dict):
        cache = {}
        try:
            setattr(c, "_career_program_codes", cache)
        except Exception:
            pass
    if g in cache:
        return cache[g]
    parsed = parse_program_page(c.page(PROGRAM_GROUPS[g]["pages"][0]), g)
    code = next((i["program_code"] for i in parsed["items"] if i["status"] == "open"), "")
    cache[g] = code
    return code


def _fetch_slots(c: Any, g: str, first: dt.date) -> list[dict[str, Any]]:
    cal = SLOT_CALENDARS[g]
    params = {"thisDate": first.isoformat(), **cal["params"]}
    if cal["program_param"]:
        code = _program_code_for(c, g)
        params["PROGRAM_CODE"] = code
        if g == "G02":
            params["program_code"] = code
    slots = parse_slots(c.page(cal["path"], params))
    return [s for s in slots if s["date"].startswith(first.strftime("%Y-%m"))]


def career_slots(group: str = "G02", *, month: str = "", date: str = "", only_free: bool = False, client: Any = None) -> dict[str, Any]:
    """Booking calendar slots (개인상담 G02, 진로검사 해석상담 G01, VR 면접 G11): free / full / not offered."""
    g = _group(group)
    if g not in SLOT_CALENDARS:
        raise security.InputValidationError("달력 예약이 있는 프로그램은 G02(개인상담), G01(진로검사 해석상담), G11(VR 면접)이야.")
    c = _client(client)
    day = _parse_date(date) if _s(date) else None
    first = day.replace(day=1) if day else _parse_month(month)
    slots = _fetch_slots(c, g, first)
    if day:
        slots = [s for s in slots if s["date"] == day.isoformat()]
    free = [s for s in slots if s["status"] == "available"]
    shown = free if only_free else slots
    by_day: dict[str, list[dict[str, Any]]] = {}
    for s in shown:
        by_day.setdefault(s["date"], []).append({k: v for k, v in s.items() if k != "date"})
    return {
        "ok": True,
        "group": g,
        "calendar": SLOT_CALENDARS[g]["label"],
        "month": first.strftime("%Y-%m"),
        **({"date": day.isoformat()} if day else {}),
        "free_count": len(free),
        "full_count": sum(1 for s in slots if s["status"] == "full"),
        "days": [{"date": d, "slots": v} for d, v in sorted(by_day.items())],
        "status_meaning": {"available": "가능(예약 가능)", "full": "마감(다른 사람이 예약함)", "unavailable": "불가(운영 안 함)"},
        "notes": ["예약은 \ue000career_program_apply\ue001에 group·date·time_code(·VR은 room)를 줘서 해."],
    }


# ---------------------------------------------------------------------------
# Personal: my applications, mentoring
# ---------------------------------------------------------------------------

MY_PAGES = {
    "program": ("/student/mypage/program", "프로그램 신청 내역"),
    "vr": ("/student/mypage/vr", "VR 면접의 신 신청 내역"),
    "mentoring_questions": ("/student/mypage/mentoqu", "나의 멘토링 질문 내역"),
    "mentoring_answers": ("/student/mypage/mentoans", "나의 멘토링 답변 내역"),
    "mentor": ("/student/mypage/mento", "멘토 신청 정보"),
}


def parse_my_table(html_text: str) -> dict[str, Any]:
    sec = _section(html_text)
    tm = re.search(r'<table class="t_list">.*?</table>', sec, re.S)
    rows_out = []
    headers: list[str] = []
    if tm:
        thead = re.search(r"<thead>(.*?)</thead>", tm.group(0), re.S)
        headers = [_one(h) for h in re.findall(r"<th[^>]*>(.*?)</th>", thead.group(1) if thead else "", re.S)]
        for row in _rows(tm.group(0)):
            cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
            if len(cells) <= 1 and "없습니다" in _plain(row):
                continue
            rec: dict[str, Any] = {}
            for i, cell in enumerate(cells):
                key = headers[i] if i < len(headers) else f"col{i + 1}"
                val = _one(cell)
                if val:
                    rec[key] = val
            m = re.search(r"program\.cancleData\(\s*'?(\d+)'?\s*\)", row)
            if m:
                rec["application_id"] = int(m.group(1))
                rec["cancel"] = "program"
            m = re.search(r"program\.cancelVrData\(\s*'?(\d+)'?\s*\)", row)
            if m:
                rec["application_id"] = int(m.group(1))
                rec["cancel"] = "vr"
            links = [_abs(h) for h in re.findall(r'href="([^"]+)"', row)]
            links = [u for u in links if u and urllib.parse.urlparse(u).hostname == _HOST]
            if links:
                rec["link"] = links[0]
            m = re.search(r"\b(?:no|idx|program_apply_index)=(\d+)", " ".join(links))
            if m and "application_id" not in rec:
                rec["id"] = int(m.group(1))
            if rec:
                rows_out.append(rec)
    if not tm:
        info = _plain(sec)
        return {"total": None, "columns": [], "rows": [], "text": info[:4000]}
    return {"total": _total(sec), "columns": headers, "rows": rows_out}


def career_my(kind: str = "program", *, year: Any = "", term: Any = "", program_code: str = "", keyword: str = "", client: Any = None) -> dict[str, Any]:
    """The student's own records on the career site: program applications, VR bookings, mentoring questions/answers, mentor application."""
    k = _s(kind) or "program"
    if k not in MY_PAGES:
        raise security.InputValidationError("kind는 " + "|".join(MY_PAGES) + " 중 하나야.")
    path, label = MY_PAGES[k]
    params: dict[str, Any] | None = None
    if k == "program":
        y = _s(year)
        if y and not re.fullmatch(r"\d{4}", y):
            raise security.InputValidationError("year는 4자리 연도로 줘.")
        t = _s(term)
        if t and t not in ("1", "2"):
            raise security.InputValidationError("term은 1 또는 2야.")
        if len(_s(keyword)) > 100 or len(_s(program_code)) > 10:
            raise security.InputValidationError("검색어가 너무 길어.")
        params = {"selyear": y, "selterm": t, "selprogramcode": _s(program_code), "keyword": _s(keyword)}
    page = _client(client).page(path, params)
    data = parse_my_table(page)
    out = {"ok": True, "kind": k, "title": label, **data}
    if k == "program":
        out["program_filter"] = [o for o in parse_select_options(page).get("selprogramcode", []) if o["code"]]
    if any(r.get("cancel") for r in data["rows"]):
        out["notes"] = ["취소는 \ue000career_program_cancel\ue001에 application_id를 줘서 해."]
    return out


MENTOR_FIELDS = {"all": "", "name": "T1.NAME", "company": "T1.COMP_NAME", "department": "T1.COMP_DEPTNM", "major": "T1.DEPTNM1,T1.DEPTNM2"}
MENTOR_CATEGORIES = ["전체", "국내기업", "공사/공공기관", "행정기관", "해외/외국계기업", "국제기구/NGO", "공연예술", "기타"]


def _mentor_card(block: str) -> dict[str, Any]:
    def p(cls: str) -> str:
        m = re.search(rf'<p class="{cls}"[^>]*>(.*?)</p>', block, re.S)
        return _one(m.group(1)) if m else ""

    rec: dict[str, Any] = {
        "category": p("tab_txt_01"),
        "badge": p("tab_txt_02"),
        "position": p("aff"),
        "name": p("name"),
        "company": p("company"),
    }
    for tit, inner in re.findall(r'<p class="tit">(.*?)</p>\s*<ul>(.*?)</ul>', block, re.S):
        vals = [_one(x) for x in re.findall(r"<li>(.*?)</li>", inner, re.S) if _one(x)]
        rec[_one(tit)] = ", ".join(vals)
    m = re.search(r"mentoring\.(?:registview|registqu)\('(\d+)'", block)
    if m:
        rec["mentor_no"] = int(m.group(1))
    return {k: v for k, v in rec.items() if v not in ("", None)}


def career_mentors(
    page: Any = 1, *, keyword: str = "", field: str = "all", category: str = "", page_size: Any = 12, client: Any = None
) -> dict[str, Any]:
    """Online alumni mentors (온라인 동문 멘토링): company, department, college, major. Names are masked by the site."""
    p = _page_no(page)
    size = _int(page_size) or 12
    if size not in (12, 20, 30, 50):
        raise security.InputValidationError("page_size는 12, 20, 30, 50 중 하나야.")
    sf = MENTOR_FIELDS.get(_s(field) or "all")
    if sf is None:
        raise security.InputValidationError("field는 all|name|company|department|major 중 하나야.")
    if len(_s(keyword)) > 100:
        raise security.InputValidationError("검색어가 너무 길어.")
    cat = _s(category)
    tab = ""
    if cat:
        norm = [re.sub(r"[\s/]", "", x) for x in MENTOR_CATEGORIES]
        key = re.sub(r"[\s/]", "", cat)
        if cat.isdigit() and 0 <= int(cat) < len(MENTOR_CATEGORIES):
            tab = cat
        elif key in norm:
            tab = str(norm.index(key))
        else:
            raise security.InputValidationError("category는 " + ", ".join(MENTOR_CATEGORIES) + " 중 하나야.")
        if tab == "0":
            tab = ""
    params = {"page": p, "page_limit": size, "search_field": sf, "keyword": _s(keyword), "comp_company": tab}
    html_text = _client(client).page("/student/mentoring/mentoring", params)
    sec = _section(html_text)
    starts = [m.start() for m in re.finditer(r'<li class="\s*cont_box type2[^"]*"', sec)]
    cards = []
    for i, s in enumerate(starts):
        block = sec[s : starts[i + 1] if i + 1 < len(starts) else sec.find('<ul class="page_list"', s) if sec.find('<ul class="page_list"', s) > 0 else len(sec)]
        card = _mentor_card(block)
        if card.get("mentor_no"):
            cards.append(card)
    return {
        "ok": True,
        "page": p,
        "total": _total(sec),
        "last_page": _last_page(sec),
        "count": len(cards),
        "mentors": cards,
        "notes": ["질문은 \ue000career_mentoring_ask\ue001에 mentor_no를 줘서 해. 답은 \ue000career_my kind=mentoring_questions\ue001에서 봐."],
    }


def career_mentor(mentor_no: Any, *, client: Any = None) -> dict[str, Any]:
    """One alumni mentor's details and previous career."""
    no = _int(mentor_no)
    if not no or no < 1:
        raise security.InputValidationError("mentor_no를 숫자로 줘.")
    sec = _section(_client(client).page("/student/mentoring/mentoring/view", {"no": no}))
    box = re.search(r'<li class="cont_box type2">(.*?)</li>\s*</ul>\s*</div>', sec, re.S)
    if not box:
        raise RuntimeError("멘토 정보를 찾지 못했어. 없는 멘토 번호일 수 있어.")
    card = _mentor_card(box.group(1))
    card["mentor_no"] = no
    careers = []
    tm = re.search(r"<caption>이전 경력</caption>.*?</table>", sec, re.S)
    if tm:
        for row in _rows(tm.group(0)):
            cells = [_one(x) for x in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
            if len(cells) >= 3:
                careers.append({"company": cells[0], "department": cells[1], "joined": cells[2]})
    card["previous_career"] = careers
    return {"ok": True, "mentor": card, "url": f"{ORIGIN}/student/mentoring/mentoring/view?no={no}"}


# ---------------------------------------------------------------------------
# Forms: read the site's own application form, fill it from the caller's answers
# ---------------------------------------------------------------------------

from html.parser import HTMLParser  # noqa: E402

# Fields the site prefills from the session or that carry the student's own contact data: sent, never printed.
PERSONAL_FIELDS = frozenset({"user_name", "hakbun", "deptnm1", "deptnm2", "id", "name", "email", "ppon", "mphon", "birth_ymd"})
# Convenience arguments -> form field names they fill when the form has them.
PROFILE_ARGS = {
    "year_level": ("schl_year",),
    "term": ("term",),
    "gender": ("schl_sex", "user_gender"),
    "phone": ("ppon",),
    "mobile": ("mphon",),
    "email": ("email",),
    "birth_date": ("birth_ymd",),
}
CONSENT_IDS = {"agree": "privacy_consent", "agree_c3": "clinic_once_per_case"}


def _flags(cls: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m = re.search(r"\{([^}]*)\}", cls or "")
    if not m:
        return out
    body = m.group(1)
    r = re.search(r"'required'\s*:\s*(true|false)", body)
    if r:
        out["required"] = r.group(1) == "true"
    ml = re.search(r"'maxlength'\s*:\s*(\d+)", body)
    if ml:
        out["max_bytes"] = int(ml.group(1))
    ime = re.search(r"'ime'\s*:\s*'(\w+)'", body)
    if ime:
        out["format"] = ime.group(1)
    return out


class _FormParser(HTMLParser):
    def __init__(self, form_id: str) -> None:
        super().__init__(convert_charrefs=True)
        self.form_id = form_id
        self.in_form = False
        self.form_depth = 0
        self.controls: list[dict[str, Any]] = []
        self.outside: list[dict[str, Any]] = []
        self.question = ""
        self.row_label = ""
        self._cap: str | None = None
        self._buf: list[str] = []
        self._labels: list[list[dict[str, Any]]] = []
        self._label_text: list[list[str]] = []
        self._li: list[dict[str, Any] | None] = []
        self._select: dict[str, Any] | None = None
        self._option: dict[str, Any] | None = None
        self._textarea: dict[str, Any] | None = None
        self._file_required = False
        self._pos = 0  # tree order of every named control (what FormData walks)

    # -- helpers
    def _add(self, ctl: dict[str, Any]) -> None:
        ctl["pos"] = self._pos
        self._pos += 1
        ctl["question"] = self.question
        ctl["row_label"] = self.row_label
        if self.in_form:
            self.controls.append(ctl)
        else:
            self.outside.append(ctl)
        if self._labels:
            self._labels[-1].append(ctl)

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        a = {k: (v if v is not None else "") for k, v in attrs_list}
        if tag == "form":
            if a.get("id") == self.form_id or a.get("name") == self.form_id:
                self.in_form = True
                self.form_depth = 1
            elif self.in_form:
                self.form_depth += 1
            return
        if tag == "h2" or tag == "th":
            self._cap = tag
            self._buf = []
            if tag == "h2":
                self.row_label = ""
            return
        if tag == "tr":
            self.row_label = ""
        if tag == "br" and self._cap:
            self._buf.append(" ")
        if tag == "li":
            self._li.append(None)
            return
        if tag == "label":
            self._labels.append([])
            self._label_text.append([])
            return
        if tag == "select":
            fl = _flags(a.get("class", ""))
            self._select = {"tag": "select", "type": "select", "name": a.get("name", ""), "id": a.get("id", ""), "title": a.get("title", ""),
                            "options": [], "disabled": "disabled" in a, **fl}
            self._add(self._select)
            return
        if tag == "option" and self._select is not None:
            self._option = {"value": a.get("value"), "label": "", "selected": "selected" in a}
            self._select["options"].append(self._option)
            return
        if tag == "textarea":
            fl = _flags(a.get("class", ""))
            self._textarea = {"tag": "textarea", "type": "textarea", "name": a.get("name", ""), "id": a.get("id", ""), "title": a.get("title", ""),
                              "placeholder": a.get("placeholder", ""), "value": "", "disabled": "disabled" in a, **fl}
            self._add(self._textarea)
            return
        if tag == "input":
            typ = (a.get("type") or "text").lower()
            fl = _flags(a.get("class", ""))
            name = a.get("name", "")
            if not name:
                if fl.get("required") and "filename" in a.get("class", ""):
                    self._file_required = True
                return
            ctl = {"tag": "input", "type": typ, "name": name, "id": a.get("id", ""), "title": a.get("title", ""), "value": a.get("value", ""),
                   "has_value": "value" in a,
                   "placeholder": a.get("placeholder", ""), "checked": "checked" in a, "disabled": "disabled" in a, "readonly": "readonly" in a, **fl}
            if typ == "file":
                ctl["required"] = self._file_required
                ctl["multiple"] = "multiple" in a
                self._file_required = False
            if typ in ("radio", "checkbox"):
                if self._li:
                    self._li[-1] = ctl
            elif typ in ("text", "email", "tel") and self._li and self._li[-1] is not None:
                anchor = self._li[-1]
                ctl["attached_to"] = {"name": anchor["name"], "value": anchor.get("value", "")}
            self._add(ctl)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self.in_form:
            self.form_depth -= 1
            if self.form_depth <= 0:
                self.in_form = False
            return
        if tag in ("h2", "th") and self._cap == tag:
            text = re.sub(r"\s+", " ", "".join(self._buf)).strip()
            if tag == "h2":
                self.question = text
            else:
                self.row_label = text
            self._cap = None
            return
        if tag == "li" and self._li:
            self._li.pop()
            return
        if tag == "label" and self._labels:
            ctls = self._labels.pop()
            text = re.sub(r"\s+", " ", "".join(self._label_text.pop())).strip()
            for c in ctls:
                c["label"] = text
            return
        if tag == "select":
            self._select = None
            return
        if tag == "option":
            if self._option is not None:
                self._option["label"] = re.sub(r"\s+", " ", self._option["label"]).strip()
                if self._option["value"] is None:
                    lab = self._option["label"]
                    self._option["value"] = "" if lab in ("선택", "전체", "선택해주세요", "") else lab
            self._option = None
            return
        if tag == "textarea":
            self._textarea = None

    def handle_data(self, data: str) -> None:
        if self._cap:
            self._buf.append(data)
        if self._label_text:
            self._label_text[-1].append(data)
        if self._option is not None:
            self._option["label"] += data
        if self._textarea is not None:
            self._textarea["value"] += data


def _box_value(ctl: dict[str, Any]) -> str:
    """A checkbox/radio's submitted value: its value attribute, or "on" when it has none."""
    return ctl.get("value", "") if ctl.get("has_value", True) else "on"


def _page_toggles(text: str, controls: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The page's own inline rules that switch a field with another box:
    `$("[name='X']").attr("disabled", !$("#ID").is(":checked"))` (X is left out of the request unless box ID
    is ticked) and `$("#ID").on('click', ... $("#X").attr('class', "{'required':true}") ...)` (X becomes
    required while box ID is ticked)."""
    by_id = {c["id"]: c for c in controls if c.get("id")}
    out: dict[str, dict[str, Any]] = {}
    for m in re.finditer(r"""\$\(\s*["']\[name=['"]?([\w\[\]]+)['"]?\]["']\s*\)\.attr\(\s*["']disabled["']\s*,\s*!\s*\$\(\s*["']#([\w-]+)["']\s*\)\.is\(\s*["']:checked["']\s*\)\s*\)""", text):
        anchor = by_id.get(m.group(2))
        if anchor and anchor.get("type") in ("radio", "checkbox"):
            out.setdefault(m.group(1), {})["enabled_by"] = {"name": anchor["name"], "value": _box_value(anchor)}
    for m in re.finditer(r"""\$\(\s*["']#([\w-]+)["']\s*\)\.on\(\s*['"]click['"]\s*,\s*function\s*\(\s*\)\s*\{(.{0,600}?)\}\s*\)""", text, re.S):
        anchor = by_id.get(m.group(1))
        t = re.search(r"""\$\(\s*["']#([\w-]+)["']\s*\)\.attr\(\s*['"]class['"]\s*,\s*['"]\{\\?'required\\?'\s*:\s*true\}""", m.group(2))
        if anchor and t and t.group(1) in by_id and anchor.get("type") in ("radio", "checkbox"):
            out.setdefault(by_id[t.group(1)]["name"], {})["required_by"] = {"name": anchor["name"], "value": _box_value(anchor)}
    return out


def parse_form(page_html: str, form_id: str = "programRegistFrm") -> dict[str, Any]:
    """The site's application form as a list of fields (in page order) plus consent boxes and page defaults."""
    text = _nocomment(page_html)
    p = _FormParser(form_id)
    p.feed(text)
    p.close()
    if not p.controls:
        raise RuntimeError("신청서 양식을 찾지 못했어. 신청 기간이 아니거나 사이트 구조가 바뀌었을 수 있어.")
    fields: list[dict[str, Any]] = []
    by_name: dict[str, dict[str, Any]] = {}
    consents: list[dict[str, Any]] = []
    for ctl in p.controls + p.outside:
        inside = ctl in p.controls
        if ctl["type"] == "checkbox" and (ctl["name"] == "per_info_agre" or ctl.get("id", "").startswith("agree")):
            cid = CONSENT_IDS.get(ctl.get("id", ""), ctl.get("id") or ctl["name"])
            if any(c["id"] == cid for c in consents):
                continue
            stmt = ctl.get("label") or ctl.get("title") or ""
            q = re.sub(r"\s*\*+\s*$", "", ctl.get("question", "")).strip()
            pos = text.find(f'id="{ctl.get("id")}"') if ctl.get("id") else -1
            detail = ""
            if pos > 0:
                m = re.search(r'<div class="text_box2">(.*?)</div>', text[pos : pos + 8000], re.S)
                if m:
                    detail = _plain(m.group(1))[:2000]
            full = " ".join(x for x in (q if q and q not in stmt else "", stmt) if x).strip()
            consents.append({"id": cid, "field": ctl["name"], "inside_form": inside, "statement": full, "details": detail, "required": True,
                             "pos": ctl["pos"], "value": _box_value(ctl), "checked": ctl.get("checked", False), "disabled": ctl.get("disabled", False)})
            continue
        if not inside:
            continue
        name = ctl["name"]
        if not name:
            continue
        if name in by_name:
            f = by_name[name]
            if ctl["type"] in ("radio", "checkbox"):
                if ctl.get("title") and ctl.get("title") != f.get("question") and f.get("_title_mixed") is None:
                    f["_title_mixed"] = True
                    f["question"] = ctl.get("row_label") or ctl.get("question") or f["question"]
                f["options"].append({"value": _box_value(ctl), "label": ctl.get("label") or ctl.get("title") or ctl.get("value", ""), "checked": ctl.get("checked", False),
                                     "pos": ctl["pos"], "id": ctl.get("id", ""), "disabled": ctl.get("disabled", False)})
                f["required"] = f.get("required", False) or bool(ctl.get("required"))
            continue
        f = {k: v for k, v in ctl.items() if k not in ("tag", "label")}
        f.pop("_title_mixed", None)
        if ctl["type"] in ("radio", "checkbox"):
            f["options"] = [{"value": _box_value(ctl), "label": ctl.get("label") or ctl.get("title") or ctl.get("value", ""), "checked": ctl.get("checked", False),
                             "pos": ctl["pos"], "id": ctl.get("id", ""), "disabled": ctl.get("disabled", False)}]
            f["question"] = ctl.get("title") or ctl.get("question", "")
            f.pop("value", None)
        elif ctl["type"] in ("textarea", "file"):
            f["question"] = ctl.get("row_label") or ctl.get("question") or ctl.get("title", "")
        else:
            f["question"] = ctl.get("row_label") or ctl.get("title") or ctl.get("question", "")
        f["question"] = re.sub(r"\s*\*+\s*$", "", _s(f["question"]))
        by_name[name] = f
        fields.append(f)
    defaults: dict[str, str] = {}
    m = re.search(r"var\s+thisTerm\s*=\s*'(\d)'", text)
    if m:
        defaults["term"] = m.group(1)
    insert = re.search(r"program\.(insert|update)\('([A-Z0-9]*)'", text)
    return {
        "fields": fields,
        "consents": consents,
        "defaults": defaults,
        "toggles": _page_toggles(text, p.controls),
        "form_type": insert.group(2) if insert and insert.group(1) == "insert" else "",
        "mode": insert.group(1) if insert else "",
    }


def _norm_key(v: str) -> str:
    return re.sub(r"[\s?？.,·()\[\]*:/]+", "", _s(v)).lower()


def _match_option(f: dict[str, Any], value: Any) -> str | None:
    v = _s(value)
    opts = [o for o in f.get("options", []) if _s(o.get("value")) != "" or f["type"] != "select"]
    for o in opts:
        if _s(o["value"]) == v:
            return _s(o["value"])
    key = _norm_key(v)
    if not key:
        return None
    for o in opts:
        if _norm_key(o.get("label", "")) == key:
            return _s(o["value"])
    part = [o for o in opts if key in _norm_key(o.get("label", ""))]
    if len(part) == 1:
        return _s(part[0]["value"])
    return None


_GENDER = {"m": "M", "male": "M", "남": "M", "남자": "M", "남성": "M", "f": "F", "female": "F", "여": "F", "여자": "F", "여성": "F"}


def _gender_for(f: dict[str, Any], value: Any) -> str | None:
    g = _GENDER.get(_s(value).lower())
    if not g:
        return _match_option(f, value)
    for o in f.get("options", []):
        ov = _s(o["value"]).lower()
        if (g == "M" and ov in ("m", "male")) or (g == "F" and ov in ("f", "female")):
            return _s(o["value"])
    return None


def _utf8_len(s: str) -> int:
    return len(s.encode("utf-8"))


def _find_field(fields: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    for f in fields:
        if f["name"] == key:
            return f
    nk = _norm_key(key)
    if not nk:
        return None
    hits = [f for f in fields if f["type"] != "hidden" and nk in (_norm_key(f.get("question", "")), _norm_key(f.get("row_label", "")))]
    if len(hits) == 1:
        return hits[0]
    hits = [f for f in fields if f["type"] != "hidden" and nk and nk in _norm_key(f.get("question", ""))]
    return hits[0] if len(hits) == 1 else None


def describe_form(form: dict[str, Any], *, skip: frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """Questions the caller answers (hidden and slot fields left out)."""
    out = []
    for f in form["fields"]:
        if f["type"] == "hidden" or f["name"] in skip or f.get("disabled") and f["type"] == "select":
            continue
        q: dict[str, Any] = {"name": f["name"], "question": f.get("question", ""), "kind": f["type"], "required": bool(f.get("required"))}
        if f["type"] in ("radio", "checkbox", "select"):
            q["options"] = [{"value": o["value"], "label": o["label"]} for o in f.get("options", []) if _s(o.get("value")) != "" or f["type"] != "select"]
            if f["type"] == "checkbox":
                q["multiple"] = True
        if f.get("max_bytes"):
            q["max_bytes"] = f["max_bytes"]
        if f.get("format"):
            q["format"] = f["format"]
        if f.get("placeholder"):
            q["hint"] = f["placeholder"]
        if f.get("attached_to"):
            q["only_when"] = f["attached_to"]
        if f["name"] in PERSONAL_FIELDS:
            q["personal"] = True
        out.append(q)
    return out


class _FileSlot:
    """Marks where a page's <input type="file"> sits among the form's entries (FormData keeps that order)."""

    def __repr__(self) -> str:
        return "<file input>"


FILE_SLOT = _FileSlot()
# FormData sends an untouched <input type="file"> as one empty part (filename="", application/octet-stream).
EMPTY_FILE = {"name": "", "data": b"", "content_type": "application/octet-stream"}

# program.insert(type): which hidden `_arr` fields it fills from the ticked boxes before `new FormData(form)`.
# survey_group "0" / other picks the set for B1 and C4; None = sets the field to ''.
_ARR_RULES: dict[str, Any] = {
    "A1": {"*": ["ans_4"]},
    "B1": {"0": ["ans_1", "ans_6", "ans_12"], "*": ["ans_18"]},
    "C1": {"*": ["ans_2"]},
    "C2": {"*": []},
    "C3": {"*": []},
    "C4": {"0": ["ans_1", "ans_3", "ans_5"], "*": None},
    "VR": {"*": []},
}
_UPDATE_ARR = ["ans_1", "ans_2", "ans_3", "ans_4", "ans_5", "ans_6", "ans_12", "ans_18"]  # program.update()


def _one_line(v: str) -> str:
    """A text <input>'s value: the browser strips line breaks from it."""
    return re.sub(r"[\r\n]", "", v)


def fill_form(
    form: dict[str, Any],
    answers: dict[str, Any],
    *,
    fixed: dict[str, str] | None = None,
    use_current: bool = False,
    consents_on: Any = (),
) -> tuple[list[tuple[str, Any]], list[str], list[str], dict[str, Any]]:
    """-> (entries to send in the page's tree order, missing, problems, chosen answers for display).

    The entries are what `new FormData(#programRegistFrm)` holds once the answers are entered and the
    site's program.insert/update has filled its hidden `_arr` fields: disabled controls left out, ticked
    boxes at their own place, every file input as FILE_SLOT (see _place_files), and the consent boxes
    named in `consents_on` (ids) when they sit inside the form."""
    fixed = dict(fixed or {})
    fields = form["fields"]
    toggles = form.get("toggles") or {}
    chosen: dict[str, Any] = {}
    problems: list[str] = []
    resolved: dict[str, Any] = {}
    for key, val in (answers or {}).items():
        f = _find_field(fields, str(key))
        if f is None or f["type"] == "hidden":
            problems.append(f"'{key}' 문항을 이 신청서에서 찾지 못했어.")
            continue
        if f["name"] in fixed:
            continue
        if f["type"] in ("radio", "select"):
            v = _gender_for(f, val) if f["name"] in ("schl_sex", "user_gender") else _match_option(f, val)
            if v is None:
                problems.append(f"'{f.get('question') or f['name']}'에 '{val}'는 고를 수 없어. 가능: " + ", ".join(f"{o['value']}={o['label']}" for o in f["options"] if _s(o["value"]) != ""))
                continue
            resolved[f["name"]] = v
        elif f["type"] == "checkbox":
            vals = val if isinstance(val, (list, tuple)) else [x for x in re.split(r"\s*,\s*", _s(val)) if x]
            picked = []
            for x in vals:
                m = _match_option(f, x)
                if m is None:
                    problems.append(f"'{f.get('question') or f['name']}'에 '{x}'는 고를 수 없어.")
                elif m not in picked:
                    picked.append(m)
            resolved[f["name"]] = picked
        elif f["type"] == "file":
            continue
        else:
            resolved[f["name"]] = "" if val is None else str(val)

    def ticked(name: str) -> list[dict[str, Any]]:
        """Options of a radio/checkbox group that end up checked, in tree order."""
        f = next((x for x in fields if x["name"] == name and x["type"] in ("radio", "checkbox")), None)
        if f is None:
            return []
        if name in resolved:
            want = resolved[name] if isinstance(resolved[name], list) else [resolved[name]]
            return [o for o in f["options"] if o["value"] in want]
        cur = [o for o in f["options"] if o.get("checked")]  # boxes the page itself ticks
        return cur[-1:] if f["type"] == "radio" else cur

    def is_on(ref: dict[str, Any]) -> bool:
        return any(o["value"] == ref["value"] for o in ticked(ref["name"]))

    # hidden `_arr` fields the site's script fills right before building the FormData
    arr: dict[str, str] = {}
    hidden_names = {f["name"] for f in fields if f["type"] == "hidden"}
    survey_group = next((_s(f.get("value")) for f in fields if f["name"] == "survey_group"), "")
    if form.get("mode") == "update":
        for base in _UPDATE_ARR:
            arr[base + "_arr"] = "".join(o["value"] for o in ticked(base))
    elif form.get("form_type") in _ARR_RULES:
        rule = _ARR_RULES[form["form_type"]]
        bases = rule.get(survey_group, rule["*"]) if survey_group == "0" else rule["*"]
        if bases is None:  # C4 with another survey group: the script blanks them
            for base in ("ans_1", "ans_3", "ans_5"):
                arr[base + "_arr"] = ""
        else:
            for base in bases:
                arr[base + "_arr"] = "".join(o["value"] for o in ticked(base))
    else:  # a form type the script does not know: fill each `_arr` from its own boxes
        for name in hidden_names:
            if name.endswith("_arr") and any(f["name"] == name[:-4] and f["type"] in ("radio", "checkbox") for f in fields):
                arr[name] = "".join(o["value"] for o in ticked(name[:-4]))

    entries: list[tuple[int, str, Any]] = []
    missing: list[str] = []
    for f in fields:
        name, typ, pos = f["name"], f["type"], f["pos"]
        label = f.get("question") or name
        tg = toggles.get(name, {})
        if tg.get("enabled_by"):
            if not is_on(tg["enabled_by"]):
                continue  # the page disables it, so the browser leaves it out
        elif f.get("disabled"):
            continue
        required = bool(f.get("required"))
        if tg.get("required_by"):
            required = is_on(tg["required_by"])
        if typ == "file":
            entries.append((pos, name, FILE_SLOT))
            continue
        if name in fixed:
            entries.append((pos, name, fixed[name]))
            continue
        if typ == "hidden":
            entries.append((pos, name, arr[name] if name in arr else f.get("value", "")))
            continue
        att = f.get("attached_to")
        if att and not tg:
            selected = is_on(att)
            if not selected and required:
                continue  # the site disables this box unless its option is picked
        if typ in ("radio", "checkbox"):
            opts = ticked(name)
            if typ == "radio":
                opts = opts[-1:]
            if not opts and required:
                missing.append(f"{name}: {label}")
            for o in opts:
                if not o.get("disabled"):
                    entries.append((o["pos"], name, o["value"]))
            if opts:
                chosen[name] = opts[0]["value"] if typ == "radio" else [o["value"] for o in opts]
        elif typ == "select":
            v = resolved.get(name)
            if v is None:
                sel = next((o["value"] for o in f["options"] if o.get("selected")), None)
                v = sel if sel is not None else form["defaults"].get(name)
            if v is None or v == "":
                if required:
                    missing.append(f"{name}: {label}")
                    v = ""
                else:  # an untouched select sends its first option
                    v = f["options"][0]["value"] if f.get("options") else ""
            entries.append((pos, name, v))
            if v:
                chosen[name] = v
        else:
            v = resolved.get(name)
            if v is None:
                v = _s(f.get("value")) if (use_current or f.get("readonly") or f.get("value")) else ""
            v = v.replace("\r\n", "\n").replace("\r", "\n")
            if typ != "textarea":
                v = _one_line(v)
            if not v.strip() and required:
                missing.append(f"{name}: {label}")
            mb = f.get("max_bytes")
            if mb and _utf8_len(v) > mb:
                problems.append(f"'{label}'는 {mb}바이트까지야 (지금 {_utf8_len(v)}바이트, 한글은 글자당 3바이트로 셌어).")
            fmt = f.get("format")
            if v and fmt == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
                problems.append(f"'{label}' 형식이 이메일이 아니야.")
            if v and fmt == "tel" and not re.fullmatch(r"[\d\-+() ]{7,20}", v):
                problems.append(f"'{label}'는 전화번호 형식(숫자와 -)으로 줘.")
            if v and fmt == "date" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
                problems.append(f"'{label}'는 YYYY-MM-DD로 줘.")
            entries.append((pos, name, v))
            if v:
                chosen[name] = "(본인 정보, 표시 안 함)" if name in PERSONAL_FIELDS else v
    on = set(consents_on or ())
    for cs in form.get("consents", []):
        if cs.get("inside_form") and cs["id"] in on and not cs.get("disabled") and "pos" in cs:
            entries.append((cs["pos"], cs["field"], cs.get("value", "on")))
    entries.sort(key=lambda e: e[0])
    return [(n, v) for _, n, v in entries], missing, problems, chosen


def _place_files(pairs: list[tuple[str, Any]], files: list[dict[str, Any]]) -> list[tuple[str, Any]]:
    """Put the attachments where the page's file input sits (one part per file); a file input left empty
    becomes the empty part FormData sends. Files with no file input in the form (inputs the page adds on
    click, at the end of the form) go last."""
    out: list[tuple[str, Any]] = []
    pending = list(files or [])
    for k, v in pairs:
        if v is FILE_SLOT:
            if pending:
                out += [(k, f) for f in pending]
                pending = []
            else:
                out.append((k, dict(EMPTY_FILE)))
        else:
            out.append((k, v))
    out += [("file[]", f) for f in pending]
    return out


def _mask_fields(pairs: list[tuple[str, Any]]) -> list[list[str]]:
    shown = []
    for k, v in pairs:
        if v is FILE_SLOT:
            shown.append([k, "(파일 칸: 첨부한 파일, 없으면 빈 파일 칸 그대로)"])
        elif isinstance(v, dict):
            shown.append([k, f"(파일: {v.get('name')})" if v.get("name") else "(빈 파일 칸: 파일 없음)"])
        elif k in PERSONAL_FIELDS:
            shown.append([k, "(본인 정보, 표시 안 함)" if v else ""])
        else:
            shown.append([k, v if len(v) <= 300 else v[:300] + "…"])
    return shown


def _confirmations(given: Any) -> set[str]:
    if given is None:
        return set()
    if isinstance(given, str):
        return {x for x in re.split(r"[,\s]+", given) if x}
    if isinstance(given, dict):
        return {_s(k) for k, v in given.items() if v is True or _s(v).lower() in ("y", "yes", "true", "1", "동의")}
    if not isinstance(given, (list, tuple, set)):
        raise security.InputValidationError("confirm은 확인한 항목 id 목록으로 줘.")
    return {_s(x) for x in given if _s(x)}


_FAILURES = [
    ("already_applied", ("이미 등록", "이미 신청", "중복")),
    ("limit", ("2번만", "2회", "학기당", "주 1회", "횟수")),
    ("outside_period", ("신청기간", "기간이 아닙", "기간이 아닌")),
    ("full", ("마감", "정원", "인원이")),
    ("taken", ("이미 예약", "예약이 잡혀")),
    ("not_bookable", ("불가능한 날짜", "예약이 불가")),
    ("not_eligible", ("대상자가 아닙", "대상이 아닙")),
    ("login", ("로그인",)),
]


def _failure_code(msg: str) -> str:
    for code, words in _FAILURES:
        if any(w in msg for w in words):
            return code
    return "refused"


def _site_result(resp: dict[str, Any]) -> dict[str, Any]:
    ok = _s(resp.get("response")).lower() == "success"
    msg = re.sub(r"<[^>]+>", " ", _s(resp.get("msg")))
    msg = re.sub(r"\s+", " ", html_lib.unescape(msg)).strip()[:300]
    out: dict[str, Any] = {"ok": ok, "site_response": _s(resp.get("response"))[:40]}
    if msg:
        out["site_message"] = msg
    if not ok:
        out["status"] = "refused"
        out["reason"] = _failure_code(msg)
    return out


# ---------------------------------------------------------------------------
# Acts: apply / book, edit, cancel
# ---------------------------------------------------------------------------

UNVERIFIED_NOTE = "학교 화면 코드(program.js / mentoring.js와 신청서 화면)와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어 (verified=false)."
SLOT_GROUPS = ("G02", "G11")  # the slot is part of the application itself
MAX_ATTACH = 5


def _load_attachments(files: Any, *, allow_arbitrary_local: bool) -> list[dict[str, Any]]:
    if not files:
        return []
    if isinstance(files, (str, dict)):
        files = [files]
    from . import etl_acts

    loaded = etl_acts._load_files(list(files), allow_arbitrary_local=allow_arbitrary_local)
    if len(loaded) > MAX_ATTACH:
        raise security.InputValidationError(f"첨부파일은 {MAX_ATTACH}개까지만 올릴게.")
    return loaded


def _check_answers(answers: Any) -> dict[str, Any]:
    if answers is None:
        return {}
    if not isinstance(answers, dict):
        raise security.InputValidationError("answers는 {문항 이름이나 질문: 답} 형태로 줘.")
    if len(answers) > 60:
        raise security.InputValidationError("answers는 60개 문항까지야.")
    out: dict[str, Any] = {}
    for k, v in answers.items():
        key = _s(k)
        if not key or len(key) > 200:
            raise security.InputValidationError("answers의 문항 이름이 비었거나 너무 길어.")
        if isinstance(v, (list, tuple)):
            if len(v) > 30 or any(not isinstance(x, (str, int)) or len(str(x)) > 200 for x in v):
                raise security.InputValidationError(f"'{key}'의 답 목록이 너무 길어.")
            out[key] = [str(x) for x in v]
        elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
            if len(str(v)) > 8000:
                raise security.InputValidationError(f"'{key}'의 답이 너무 길어 (8000자까지).")
            out[key] = str(v)
        else:
            raise security.InputValidationError(f"'{key}'의 답은 문자열이나 문자열 목록으로 줘.")
    return out


def _norm_time_code(group: str, time_code: Any, slots: list[dict[str, Any]], day: str) -> str:
    v = _s(time_code).upper()
    if re.fullmatch(r"(TB|VT)\d{2}", v):
        return v
    # allow '14:00' / '14' / '2시' style: match the slot's own time text on that day
    m = re.match(r"(\d{1,2})", v)
    if not m:
        raise security.InputValidationError("time_code는 달력의 시간 코드(예: TB60, VT10)나 시작 시각(예: 14:00)으로 줘.")
    h = int(m.group(1))
    for s in slots:
        if s["date"] != day:
            continue
        sm = re.match(r"(\d{1,2})", s["time"])
        if sm and int(sm.group(1)) in (h, h + 12):
            return s["time_code"]
    raise security.InputValidationError(f"{day}에 {time_code} 시작 슬롯을 달력에서 찾지 못했어.")


def _check_slot(c: Any, group: str, date: Any, time_code: Any, room: Any = "") -> tuple[dict[str, Any], list[str]]:
    day = _parse_date(date)
    slots = _fetch_slots(c, group, day.replace(day=1))
    code = _norm_time_code(group, time_code, slots, day.isoformat())
    room_s = _s(room).upper()
    if room_s and not room_s.startswith("VR"):
        room_s = {"1": "VR10", "2": "VR20"}.get(room_s, room_s)
    cands = [s for s in slots if s["date"] == day.isoformat() and s["time_code"] == code]
    if group == "G11":
        if room_s:
            cands = [s for s in cands if s.get("room") == room_s]
        else:
            free = [s for s in cands if s["status"] == "available"]
            cands = free[:1] or cands[:1]
    problems = []
    if not cands:
        problems.append(f"{day.isoformat()} {code} 슬롯이 달력에 없어.")
        return {"date": day.isoformat(), "time_code": code, "room": room_s}, problems
    s = cands[0]
    if s["status"] == "full":
        problems.append(f"{day.isoformat()} {s['time']}은 이미 마감됐어 (taken).")
    elif s["status"] != "available":
        problems.append(f"{day.isoformat()} {s['time']}은 예약을 받지 않는 시간이야 (불가).")
    out = {"date": day.isoformat(), "time_code": code, "time": s["time"]}
    if s.get("room"):
        out["room"] = s["room"]
        out["room_name"] = s.get("room_name", "")
    return out, problems


def _regist_url(group: str, c: Any) -> tuple[str, dict[str, Any], str]:
    """(path, params, program_code) of the group's application form page."""
    spec = PROGRAM_GROUPS[group]
    if spec.get("external"):
        raise security.InputValidationError(f"{group} {spec['name']}은(는) 이제 SNU 비교과 사이트에서 신청받아: {spec['external']}")
    if group == "G11":
        return spec["regist"], {"GROUP_CODE": "G11"}, ""
    page = parse_program_page(c.page(spec["pages"][0]), group)
    opened = [i for i in page["items"] if i["status"] == "open"]
    if not opened:
        why = page["items"][0]["status"] if page["items"] else "closed"
        raise security.InputValidationError(
            f"{group} {spec['name']}은(는) 지금 신청할 수 없어 ({_STATUS_KO.get(why, why)})."
            + (f" 안내 페이지의 신청 링크: {page['extra_links'][0]}" if page["extra_links"] else "")
        )
    path = spec["regist"] or page["regist_path"]
    if path.endswith("/month"):
        path = path[: -len("/month")] + "/regist"
    return path, {"GROUP_CODE": group, "PROGRAM_CODE": opened[0]["program_code"]}, opened[0]["program_code"]


def career_program_apply(
    group: str,
    *,
    date: str = "",
    time_code: str = "",
    room: str = "",
    answers: dict[str, Any] | None = None,
    year_level: str = "",
    term: Any = "",
    gender: str = "",
    phone: str = "",
    mobile: str = "",
    email: str = "",
    birth_date: str = "",
    confirm: Any = None,
    attachments: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Apply to a career-center program / book a counseling or VR slot. Preview (nothing sent) unless `execute=True`."""
    g = _group(group)
    c = _client(client)
    answers = _check_answers(answers)
    slot: dict[str, Any] = {}
    problems: list[str] = []
    path, params, program_code = _regist_url(g, c)
    wants_g01_slot = g == "G01" and _s(answers.get("ans_7") or answers.get("해석상담 신청")) in ("0", "신청함")
    if g in SLOT_GROUPS or wants_g01_slot or (g == "G01" and _s(date)):
        if not _s(date) or not _s(time_code):
            need = "VR 면접 날짜와 시간(·방)" if g == "G11" else "상담 날짜와 시간"
            raise security.InputValidationError(f"{need}이 필요해. \ue000career_slots group={g}\ue001로 빈 시간을 보고 date·time_code를 줘.")
        slot, sp = _check_slot(c, g if g != "G01" else "G01", date, time_code, room)
        problems += sp
        if g == "G02":
            params.update(consl_ymd=slot["date"], consl_time=slot["time_code"])
        elif g == "G11":
            params.update(vrRoom=slot.get("room") or "VR10", consl_ymd=slot["date"], consl_time=slot["time_code"])
    page = c.page(path, params)
    form = parse_form(page)
    referer = ORIGIN + path + "?" + urllib.parse.urlencode(params)
    for arg, val in (("year_level", year_level), ("term", term), ("gender", gender), ("phone", phone), ("mobile", mobile), ("email", email), ("birth_date", birth_date)):
        if _s(val):
            for fname in PROFILE_ARGS[arg]:
                if any(f["name"] == fname for f in form["fields"]):
                    answers.setdefault(fname, val)
    fixed: dict[str, str] = {}
    if g == "G01":
        if slot:
            answers.setdefault("ans_7", "0")
            fixed.update(consl_ymd=slot["date"], consl_time=slot["time_code"])
        else:
            fixed.update(consl_ymd="", consl_time="")
    if g == "G02" and slot:
        fixed.update(consl_ymd=slot["date"], consl_time=slot["time_code"])
    if g == "G11" and slot:
        fixed.update(consl_ymd=slot["date"], consl_time=slot["time_code"], vr_room=slot.get("room") or "VR10")
    confirmed = _confirmations(confirm)
    pairs, missing, fill_problems, chosen = fill_form(form, answers, fixed=fixed, consents_on=confirmed)
    problems += fill_problems
    file_fields = [f for f in form["fields"] if f["type"] == "file"]
    files = _load_attachments(attachments, allow_arbitrary_local=allow_arbitrary_local)
    if files and not file_fields:
        problems.append("이 신청서에는 파일을 올리는 칸이 없어.")
    if file_fields and file_fields[0].get("required") and not files:
        missing.append(f"attachments: {file_fields[0].get('question') or '첨부파일'}")
    need = [x for x in form["consents"] if x["id"] not in confirmed]
    pairs = _place_files(pairs, files)
    skip = frozenset({"consl_ymd", "consl_time", "vr_room"})
    api = "/api/program/vrInsert" if g == "G11" else "/api/program/programInsert"
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": "vr_book" if g == "G11" else "program_apply",
        "group": g,
        "program": PROGRAM_GROUPS[g]["name"],
        "program_code": program_code,
        "form_url": referer,
        **({"slot": slot} if slot else {}),
        "questions": describe_form(form, skip=skip),
        "answers": chosen,
        "request": {"method": "POST", "url": ORIGIN + api, "encoding": "multipart/form-data", "fields": _mask_fields(pairs),
                    "files": [f["name"] for f in files], "verified": False},
        "request_verified": False,
        "notes": [UNVERIFIED_NOTE, "학번·이름·소속은 사이트가 신청서에 미리 넣어 두는 값을 그대로 보내고, 결과에는 보여 주지 않아."],
    }
    if g == "G06":
        result["notes"].append("입사지원서 클리닉은 학기당 2회까지이고, 신청하는 순간 1회로 기록돼.")
    if g == "G01":
        result["notes"].append("신청이 되면 진로검사는 외부 검사 사이트(snu.assesta.com, 학번으로 접속)에서 바로 시작해. 해석상담은 ans_7=0(신청함)과 date·time_code(G01 달력)로 같이 신청해.")
    if missing:
        result["missing"] = missing
    if problems:
        result["problems"] = problems
    if need:
        result["needs_confirmation"] = [{k: v for k, v in x.items() if k in ("id", "statement", "details")} for x in need]
    if missing or problems:
        result.update(ok=False, status="not_ready", message="빠졌거나 맞지 않는 항목이 있어서 아직 보낼 수 없어. questions를 보고 answers로 채워 줘.")
        return result
    if need:
        result.update(ok=False, status="needs_confirmation",
                      message="학생 본인이 needs_confirmation의 문구를 읽고 동의해야 해. 동의한 id만 confirm으로 넘겨 줘.")
        return result
    if not execute:
        result.update(status="preview", message="신청할 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 신청해.")
        return result
    c.page(path, params)  # fresh CSRF token from the form page right before sending
    resp = c.post(api, pairs, multipart=True, referer=referer)
    result["executed"] = True
    result.update(_site_result(resp))
    if result["ok"]:
        result["status"] = "applied"
        result["message"] = "신청했어." if g != "G11" else "VR 면접 체험실을 예약했어."
        try:
            mine = career_my("vr" if g == "G11" else "program", client=c)
            result["my_applications"] = mine.get("rows", [])[:10]
        except Exception as e:  # pragma: no cover - best effort re-read
            result["recheck_error"] = str(e)[:200]
    else:
        result["message"] = "사이트가 신청을 받지 않았어: " + result.get("site_message", "이유 없음")
    return result


def _my_row(c: Any, kind: str, app_id: Any) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    aid = _int(app_id)
    if not aid or aid < 1:
        raise security.InputValidationError("application_id를 숫자로 줘 (\ue000career_my\ue001 결과의 application_id).")
    mine = career_my(kind, client=c)
    rows = mine.get("rows", [])
    row = next((r for r in rows if r.get("application_id") == aid or r.get("id") == aid), None)
    return row, rows


def career_program_cancel(application_id: Any, *, kind: str = "program", execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Cancel one of the student's own program applications or VR bookings. Preview unless `execute=True`."""
    k = _s(kind) or "program"
    if k not in ("program", "vr"):
        raise security.InputValidationError("kind는 program 또는 vr이야.")
    c = _client(client)
    row, rows = _my_row(c, k, application_id)
    aid = _int(application_id)
    api = "/api/program/vrCancle" if k == "vr" else "/api/program/programCancle"
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": f"{k}_cancel",
        "application_id": aid,
        "request": {"method": "POST", "url": ORIGIN + api, "encoding": "application/x-www-form-urlencoded",
                    "fields": [["program_apply_index", str(aid)]], "verified": False},
        "request_verified": False,
        "notes": [UNVERIFIED_NOTE],
    }
    if row is None:
        result.update(ok=False, status="not_found", message=f"내 {'VR 예약' if k == 'vr' else '프로그램 신청'} 내역에 {aid}번이 없어. \ue000career_my\ue001로 번호를 확인해 줘.",
                      my_rows=rows[:10])
        return result
    result["application"] = row
    if row.get("cancel") is None:
        result.update(ok=False, status="not_cancellable", message="이 신청은 사이트에 취소 버튼이 없어 (이미 처리됐거나 취소 기한이 지났을 수 있어).")
        return result
    if not execute:
        result.update(status="preview", message="취소할 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 취소해.")
        return result
    resp = c.post(api, [("program_apply_index", str(aid))], multipart=False, referer=ORIGIN + MY_PAGES[k][0])
    result["executed"] = True
    result.update(_site_result(resp))
    if result["ok"]:
        result["status"] = "cancelled"
        result["message"] = "취소했어."
        try:
            result["my_applications"] = career_my(k, client=c).get("rows", [])[:10]
        except Exception as e:  # pragma: no cover
            result["recheck_error"] = str(e)[:200]
    else:
        result["message"] = "사이트가 취소를 받지 않았어: " + result.get("site_message", "이유 없음")
    return result


def career_program_edit(
    application_id: Any,
    *,
    answers: dict[str, Any] | None = None,
    attachments: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Change answers of one of the student's own applications (the site's 수정 form). Preview unless `execute=True`."""
    answers = _check_answers(answers)
    c = _client(client)
    row, rows = _my_row(c, "program", application_id)
    aid = _int(application_id)
    base: dict[str, Any] = {"ok": False, "executed": False, "action": "program_edit", "application_id": aid}
    if row is None:
        return {**base, "status": "not_found", "message": f"내 프로그램 신청 내역에 {aid}번이 없어.", "my_rows": rows[:10]}
    link = _s(row.get("link"))
    if not link:
        return {**base, "status": "not_supported", "application": row,
                "message": "이 신청에는 사이트의 수정 화면 링크가 없어. 바꾸려면 취소하고 다시 신청해야 해."}
    u = urllib.parse.urlparse(link)
    if (u.hostname or "") != _HOST:
        return {**base, "status": "not_supported", "message": "수정 링크가 경력개발센터 주소가 아니라서 열지 않았어."}
    params = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    page = c.page(u.path, params or None)
    try:
        form = parse_form(page)
    except RuntimeError:
        return {**base, "status": "not_supported", "application": row, "message": "수정 화면에서 신청서 양식을 찾지 못했어. 취소 후 다시 신청해 줘."}
    if form["mode"] != "update":
        return {**base, "status": "not_supported", "application": row, "message": "이 화면은 수정 양식이 아니야 (사이트가 수정을 막아 둔 신청일 수 있어)."}
    pairs, missing, problems, chosen = fill_form(form, answers, use_current=True,
                                                 consents_on={cs["id"] for cs in form["consents"] if cs.get("checked")})
    if not any(k == "category_code" and v for k, v in pairs):
        if any(f["name"] == "category_code" for f in form["fields"]):
            missing.append("category_code: 프로그램명(카테고리)")
    files = _load_attachments(attachments, allow_arbitrary_local=allow_arbitrary_local)
    if files and not any(f["type"] == "file" for f in form["fields"]):
        problems.append("이 수정 화면에는 파일을 올리는 칸이 없어.")
    pairs = _place_files(pairs, files)
    referer = link
    result: dict[str, Any] = {
        **base,
        "ok": True,
        "application": row,
        "questions": describe_form(form, skip=frozenset({"consl_ymd", "consl_time", "vr_room"})),
        "answers": chosen,
        "request": {"method": "POST", "url": ORIGIN + "/api/program/programUpdate", "encoding": "multipart/form-data",
                    "fields": _mask_fields(pairs), "files": [f["name"] for f in files], "verified": False},
        "request_verified": False,
        "notes": [UNVERIFIED_NOTE],
    }
    if missing or problems:
        result.update(ok=False, status="not_ready", missing=missing, problems=problems, message="빠졌거나 맞지 않는 항목이 있어.")
        return result
    if not execute:
        result.update(status="preview", message="수정할 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 바꿔.")
        return result
    c.page(u.path, params or None)
    resp = c.post("/api/program/programUpdate", pairs, multipart=True, referer=referer)
    result["executed"] = True
    result.update(_site_result(resp))
    result["status"] = "updated" if result["ok"] else "refused"
    result["message"] = "수정했어." if result["ok"] else "사이트가 수정을 받지 않았어: " + result.get("site_message", "이유 없음")
    return result


# ---------------------------------------------------------------------------
# Acts: mentoring questions
# ---------------------------------------------------------------------------


def _text_to_html(text: str) -> str:
    """Plain text -> the HTML CKEditor 4's getData() gives for it (what mentoquInsert copies into #editor):
    one <p> per paragraph, <br /> for a line break, a blank line between blocks and a trailing newline."""
    paras = [p for p in re.split(r"\n\s*\n", text.replace("\r\n", "\n").strip()) if p.strip()]
    return "".join("<p>" + html_lib.escape(p.strip(), quote=False).replace("\n", "<br />\n") + "</p>\n\n" for p in paras)[:-1] if paras else ""


def career_mentoring_ask(
    mentor_no: Any,
    *,
    title: str = "",
    content: str = "",
    interests: str = "",
    business_type: str = "",
    job_type: str = "",
    topic: str = "",
    attachments: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Post a question to an alumni mentor. Preview unless `execute=True`."""
    no = _int(mentor_no)
    if not no or no < 1:
        raise security.InputValidationError("mentor_no를 숫자로 줘 (\ue000career_mentors\ue001 결과).")
    title, content = _s(title), _s(content)
    if len(title) > 200 or len(content) > 20000:
        raise security.InputValidationError("제목은 200자, 내용은 20000자까지야.")
    c = _client(client)
    page = c.page("/student/mentoring/mentoring/registqu", {"no": no})
    form = parse_form(page, "mentoringquRegistFrm")
    for f in form["fields"]:
        if f["name"] == "content":
            f["question"] = "내용"
        if f["name"] == "content_gubun":
            f["question"] = "상세 질문 분야"
    answers: dict[str, Any] = {}
    for key, val in (("title", title), ("interests", interests), ("business_type", business_type), ("job_type", job_type), ("content_gubun", topic)):
        if _s(val):
            answers[key] = val
    if content:
        answers["content"] = _text_to_html(content)
    pairs, missing, problems, chosen = fill_form(form, answers)
    files = _load_attachments(attachments, allow_arbitrary_local=allow_arbitrary_local)
    pairs = _place_files(pairs, files)  # "파일 추가" adds file inputs at the end of the form
    mentor = _mentor_card(page[page.find("<section") :]) if "<section" in page else {}
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "action": "mentoring_ask",
        "mentor_no": no,
        "questions": describe_form(form),
        "answers": {k: v for k, v in chosen.items() if k != "content"},
        "content_preview": content[:500],
        "request": {"method": "POST", "url": ORIGIN + "/api/mentorings/mentoquInsert", "encoding": "multipart/form-data",
                    "fields": _mask_fields([(k, v if k != "content" else v[:300]) for k, v in pairs]), "files": [f["name"] for f in files], "verified": False},
        "request_verified": False,
        "notes": [UNVERIFIED_NOTE, "질문에는 사이트가 미리 넣어 두는 내 학번·이름·이메일·소속이 같이 가고 멘토가 봐 (결과에는 보여 주지 않아). 개인정보(주민번호·전화번호 등)는 본문에 쓰지 마."],
    }
    if mentor.get("company"):
        result["mentor"] = {k: v for k, v in mentor.items() if k in ("company", "position", "name", "category")}
    if missing or problems:
        result.update(ok=False, status="not_ready", missing=missing, problems=problems,
                      message="빠졌거나 맞지 않는 항목이 있어. title, content, interests(관심분야), business_type(업종), job_type(직종)이 필요해.")
        return result
    if not execute:
        result.update(status="preview", message="질문을 올릴 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 올려.")
        return result
    c.page("/student/mentoring/mentoring/registqu", {"no": no})
    resp = c.post("/api/mentorings/mentoquInsert", pairs, multipart=True,
                  referer=f"{ORIGIN}/student/mentoring/mentoring/registqu?no={no}")
    result["executed"] = True
    result.update(_site_result(resp))
    result["status"] = "posted" if result["ok"] else "refused"
    result["message"] = "멘토에게 질문을 올렸어." if result["ok"] else "사이트가 질문을 받지 않았어: " + result.get("site_message", "이유 없음")
    if result["ok"]:
        try:
            result["my_questions"] = career_my("mentoring_questions", client=c).get("rows", [])[:10]
        except Exception as e:  # pragma: no cover
            result["recheck_error"] = str(e)[:200]
    return result


def career_mentoring_delete(question_no: Any, *, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Delete one of the student's own mentoring questions. Preview unless `execute=True`."""
    c = _client(client)
    qno = _int(question_no)
    if not qno or qno < 1:
        raise security.InputValidationError("question_no를 숫자로 줘 (\ue000career_my kind=mentoring_questions\ue001 결과).")
    mine = career_my("mentoring_questions", client=c)
    rows = mine.get("rows", [])
    row = next((r for r in rows if r.get("id") == qno or _int(r.get("번호")) == qno), None)
    base: dict[str, Any] = {"executed": False, "action": "mentoring_delete", "question_no": qno}
    if row is None:
        return {**base, "ok": False, "status": "not_found", "message": f"내 멘토링 질문 내역에 {qno}번이 없어.", "my_rows": rows[:10]}
    fields: list[tuple[str, str]] = [("no", str(row.get("id") or qno))]
    referer = ORIGIN + MY_PAGES["mentoring_questions"][0]
    link = _s(row.get("link"))
    if link and urllib.parse.urlparse(link).hostname == _HOST:
        u = urllib.parse.urlparse(link)
        view = c.page(u.path, dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True)) or None)
        fm = re.search(r'<form[^>]*id="deleteMentoringFrm"[^>]*>(.*?)</form>', _nocomment(view), re.S)
        if fm:
            fields = [(_attr(t, "name"), _attr(t, "value")) for t in re.findall(r"<input[^>]*>", fm.group(1)) if _attr(t, "name")]
            fields = [(k, str(row.get("id") or qno) if k == "no" else v) for k, v in fields]
            if not any(k == "no" for k, _ in fields):
                fields.append(("no", str(row.get("id") or qno)))
        referer = link
    result = {
        **base,
        "ok": True,
        "question": row,
        "request": {"method": "POST", "url": ORIGIN + "/api/mentorings/mentoringDelete", "encoding": "multipart/form-data",
                    "fields": _mask_fields(fields), "verified": False},
        "request_verified": False,
        "notes": [UNVERIFIED_NOTE, "질문 보기 화면의 deleteMentoringFrm은 이 계정에 질문이 없어 직접 보지 못했어; mentoring.js의 mentoringDel(FormData(#deleteMentoringFrm))과 대조했어."],
    }
    if not execute:
        result.update(status="preview", message="질문을 지울 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 지워.")
        return result
    resp = c.post("/api/mentorings/mentoringDelete", fields, multipart=True, referer=referer)
    result["executed"] = True
    result.update(_site_result(resp))
    result["status"] = "deleted" if result["ok"] else "refused"
    result["message"] = "질문을 지웠어." if result["ok"] else "사이트가 삭제를 받지 않았어: " + result.get("site_message", "이유 없음")
    return result
