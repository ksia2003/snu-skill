"""
SNU Campus Life & Portal Module (`snu_core.portal`).

Provides zero-dependency, unauthenticated public tools (`access_tier="public"`):
1. `portal_calendar`: Official SNU Academic Calendar (`www.snu.ac.kr/academics/resources/calendar`).
2. `portal_notices`: Unified SNU & mySNU Campus Notices (`my.snu.ac.kr` urgent notices, plus a
   title search over the whole mySNU 전체공지 board when a keyword is given,
   `www.snu.ac.kr` general/job/bidding notices with CSRFToken-backed search & detail views,
   and `sugang.snu.ac.kr` course-registration announcements).
3. `portal_dining`: SNU Cooperative (`snuco.snu.ac.kr/foodmenu/`) daily breakfast/lunch/dinner
   menus, prices, operating hours, and peak hours across all campus cafeterias.

Security invariants:
- All outbound HTTP calls use `security.build_safe_opener(require_https=True)` (proxy-free,
  DNS-pinned against SSRF/rebinding, HTTPS-only, cross-origin credential stripping).
- Strictly bounded response reads (`MAX_PORTAL_HTTP_BYTES = 4 MiB`).
- Per-request ephemeral cookie extraction for `www.snu.ac.kr` search (zero shared mutable
  cookie jar across threads or requests).
- `O(n)` `html.parser.HTMLParser` extraction (immune to catastrophic regex backtracking)
  combined with `etl.strip_html` and `security.sanitize_urls_in_text`.
"""

from __future__ import annotations

import datetime as dt
import html
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any

from . import clock, etl, security

KST = clock.KST
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) snu-skill/0.4"
MAX_PORTAL_HTTP_BYTES = 4 * 1024 * 1024  # 4 MiB hard ceiling on portal HTML/JSON responses

SNU_MAIN_BASE = "https://www.snu.ac.kr"
MYSNU_BASE = "https://my.snu.ac.kr"
SNUCO_DINING_URL = "https://snuco.snu.ac.kr/foodmenu/"
SUGANG_BASE = "https://sugang.snu.ac.kr"

SNUNOW_BOARDS: dict[str, tuple[str, str]] = {
    # Official SNU URL path for general notices is literally `/snunow/notice/genernal`.
    "general": ("/snunow/notice/genernal", "일반공지"),
    "jobs": ("/snunow/notice/job-openings", "채용공지"),
    "bidding": ("/snunow/notice/bidding", "입찰공지"),
}

NOTICE_CATEGORIES = ("all", "mysnu", "general", "jobs", "bidding", "sugang")
MEAL_FILTERS = ("all", "breakfast", "lunch", "dinner")
MEAL_KR_ALIASES = {
    "전체": "all",
    "모두": "all",
    "all": "all",
    "아침": "breakfast",
    "조식": "breakfast",
    "breakfast": "breakfast",
    "점심": "lunch",
    "중식": "lunch",
    "lunch": "lunch",
    "저녁": "dinner",
    "석식": "dinner",
    "dinner": "dinner",
}

_ALLOWED_PORTAL_HOSTS = {
    "www.snu.ac.kr",
    "my.snu.ac.kr",
    "snuco.snu.ac.kr",
    "sugang.snu.ac.kr",
}

_SAFE_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
_DATE_YMD_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_NOTICE_ID_TOKEN_RE = re.compile(r"^(?:(mysnu|general|jobs|bidding|sugang):)?(\d{1,10})(?::(\d{1,6}))?$")


def _assert_allowed_portal_url(url: str, *, allowed_hosts: set[str] | frozenset[str] | None = None) -> str:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    permitted = allowed_hosts if allowed_hosts is not None else _ALLOWED_PORTAL_HOSTS
    if parsed.scheme != "https" or host not in permitted or host not in _ALLOWED_PORTAL_HOSTS:
        raise security.SecurityPolicyError("허용되지 않은 서울대 포털 도메인 요청을 차단했어.")
    return host


def _http_fetch(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> tuple[bytes, dict[str, list[str]], str]:
    """Perform a proxy-free, DNS-pinned, same-host-locked HTTPS request with a strict 4 MiB read cap."""
    req_host = _assert_allowed_portal_url(url, allowed_hosts=allowed_hosts)
    effective_hosts = frozenset(allowed_hosts) if allowed_hosts is not None else frozenset({req_host})
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = security.build_safe_opener(require_https=True, allowed_hosts=effective_hosts)
    try:
        with opener.open(req, timeout=timeout) as resp:
            final_url = resp.geturl() or url
            _assert_allowed_portal_url(final_url, allowed_hosts=effective_hosts)
            raw = resp.read(MAX_PORTAL_HTTP_BYTES + 1)
            if len(raw) > MAX_PORTAL_HTTP_BYTES:
                raise RuntimeError("학교 서버 응답 크기가 허용 상한(4 MiB)을 초과했어.")
            hdr_map: dict[str, list[str]] = {}
            for k in resp.headers.keys():
                kl = k.lower()
                if kl not in hdr_map:
                    hdr_map[kl] = [str(v) for v in (resp.headers.get_all(k) or [])]
            return raw, hdr_map, final_url
    except urllib.error.HTTPError as he:
        raise RuntimeError(f"학교 포털 서버가 HTTP {he.code} 응답을 반환했어.") from None
    except urllib.error.URLError as ue:
        reason_s = security.sanitize_error_text(str(getattr(ue, "reason", ue)))
        raise RuntimeError(f"학교 포털 서버 연결에 실패했어: {reason_s}") from None


def _extract_ephemeral_cookie_header(hdr_map: dict[str, list[str]]) -> str:
    """Extract sanitized `name=value` pairs from `Set-Cookie` headers for one same-origin search step."""
    pairs: dict[str, str] = {}
    for raw_sc in hdr_map.get("set-cookie", []):
        first = raw_sc.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, val = first.split("=", 1)
        name = name.strip()
        val = val.strip()
        if not _SAFE_COOKIE_NAME_RE.fullmatch(name):
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in (";", "\r", "\n") for ch in val):
            continue
        pairs[name] = val
    return "; ".join(f"{k}={v}" for k, v in pairs.items())


_NOTICE_DATE_RE = re.compile(r"(20\d{2})\s*[.\-/]\s*(\d{1,2})\s*[.\-/]\s*(\d{1,2})")


def _normalize_notice_date(text: str) -> str:
    """Turn the three boards' date styles (`2026.12.14`, `2026. 12. 14`, `2026-07-03`) into `YYYY-MM-DD`."""
    raw = _clean_line(text or "").rstrip(".")
    m = _NOTICE_DATE_RE.search(raw)
    if not m:
        return raw
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (1 <= mo <= 12 and 1 <= d <= 31):
        return raw
    return f"{y:04d}-{mo:02d}-{d:02d}"


def _clean_line(text: str) -> str:
    collapsed = re.sub(r"[ \t\r\f\v\u00a0]+", " ", html.unescape(text or "")).strip()
    return security.sanitize_urls_in_text(collapsed)


def _clean_multiline(raw_html: str) -> str:
    return security.sanitize_urls_in_text(etl.strip_html(raw_html or ""))


def _class_tokens(attrs_dict: dict[str, str]) -> set[str]:
    cls = attrs_dict.get("class") or ""
    return {tok for tok in cls.split() if tok}


def _abs_snu_url(base: str, href: str) -> str:
    raw = html.unescape((href or "").strip())
    if not raw or raw.lower().startswith("javascript:") or raw.startswith("#"):
        return ""
    joined = urllib.parse.urljoin(base, raw)
    parsed = urllib.parse.urlparse(joined)
    if parsed.scheme in ("http", "https") and (parsed.hostname or "").lower().endswith(".snu.ac.kr"):
        if parsed.scheme == "http":
            joined = urllib.parse.urlunparse(parsed._replace(scheme="https"))
        return security.sanitize_url_for_remote(joined)
    return ""


# ==============================================================================
# 1. Academic Calendar (`snu portal calendar`)
# ==============================================================================


class _AcademicCalendarParser(HTMLParser):
    """Linear-time `O(n)` parser for `www.snu.ac.kr/academics/resources/calendar`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.year_heading: str = ""
        self.raw_events: list[dict[str, str]] = []

        self._in_this_year_h3 = False
        self._this_year_buf: list[str] = []

        self._work_wrap_depth = 0
        self._current_month_label = ""
        self._in_month_text = False
        self._month_buf: list[str] = []

        self._work_depth = 0
        self._capture_field: str = ""  # "day" | "desc" | ""
        self._day_buf: list[str] = []
        self._desc_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if tag == "div":
            if self._work_wrap_depth > 0:
                self._work_wrap_depth += 1
            elif "work-wrap" in classes:
                self._work_wrap_depth = 1
                self._current_month_label = ""

            if self._work_depth > 0:
                self._work_depth += 1
            elif self._work_wrap_depth > 0 and "work" in classes:
                self._work_depth = 1
                self._day_buf = []
                self._desc_buf = []
                self._capture_field = ""

            if "this-year" in classes:
                self._this_year_seen = True

        elif tag == "h3" and getattr(self, "_this_year_seen", False) and not self.year_heading:
            self._in_this_year_h3 = True
            self._this_year_buf = []

        elif tag == "span" and self._work_wrap_depth > 0 and "month-text" in classes:
            self._in_month_text = True
            self._month_buf = []

        elif tag == "p" and self._work_depth > 0:
            if "day" in classes:
                self._capture_field = "day"
            elif "desc" in classes:
                self._capture_field = "desc"

        elif tag == "br" and self._capture_field == "desc":
            self._desc_buf.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag == "h3" and self._in_this_year_h3:
            self._in_this_year_h3 = False
            self.year_heading = _clean_line("".join(self._this_year_buf))
            self._this_year_seen = False

        elif tag == "span" and self._in_month_text:
            self._in_month_text = False
            self._current_month_label = _clean_line("".join(self._month_buf))

        elif tag == "p" and self._capture_field:
            self._capture_field = ""

        elif tag == "div":
            if self._work_depth > 0:
                self._work_depth -= 1
                if self._work_depth == 0:
                    day_s = _clean_line("".join(self._day_buf))
                    desc_s = _clean_line("".join(self._desc_buf))
                    if day_s or desc_s:
                        self.raw_events.append(
                            {
                                "month_label": self._current_month_label,
                                "day_text": day_s,
                                "title": desc_s,
                            }
                        )
            if self._work_wrap_depth > 0:
                self._work_wrap_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_this_year_h3:
            self._this_year_buf.append(data)
        if self._in_month_text:
            self._month_buf.append(data)
        if self._capture_field == "day":
            self._day_buf.append(data)
        elif self._capture_field == "desc":
            self._desc_buf.append(data)


def parse_academic_calendar_html(html_text: str, *, fallback_year: int) -> tuple[int, list[dict[str, Any]]]:
    parser = _AcademicCalendarParser()
    parser.feed(html_text)
    parser.close()

    m_yr = re.search(r"(20\d{2})", parser.year_heading)
    academic_year = int(m_yr.group(1)) if m_yr else fallback_year

    events: list[dict[str, Any]] = []
    for raw in parser.raw_events:
        m_mon = re.search(r"(\d{1,2})\s*월", raw["month_label"])
        mon_num = int(m_mon.group(1)) if m_mon else 0
        if mon_num >= 3:
            cal_year = academic_year
        elif 1 <= mon_num <= 2:
            # SNU academic years (`YYYY학년도`) always span March (Y) -> February (Y + 1).
            cal_year = academic_year + 1
        else:
            cal_year = academic_year

        day_text = raw["day_text"]
        m_first_day = re.match(r"^(\d{1,2})", day_text)
        approx_date = (
            f"{cal_year:04d}-{mon_num:02d}-{int(m_first_day.group(1)):02d}"
            if (1 <= mon_num <= 12 and m_first_day)
            else ""
        )
        events.append(
            {
                "academic_year": academic_year,
                "calendar_year": cal_year,
                "month": mon_num,
                "month_label": raw["month_label"] or (f"{mon_num}월" if mon_num else ""),
                "date_label": day_text,
                "start_date": approx_date,
                "title": raw["title"],
            }
        )
    return academic_year, events


def portal_calendar(
    *,
    year: int | None = None,
    month: int | None = None,
    query: str = "",
) -> dict[str, Any]:
    """Fetch and filter the official SNU Academic Calendar (`학년도` March..February)."""
    now_kst = clock.now()
    default_acad_year = now_kst.year if now_kst.month >= 3 else (now_kst.year - 1)

    if year is not None:
        if isinstance(year, bool) or not isinstance(year, int) or not (2015 <= year <= 2100):
            raise security.InputValidationError("학년도(`year`)는 2015~2100 사이의 정수여야 해.")
        target_year = year
    else:
        target_year = default_acad_year

    if month is not None:
        if isinstance(month, bool) or not isinstance(month, int) or not (1 <= month <= 12):
            raise security.InputValidationError("월(`month`)은 1~12 사이의 정수여야 해.")

    q_clean = (query or "").strip()
    if len(q_clean) > 200:
        raise security.InputValidationError("검색어(`query`)는 200자 이하여야 해.")

    url = f"{SNU_MAIN_BASE}/academics/resources/calendar"
    if year is not None:
        url = f"{url}?{urllib.parse.urlencode({'year': str(target_year)})}"

    try:
        raw, _, final_url = _http_fetch(url)
    except security.SecurityPolicyError:
        if year is None:
            raise
        # The school site bounces a year it hasn't published yet to an off-site WAF error page.
        raise RuntimeError(
            f"{target_year}학년도 학사일정은 학교 사이트에 아직 없어. "
            f"지금 볼 수 있는 건 {default_acad_year}학년도 이하야 "
            f"({default_acad_year}학년도에는 {default_acad_year + 1}년 1~2월 일정까지 들어 있어)."
        ) from None
    html_text = raw.decode("utf-8", "replace")
    acad_year, events = parse_academic_calendar_html(html_text, fallback_year=target_year)

    filtered = events
    if month is not None:
        filtered = [ev for ev in filtered if ev["month"] == month]
    if q_clean:
        ql = q_clean.lower()
        filtered = [
            ev
            for ev in filtered
            if ql in ev["title"].lower()
            or ql in ev["date_label"].lower()
            or ql in ev["month_label"].lower()
        ]

    return {
        "ok": True,
        "academic_year": acad_year,
        "academic_year_label": f"{acad_year}학년도",
        "month_filter": month,
        "query": q_clean,
        "total_events": len(events),
        "count": len(filtered),
        "events": filtered,
        "source_url": security.sanitize_url_for_remote(final_url),
    }


# ==============================================================================
# 2. Campus, mySNU & Sugang Notices (`snu portal notices`)
# ==============================================================================


class _SnunowListParser(HTMLParser):
    """Linear-time parser for `www.snu.ac.kr/snunow/notice/*` board tables and CSRFToken."""

    def __init__(self, board_key: str, board_label: str) -> None:
        super().__init__(convert_charrefs=True)
        self.board_key = board_key
        self.board_label = board_label
        self.csrf_token = ""
        self.items: list[dict[str, Any]] = []

        self._in_tbody = False
        self._in_tr = False
        self._tr_classes: set[str] = set()
        self._td_role = ""
        self._in_a_href = ""
        self._title_txt_buf: list[str] = []
        self._fallback_a_buf: list[str] = []
        self._in_txt_span = False
        self._txt_span_depth = 0
        self._date_buf: list[str] = []
        self._num_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if tag == "input" and ad.get("name") == "CSRFToken" and ad.get("value"):
            self.csrf_token = ad["value"].strip()
            return

        if tag == "tbody":
            self._in_tbody = True
        elif tag == "tr" and self._in_tbody:
            self._in_tr = True
            self._tr_classes = classes
            self._td_role = ""
            self._in_a_href = ""
            self._title_txt_buf = []
            self._fallback_a_buf = []
            self._date_buf = []
            self._num_buf = []
        elif tag == "td" and self._in_tr:
            if "col-title" in classes:
                self._td_role = "title"
            elif "col-date" in classes:
                self._td_role = "date"
            elif "col-num" in classes or "col-number" in classes:
                self._td_role = "num"
            else:
                self._td_role = "other"
        elif tag == "a" and self._in_tr and self._td_role == "title":
            href = ad.get("href") or ""
            if "bbsidx=" in href:
                self._in_a_href = href
        elif tag == "span" and self._in_a_href:
            if self._in_txt_span:
                self._txt_span_depth += 1
            elif "txt" in classes:
                self._in_txt_span = True
                self._txt_span_depth = 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "tbody":
            self._in_tbody = False
        elif tag == "span" and self._in_txt_span:
            self._txt_span_depth -= 1
            if self._txt_span_depth <= 0:
                self._in_txt_span = False
                self._txt_span_depth = 0
        elif tag == "td" and self._in_tr:
            self._td_role = ""
        elif tag == "tr" and self._in_tr:
            self._in_tr = False
            if self._in_a_href:
                m_id = re.search(r"[?&]bbsidx=(\d+)", self._in_a_href)
                bbs_id = m_id.group(1) if m_id else ""
                title = _clean_line("".join(self._title_txt_buf) or "".join(self._fallback_a_buf))
                created = _normalize_notice_date("".join(self._date_buf))
                num_label = _clean_line("".join(self._num_buf))
                if bbs_id and title:
                    self.items.append(
                        {
                            "notice_id": f"{self.board_key}:{bbs_id}",
                            "raw_id": bbs_id,
                            "category": self.board_key,
                            "category_label": self.board_label,
                            "title": title,
                            "created_at": created,
                            "is_pinned": ("notice" in self._tr_classes or "공지" in num_label),
                            "url": _abs_snu_url(SNU_MAIN_BASE, self._in_a_href),
                        }
                    )

    def handle_data(self, data: str) -> None:
        if not self._in_tr:
            return
        if self._td_role == "title" and self._in_a_href:
            if self._in_txt_span:
                self._title_txt_buf.append(data)
            else:
                self._fallback_a_buf.append(data)
        elif self._td_role == "date":
            self._date_buf.append(data)
        elif self._td_role == "num":
            self._num_buf.append(data)


class _SnunowDetailParser(HTMLParser):
    """Linear-time parser for `www.snu.ac.kr/snunow/notice/<board>?md=v&bbsidx=<id>`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.title = ""
        self.created_at = ""
        self.content_html_parts: list[str] = []
        self.attachments: list[dict[str, str]] = []

        self._board_view_depth = 0
        self._in_header = False
        self._in_title = False
        self._in_date = False
        self._title_buf: list[str] = []
        self._date_buf: list[str] = []

        self._content_depth = 0
        self._download_depth = 0
        self._cur_dl_href = ""
        self._cur_dl_name_buf: list[str] = []
        self._cur_dl_size_buf: list[str] = []
        self._in_filesize = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if self._content_depth > 0:
            if tag == "div":
                self._content_depth += 1
            attr_s = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in ad.items() if k == "href")
            self.content_html_parts.append(f"<{tag}{attr_s}>")
            return

        if tag == "div":
            if self._board_view_depth > 0:
                self._board_view_depth += 1
                if self._download_depth > 0:
                    self._download_depth += 1
                elif "content" in classes and "content-wrap" not in classes:
                    self._content_depth = 1
                elif "download" in classes:
                    self._download_depth = 1
            elif "board-view" in classes:
                self._board_view_depth = 1

        elif self._board_view_depth > 0:
            if tag == "header" and "header" in classes:
                self._in_header = True
            elif self._in_header and tag in ("h3", "h2") and "title" in classes:
                self._in_title = True
                self._title_buf = []
            elif self._in_header and tag == "p" and "date" in classes:
                self._in_date = True
                self._date_buf = []
            elif self._download_depth > 0 and tag == "a":
                self._cur_dl_href = ad.get("href") or ""
                self._cur_dl_name_buf = []
                self._cur_dl_size_buf = []
                self._in_filesize = False
            elif self._download_depth > 0 and self._cur_dl_href and tag == "span" and "filesize" in classes:
                self._in_filesize = True

    def handle_endtag(self, tag: str) -> None:
        if self._content_depth > 0:
            if tag == "div":
                self._content_depth -= 1
                if self._content_depth == 0:
                    return
            self.content_html_parts.append(f"</{tag}>")
            return

        if tag == "header" and self._in_header:
            self._in_header = False
        elif tag in ("h3", "h2") and self._in_title:
            self._in_title = False
            self.title = _clean_line("".join(self._title_buf))
        elif tag == "p" and self._in_date:
            self._in_date = False
            self.created_at = _clean_line("".join(self._date_buf)).rstrip(".")
        elif tag == "span" and self._in_filesize:
            self._in_filesize = False
        elif tag == "a" and self._download_depth > 0 and self._cur_dl_href:
            name_s = _clean_line("".join(self._cur_dl_name_buf))
            size_s = _clean_line("".join(self._cur_dl_size_buf)).strip("()")
            dl_url = _abs_snu_url(SNU_MAIN_BASE, self._cur_dl_href)
            if name_s and dl_url:
                self.attachments.append({"filename": name_s, "size": size_s, "url": dl_url})
            self._cur_dl_href = ""
        elif tag == "div":
            if self._download_depth > 0:
                self._download_depth -= 1
            if self._board_view_depth > 0:
                self._board_view_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._content_depth > 0:
            self.content_html_parts.append(data)
        elif self._in_title:
            self._title_buf.append(data)
        elif self._in_date:
            self._date_buf.append(data)
        elif self._download_depth > 0 and self._cur_dl_href:
            if self._in_filesize:
                self._cur_dl_size_buf.append(data)
            else:
                self._cur_dl_name_buf.append(data)

    def handle_entityref(self, name: str) -> None:
        val = html.unescape(f"&{name};")
        if self._content_depth > 0:
            self.content_html_parts.append(f"&{name};")
        else:
            self.handle_data(val)

    def handle_charref(self, name: str) -> None:
        val = html.unescape(f"&#{name};")
        if self._content_depth > 0:
            self.content_html_parts.append(f"&#{name};")
        else:
            self.handle_data(val)


class _MysnuBulletinDetailParser(HTMLParser):
    """Linear-time parser for `my.snu.ac.kr/ctt/bb/bulletin?b=1&p=<seq>&dm=pr`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.title = ""
        self.meta: dict[str, str] = {}
        self.content_html_parts: list[str] = []

        self._view_depth = 0
        self._in_h3 = False
        self._h3_buf: list[str] = []
        self._in_dt = False
        self._dt_buf: list[str] = []
        self._last_dt = ""
        self._in_dd = False
        self._dd_buf: list[str] = []
        self._text_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if self._text_depth > 0:
            if tag == "div":
                self._text_depth += 1
            attr_s = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in ad.items() if k == "href")
            self.content_html_parts.append(f"<{tag}{attr_s}>")
            return

        if tag == "div":
            if self._view_depth > 0:
                self._view_depth += 1
                if "text_area" in classes:
                    self._text_depth = 1
            elif "view_board" in classes:
                self._view_depth = 1
        elif self._view_depth > 0:
            if tag == "h3" and not self.title:
                self._in_h3 = True
                self._h3_buf = []
            elif tag == "dt":
                self._in_dt = True
                self._dt_buf = []
            elif tag == "dd" and self._last_dt:
                self._in_dd = True
                self._dd_buf = []

    def handle_endtag(self, tag: str) -> None:
        if self._text_depth > 0:
            if tag == "div":
                self._text_depth -= 1
                if self._text_depth == 0:
                    return
            self.content_html_parts.append(f"</{tag}>")
            return

        if tag == "h3" and self._in_h3:
            self._in_h3 = False
            self.title = _clean_line("".join(self._h3_buf))
        elif tag == "dt" and self._in_dt:
            self._in_dt = False
            self._last_dt = _clean_line("".join(self._dt_buf)).lower()
        elif tag == "dd" and self._in_dd:
            self._in_dd = False
            if self._last_dt:
                self.meta[self._last_dt] = _clean_line("".join(self._dd_buf))
            self._last_dt = ""
        elif tag == "div" and self._view_depth > 0:
            self._view_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._text_depth > 0:
            self.content_html_parts.append(data)
        elif self._in_h3:
            self._h3_buf.append(data)
        elif self._in_dt:
            self._dt_buf.append(data)
        elif self._in_dd:
            self._dd_buf.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._text_depth > 0:
            self.content_html_parts.append(f"&{name};")
        else:
            self.handle_data(html.unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self._text_depth > 0:
            self.content_html_parts.append(f"&#{name};")
        else:
            self.handle_data(html.unescape(f"&#{name};"))


class _SugangNoticeListParser(HTMLParser):
    """Linear-time parser for `sugang.snu.ac.kr/sugang/co/co100.action` notice table."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[dict[str, Any]] = []

        self._list_depth = 0
        self._in_tbody = False
        self._in_tr = False
        self._tr_classes: set[str] = set()
        self._cells: list[str] = []
        self._in_td = False
        self._td_buf: list[str] = []
        self._detail_href = ""

    def _flush_tr(self) -> None:
        if not self._in_tr:
            return
        if self._in_td:
            self._cells.append(_clean_line("".join(self._td_buf)))
            self._in_td = False
        self._in_tr = False
        if len(self._cells) >= 4 and self._detail_href:
            m = re.search(
                r"fnDetail\(\s*'([A-Za-z0-9_]+)'\s*,\s*'(\d+)'",
                self._detail_href,
            )
            if m:
                board_id, ord_id = m.group(1), m.group(2)
                detail_url = (
                    f"{SUGANG_BASE}/sugang/co/co102.action?"
                    + urllib.parse.urlencode({"boardId": board_id, "noticeInptOrd": ord_id, "workType": "IQ"})
                )
                self.items.append(
                    {
                        "notice_id": f"sugang:{ord_id}",
                        "raw_id": ord_id,
                        "category": "sugang",
                        "category_label": "수강신청공지",
                        "title": self._cells[1],
                        "author": self._cells[2],
                        "created_at": _normalize_notice_date(self._cells[3]),
                        "views": self._cells[4] if len(self._cells) >= 5 else "",
                        "is_pinned": ("fixed-post" in self._tr_classes or self._cells[0] == "공지"),
                        "url": detail_url,
                    }
                )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if tag == "div":
            if self._list_depth > 0:
                self._list_depth += 1
            elif "bbs-list-con" in classes:
                self._list_depth = 1
        elif self._list_depth > 0:
            if tag == "tbody":
                self._in_tbody = True
            elif tag == "tr" and self._in_tbody:
                # Note: sugang co100.action omits `</tr>` on some rows, so flush previous row!
                if self._in_tr:
                    self._flush_tr()
                self._in_tr = True
                self._tr_classes = classes
                self._cells = []
                self._in_td = False
                self._detail_href = ""
            elif tag == "td" and self._in_tr:
                if self._in_td:
                    self._cells.append(_clean_line("".join(self._td_buf)))
                self._in_td = True
                self._td_buf = []
            elif tag == "a" and self._in_tr:
                href = ad.get("href") or ""
                if "fnDetail" in href:
                    self._detail_href = href

    def handle_endtag(self, tag: str) -> None:
        if tag == "td" and self._in_td:
            self._cells.append(_clean_line("".join(self._td_buf)))
            self._in_td = False
        elif tag == "tr" and self._in_tr:
            self._flush_tr()
        elif tag == "tbody" and self._in_tbody:
            if self._in_tr:
                self._flush_tr()
            self._in_tbody = False
        elif tag == "div" and self._list_depth > 0:
            self._list_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_td:
            self._td_buf.append(data)


class _SugangNoticeDetailParser(HTMLParser):
    """Linear-time parser for `sugang.snu.ac.kr/sugang/co/co102.action`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.title = ""
        self.author = ""
        self.created_at = ""
        self.views = ""
        self.content_html_parts: list[str] = []

        self._cap = ""
        self._buf: list[str] = []
        self._note_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if self._note_depth > 0:
            if tag == "div":
                self._note_depth += 1
            attr_s = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in ad.items() if k == "href")
            self.content_html_parts.append(f"<{tag}{attr_s}>")
            return

        el_id = ad.get("id") or ""
        if tag == "span":
            if el_id == "title":
                self._cap = "title"
                self._buf = []
            elif el_id == "writer":
                self._cap = "author"
                self._buf = []
            elif el_id == "date":
                self._cap = "date"
                self._buf = []
            elif "views" in classes and not self.views:
                self._cap = "views"
                self._buf = []
        elif tag == "div" and (el_id == "note" or "view-txt" in classes):
            self._note_depth = 1

    def handle_endtag(self, tag: str) -> None:
        if self._note_depth > 0:
            if tag == "div":
                self._note_depth -= 1
                if self._note_depth == 0:
                    return
            self.content_html_parts.append(f"</{tag}>")
            return

        if tag == "span" and self._cap:
            val = _clean_line("".join(self._buf))
            if self._cap == "title":
                self.title = val
            elif self._cap == "author":
                self.author = val
            elif self._cap == "date":
                self.created_at = val
            elif self._cap == "views":
                self.views = val
            self._cap = ""

    def handle_data(self, data: str) -> None:
        if self._note_depth > 0:
            self.content_html_parts.append(data)
        elif self._cap:
            self._buf.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._note_depth > 0:
            self.content_html_parts.append(f"&{name};")
        else:
            self.handle_data(html.unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self._note_depth > 0:
            self.content_html_parts.append(f"&#{name};")
        else:
            self.handle_data(html.unescape(f"&#{name};"))


_MYSNU_BOARD_TOTAL_RE = re.compile(r'class="bc-s-sum"[^>]*>\s*([\d,]+)')
MYSNU_BOARD_ID = "1"  # mySNU 전체공지 (all-campus notice board)


class _MysnuBoardListParser(HTMLParser):
    """Rows of the mySNU 전체공지 list (`/ctt/bb/bulletin?b=1&dm=l`).

    Each post is `<ul data-name="post_list" data-url="...&p=<seq>">` with `<li class="bc-s-…">` cells.
    Only the post number, prefix (board category), title and date are kept; the writer-name cell is
    skipped on purpose so no staff names leave this module.
    """

    _WANTED = ("bc-s-post_seq", "bc-s-prefix", "bc-s-title", "bc-s-cre_dt")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[dict[str, Any]] = []
        self._row: dict[str, Any] | None = None
        self._ul_depth = 0
        self._cell: str = ""
        self._li_depth = 0
        self._buf: list[str] = []
        self._title_attr = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "ul":
            if self._row is not None:
                self._ul_depth += 1
            elif a.get("data-name") == "post_list" and a.get("data-url"):
                seq_m = re.search(r"[?&]p=(\d+)", html.unescape(a["data-url"]))
                if seq_m:
                    self._row = {"seq": seq_m.group(1), "pinned": "bc-s-post-notice" in a.get("class", "")}
                    self._ul_depth = 1
            return
        if self._row is None:
            return
        if tag == "li":
            if self._cell:
                self._li_depth += 1
                return
            cls = set(a.get("class", "").split())
            for want in self._WANTED:
                if want in cls:
                    self._cell, self._li_depth, self._buf, self._title_attr = want, 1, [], ""
                    break
            return
        if self._cell == "bc-s-title" and tag == "span" and a.get("title") and not self._title_attr:
            self._title_attr = a["title"]

    def handle_endtag(self, tag: str) -> None:
        if self._row is None:
            return
        if tag == "li" and self._cell:
            self._li_depth -= 1
            if self._li_depth <= 0:
                text = _clean_line("".join(self._buf))
                if self._cell == "bc-s-title":
                    text = _clean_line(self._title_attr) or text
                self._row[self._cell] = text
                self._cell = ""
            return
        if tag == "ul":
            self._ul_depth -= 1
            if self._ul_depth <= 0:
                row, self._row = self._row, None
                title = str(row.get("bc-s-title") or "")
                if not title:
                    return
                seq = row["seq"]
                prefix = str(row.get("bc-s-prefix") or "")
                self.items.append(
                    {
                        "notice_id": f"mysnu:{seq}",
                        "raw_id": seq,
                        "category": "mysnu",
                        "category_label": "마이스누공지",
                        "board_prefix": prefix,
                        "title": title,
                        "created_at": _normalize_notice_date(str(row.get("bc-s-cre_dt") or "")),
                        "is_pinned": bool(row.get("pinned")),
                        "url": f"{MYSNU_BASE}/ctt/bb/bulletin?b={MYSNU_BOARD_ID}&p={seq}&dm=pr",
                    }
                )

    def handle_data(self, data: str) -> None:
        if self._row is not None and self._cell:
            self._buf.append(data)


def _fetch_mysnu_board_notices(*, query: str, page: int = 1, page_size: int = 20) -> tuple[list[dict[str, Any]], int | None]:
    """Title search on the mySNU 전체공지 board (no login). Returns (rows newest first, site-wide hit count)."""
    params = {
        "b": MYSNU_BOARD_ID,
        "ls": str(page_size),
        "ln": str(page),
        "dm": "l",
        "sc": "title",
        "sw": query,
    }
    raw, _, _ = _http_fetch(
        f"{MYSNU_BASE}/ctt/bb/bulletin?{urllib.parse.urlencode(params)}",
        allowed_hosts={"my.snu.ac.kr"},
    )
    text = raw.decode("utf-8", "replace")
    parser = _MysnuBoardListParser()
    parser.feed(text)
    parser.close()
    total_m = _MYSNU_BOARD_TOTAL_RE.search(text)
    total = int(total_m.group(1).replace(",", "")) if total_m else None
    # A search result page lists pinned posts by their own number; show everything newest first.
    rows = sorted(parser.items, key=lambda it: str(it.get("created_at") or ""), reverse=True)
    return rows, total


def _fetch_mysnu_notices(*, query: str = "") -> list[dict[str, Any]]:
    raw, _, _ = _http_fetch(
        f"{MYSNU_BASE}/sp/login/noti/view",
        method="POST",
        data=b"",
        headers={
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"{MYSNU_BASE}/login.jsp",
            "Accept": "application/json, text/javascript, */*; q=0.01",
        },
    )
    def _finite_float(num_s: str) -> float:
        val = float(num_s)
        if val != val or val in (float("inf"), float("-inf")):
            raise ValueError("Non-finite float")
        return val

    try:
        payload = json.loads(
            raw.decode("utf-8", "replace"),
            parse_float=_finite_float,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Non-finite JSON constant: {c}")),
        )
    except (json.JSONDecodeError, ValueError):
        raise RuntimeError("마이스누 공지 JSON 응답을 해석하지 못했어.") from None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise RuntimeError("마이스누 공지 응답 데이터 구조가 예상과 달라.")

    rows: list[dict[str, Any]] = []
    seen_seqs: set[str] = set()
    candidates: list[dict[str, Any]] = []
    if isinstance(data.get("urgentNoti"), dict) and data["urgentNoti"].get("POST_SEQ"):
        candidates.append(data["urgentNoti"])
    if isinstance(data.get("urgentPostList"), list):
        for it in data["urgentPostList"]:
            if isinstance(it, dict):
                candidates.append(it)

    ql = query.lower()
    for it in candidates:
        seq = str(it.get("POST_SEQ") or "").strip()
        board_id = str(it.get("BOARD_ID") or "1").strip()
        if not seq.isdigit() or not board_id.isdigit() or seq in seen_seqs:
            continue
        seen_seqs.add(seq)
        title = _clean_line(str(it.get("TEXT_TITLE") or ""))
        if not title:
            continue
        if ql and ql not in title.lower():
            continue
        post_link = str(it.get("POST_LINK") or f"/ctt/bb/bulletin?b={board_id}&p={seq}&dm=pr")
        url = _abs_snu_url(MYSNU_BASE, post_link) or f"{MYSNU_BASE}/ctt/bb/bulletin?b={board_id}&p={seq}&dm=pr"
        nid = f"mysnu:{seq}" if board_id == "1" else f"mysnu:{seq}:{board_id}"
        rows.append(
            {
                "notice_id": nid,
                "raw_id": seq,
                "category": "mysnu",
                "category_label": "마이스누공지",
                "title": title,
                "created_at": _normalize_notice_date(str(it.get("CRE_DT") or "")),
                "is_pinned": True,
                "url": url,
            }
        )
    return rows


def _fetch_snunow_board_notices(board_key: str, *, query: str = "", page: int = 1) -> list[dict[str, Any]]:
    path, label = SNUNOW_BOARDS[board_key]
    board_url = f"{SNU_MAIN_BASE}{path}"

    if not query:
        target_url = f"{board_url}?{urllib.parse.urlencode({'page': str(page)})}" if page > 1 else board_url
        raw, _, _ = _http_fetch(target_url)
        parser = _SnunowListParser(board_key, label)
        parser.feed(raw.decode("utf-8", "replace"))
        parser.close()
        return parser.items

    # Keyword search on www.snu.ac.kr requires an ephemeral CSRFToken + session cookie from the exact board origin.
    init_raw, init_hdrs, init_final_url = _http_fetch(board_url, allowed_hosts={"www.snu.ac.kr"})
    init_parser = _SnunowListParser(board_key, label)
    init_parser.feed(init_raw.decode("utf-8", "replace"))
    init_parser.close()

    same_origin = security._normalized_origin(init_final_url) == security._normalized_origin(board_url)
    cookie_hdr = _extract_ephemeral_cookie_header(init_hdrs) if same_origin else ""
    if not same_origin or not init_parser.csrf_token:
        ql = query.lower()
        return [it for it in init_parser.items if ql in it["title"].lower()]

    q_params = {
        "CSRFToken": init_parser.csrf_token,
        "sc": "y",
        "df": "",
        "dt": "",
        "qt": "b",
        "q": query,
        "page": str(page),
    }
    search_headers = {"Referer": board_url}
    if cookie_hdr:
        search_headers["Cookie"] = cookie_hdr
    srch_raw, _, _ = _http_fetch(
        f"{board_url}?{urllib.parse.urlencode(q_params)}",
        headers=search_headers,
        allowed_hosts={"www.snu.ac.kr"},
    )
    srch_parser = _SnunowListParser(board_key, label)
    srch_parser.feed(srch_raw.decode("utf-8", "replace"))
    srch_parser.close()
    return srch_parser.items


def _fetch_sugang_notices(*, query: str = "", page: int = 1) -> list[dict[str, Any]]:
    url = f"{SUGANG_BASE}/sugang/co/co100.action"
    if query or page > 1:
        form = urllib.parse.urlencode(
            {
                "workType": "IQ2" if query else "IQ",
                "searchType": "1",
                "searchKeyword": query,
                "currentPage": str(page),
                "page": str(page),
            }
        ).encode("utf-8")
        raw, _, _ = _http_fetch(
            url,
            method="POST",
            data=form,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": url,
            },
        )
    else:
        raw, _, _ = _http_fetch(url)

    parser = _SugangNoticeListParser()
    parser.feed(raw.decode("utf-8", "replace"))
    parser.close()
    if query:
        ql = query.lower()
        return [it for it in parser.items if ql in it["title"].lower()]
    return parser.items


def _fetch_notice_detail(notice_id: str, default_category: str) -> dict[str, Any]:
    tok = (notice_id or "").strip()
    m = _NOTICE_ID_TOKEN_RE.fullmatch(tok)
    if not m:
        raise security.InputValidationError(
            "공지 ID 형식이 올바르지 않아(예: `general:179510`, `mysnu:27083`, `sugang:6551`, 또는 숫자 ID)."
        )
    prefix, raw_id, sub_board = m.group(1), m.group(2), m.group(3)
    cat = prefix or (default_category if default_category != "all" else "general")

    if cat in SNUNOW_BOARDS:
        path, label = SNUNOW_BOARDS[cat]
        url = f"{SNU_MAIN_BASE}{path}?{urllib.parse.urlencode({'md': 'v', 'bbsidx': raw_id})}"
        raw, _, final_url = _http_fetch(url)
        dp = _SnunowDetailParser()
        dp.feed(raw.decode("utf-8", "replace"))
        dp.close()
        content_text = _clean_multiline("".join(dp.content_html_parts))
        if not dp.title and not content_text:
            raise security.InputValidationError(f"공지글(`{cat}:{raw_id}`)을 찾지 못했어.")
        return {
            "ok": True,
            "mode": "detail",
            "notice": {
                "notice_id": f"{cat}:{raw_id}",
                "category": cat,
                "category_label": label,
                "title": dp.title,
                "created_at": dp.created_at,
                "content_text": content_text,
                "attachments": dp.attachments,
                "url": security.sanitize_url_for_remote(final_url),
            },
        }

    if cat == "mysnu":
        b_id = sub_board or "1"
        url = f"{MYSNU_BASE}/ctt/bb/bulletin?{urllib.parse.urlencode({'b': b_id, 'p': raw_id, 'dm': 'pr'})}"
        raw, _, final_url = _http_fetch(url)
        mp = _MysnuBulletinDetailParser()
        mp.feed(raw.decode("utf-8", "replace"))
        mp.close()
        content_text = _clean_multiline("".join(mp.content_html_parts))
        if not mp.title and not content_text:
            raise security.InputValidationError(f"마이스누 공지글(`mysnu:{raw_id}`)을 찾지 못했어.")
        return {
            "ok": True,
            "mode": "detail",
            "notice": {
                "notice_id": f"mysnu:{raw_id}" if b_id == "1" else f"mysnu:{raw_id}:{b_id}",
                "category": "mysnu",
                "category_label": mp.meta.get("classification") or "마이스누공지",
                "title": mp.title,
                "author": mp.meta.get("create user", ""),
                "created_at": mp.meta.get("created date", ""),
                "views": mp.meta.get("views", ""),
                "content_text": content_text,
                "attachments": [],
                "url": security.sanitize_url_for_remote(final_url),
            },
        }

    if cat == "sugang":
        url = (
            f"{SUGANG_BASE}/sugang/co/co102.action?"
            + urllib.parse.urlencode({"boardId": "NOTICE", "noticeInptOrd": raw_id, "workType": "IQ"})
        )
        raw, _, final_url = _http_fetch(url)
        sp = _SugangNoticeDetailParser()
        sp.feed(raw.decode("utf-8", "replace"))
        sp.close()
        content_text = _clean_multiline("".join(sp.content_html_parts))
        if not sp.title and not content_text:
            raise security.InputValidationError(f"수강신청 공지글(`sugang:{raw_id}`)을 찾지 못했어.")
        return {
            "ok": True,
            "mode": "detail",
            "notice": {
                "notice_id": f"sugang:{raw_id}",
                "category": "sugang",
                "category_label": "수강신청공지",
                "title": sp.title,
                "author": sp.author,
                "created_at": sp.created_at,
                "views": sp.views,
                "content_text": content_text,
                "attachments": [],
                "url": security.sanitize_url_for_remote(final_url),
            },
        }

    raise security.InputValidationError(f"지원하지 않는 공지 분류야: {cat}")


def portal_notices(
    *,
    category: str = "all",
    query: str = "",
    page: int = 1,
    limit: int = 15,
    notice_id: str = "",
) -> dict[str, Any]:
    """List, search, or read official SNU / mySNU / Sugang campus notices."""
    cat = (category or "all").strip().lower()
    if cat not in NOTICE_CATEGORIES:
        raise security.InputValidationError(
            f"알 수 없는 공지 범주야: {category!r} (허용: {', '.join(NOTICE_CATEGORIES)})"
        )
    if isinstance(page, bool) or not isinstance(page, int) or not (1 <= page <= 200):
        raise security.InputValidationError("페이지(`page`)는 1~200 사이의 정수여야 해.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 50):
        raise security.InputValidationError("조회 건수(`limit`)는 1~50 사이의 정수여야 해.")
    q_clean = (query or "").strip()
    if len(q_clean) > 200:
        raise security.InputValidationError("검색어(`query`)는 200자 이하여야 해.")

    if (notice_id or "").strip():
        return _fetch_notice_detail(notice_id.strip(), cat)

    items: list[dict[str, Any]] = []
    partial_errors: list[dict[str, str]] = []
    board_total: list[int | None] = []

    def _mysnu_source(page_size: int = 20) -> list[dict[str, Any]]:
        # With a keyword, search the whole mySNU 전체공지 board (title search, newest first);
        # without one, keep the short urgent/maintenance list from the login page.
        if not q_clean:
            return _fetch_mysnu_notices()
        rows, total = _fetch_mysnu_board_notices(query=q_clean, page=page, page_size=page_size)
        board_total.append(total)
        return rows

    if cat == "all":
        sources: list[tuple[str, Any]] = [
            ("mysnu", _mysnu_source),
            ("general", lambda: _fetch_snunow_board_notices("general", query=q_clean, page=page)),
            ("sugang", lambda: _fetch_sugang_notices(query=q_clean, page=page)),
        ]
        buckets: list[list[dict[str, Any]]] = []
        for src_name, fn in sources:
            try:
                buckets.append(fn())
            except Exception as exc:
                partial_errors.append(
                    {"source": src_name, "error": security.sanitize_error_text(str(exc))}
                )
        max_len = max((len(b) for b in buckets), default=0)
        for idx in range(max_len):
            for b in buckets:
                if idx < len(b):
                    items.append(b[idx])
        # Newest first across boards: otherwise a board's months-old pinned post sits above today's news.
        # (Stable sort keeps each board's own order for same-day posts; undated rows go last.)
        items.sort(key=lambda it: str(it.get("created_at") or ""), reverse=True)
        if not items and partial_errors:
            raise RuntimeError(f"캠퍼스 공지 조회에 실패했어: {partial_errors[0]['error']}")
    elif cat == "mysnu":
        items = _mysnu_source(50 if limit > 20 else 20)
    elif cat in SNUNOW_BOARDS:
        items = _fetch_snunow_board_notices(cat, query=q_clean, page=page)
    elif cat == "sugang":
        items = _fetch_sugang_notices(query=q_clean, page=page)

    sliced = items[:limit]
    res: dict[str, Any] = {
        "ok": True,
        "mode": "list",
        "category": cat,
        "query": q_clean,
        "page": page,
        "count": len(sliced),
        "total_fetched": len(items),
        "notices": sliced,
    }
    if board_total and board_total[0] is not None:
        # How many titles on the whole mySNU 전체공지 board match (all pages), so callers can page on.
        res["mysnu_board_total"] = board_total[0]
    if partial_errors:
        res["partial"] = True
        res["skipped_sources"] = partial_errors
    return res


# ==============================================================================
# 3. Campus Dining / Cafeteria Menus (`snu portal dining`)
# ==============================================================================


class _SnucoDiningTableParser(HTMLParser):
    """Linear-time parser for `snuco.snu.ac.kr/foodmenu/` `<table class="menu-table">`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[dict[str, str]] = []

        self._in_table = False
        self._in_tbody = False
        self._in_tr = False
        self._cur_row: dict[str, list[str]] = {}
        self._cur_col = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = _class_tokens(ad)

        if tag == "table" and "menu-table" in classes:
            self._in_table = True
        elif self._in_table and tag == "tbody":
            self._in_tbody = True
        elif self._in_tbody and tag == "tr":
            self._in_tr = True
            self._cur_row = {"title": [], "breakfast": [], "lunch": [], "dinner": []}
            self._cur_col = ""
        elif self._in_tr and tag == "td":
            for col in ("title", "breakfast", "lunch", "dinner"):
                if col in classes:
                    self._cur_col = col
                    break
            else:
                self._cur_col = ""
        elif self._in_tr and self._cur_col and tag == "br":
            self._cur_row[self._cur_col].append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag == "td" and self._in_tr:
            self._cur_col = ""
        elif tag == "tr" and self._in_tr:
            self._in_tr = False
            title_raw = "".join(self._cur_row.get("title", [])).strip()
            if title_raw:
                self.rows.append(
                    {
                        "title": title_raw,
                        "breakfast": "".join(self._cur_row.get("breakfast", [])),
                        "lunch": "".join(self._cur_row.get("lunch", [])),
                        "dinner": "".join(self._cur_row.get("dinner", [])),
                    }
                )
        elif tag == "tbody" and self._in_tbody:
            self._in_tbody = False
        elif tag == "table" and self._in_table:
            self._in_table = False

    def handle_data(self, data: str) -> None:
        if self._in_tr and self._cur_col:
            self._cur_row[self._cur_col].append(data)


# "휴무 없이 정상 운영" and "단축 운영하지만" are open; only words that mean closed count.
_CLOSED_RE = re.compile(
    r"(?:휴무|휴점|휴업|휴관)(?!일?\s*(?:[이가은는]\s*)?(?:없|아니|아닙|해제))"
    r"|미운영|운영\s*(?:안\s*함|안\s*합니다|하지\s*않|중단|없음)|쉽니다"
)
# A bracketed line written as a sentence is a notice from the cafeteria, not a section of the menu.
_NOTICE_WORDS_RE = re.compile(r"양해|부탁|가능성|품절|안내|문의|바랍니다|드립니다")
_PRICE_RE = re.compile(r"\d[\d,]*\s*원")


def _join_split_brackets(lines: list[str]) -> list[str]:
    """Join a bracketed notice the site broke over several lines back into one line."""
    out: list[str] = []
    buf: list[str] = []
    for ln in lines:
        if buf:
            buf.append(ln)
            if ">" in ln or len(buf) >= 4:
                out.append(" ".join(buf))
                buf = []
            continue
        if ln.startswith("<") and ">" not in ln:
            buf = [ln]
            continue
        out.append(ln)
    out.extend(buf)
    return out


def _parse_meal_cell(raw_text: str) -> dict[str, Any]:
    lines = [_clean_line(ln) for ln in (raw_text or "").splitlines()]
    lines = _join_split_brackets([ln for ln in lines if ln])
    dishes: list[str] = []
    hours = ""
    peak_hours = ""
    notes: list[str] = []

    for ln in lines:
        if ln.startswith("<") and ln.endswith(">") and len(ln) > 15 and _NOTICE_WORDS_RE.search(ln):
            notes.append(ln[1:-1].strip())
            continue
        if ln.startswith("※"):
            body = ln.lstrip("※").strip()
            m_hr = re.match(r"^운영\s*시간\s*[:：]\s*(.+)$", body)
            m_pk = re.match(r"^혼잡\s*시간\s*[:：]\s*(.+)$", body)
            if m_hr:
                hours = m_hr.group(1).strip()
            elif m_pk:
                peak_hours = m_pk.group(1).strip()
            else:
                notes.append(body)
        else:
            dishes.append(ln)

    # "성탄절 휴무" or "<크리스마스 미운영>" on its own is a closure, not a dish.
    closed_reason = ""
    if dishes and all(_CLOSED_RE.search(d) and not _PRICE_RE.search(d) for d in dishes):
        closed_reason = " / ".join(d.strip("<> ") for d in dishes)
        dishes = []
    elif not dishes:
        # "※ 성탄절 휴무" or "<성탄절 휴무 안내드립니다 ...>" arrive as notices
        said = [n for n in notes if _CLOSED_RE.search(n)]
        if said:
            closed_reason = " / ".join(said)
            notes = [n for n in notes if n not in said]
    return {
        "available": bool(dishes),
        "closed": bool(closed_reason),
        "closed_reason": closed_reason,
        "menus": dishes,
        "hours": hours,
        "peak_hours": peak_hours,
        "notes": notes,
        "text": "\n".join(lines),  # used for the query match, then dropped from the result
    }


def _parse_cafeteria_title(raw_title: str) -> tuple[str, str, bool]:
    cleaned = _clean_line(raw_title)
    is_partner = cleaned.startswith("*")
    if is_partner:
        cleaned = cleaned.lstrip("*").strip()
    phone = ""
    m_ph = re.search(r"\((\d{2,4}-\d{3,4}(?:-\d{4})?)\)\s*$", cleaned)
    if m_ph:
        phone = m_ph.group(1)
        cleaned = cleaned[: m_ph.start()].strip()
    return cleaned, phone, is_partner


def parse_snuco_dining_html(html_text: str) -> list[dict[str, Any]]:
    parser = _SnucoDiningTableParser()
    parser.feed(html_text)
    parser.close()

    cafeterias: list[dict[str, Any]] = []
    for row in parser.rows:
        name, phone, is_partner = _parse_cafeteria_title(row["title"])
        if not name:
            continue
        bf = _parse_meal_cell(row["breakfast"])
        lu = _parse_meal_cell(row["lunch"])
        dn = _parse_meal_cell(row["dinner"])
        cafeterias.append(
            {
                "name": name,
                "phone": phone,
                "is_partner_or_snack": is_partner,
                "breakfast": bf,
                "lunch": lu,
                "dinner": dn,
                "has_any_menu": bool(bf["available"] or lu["available"] or dn["available"]),
            }
        )
    return cafeterias


_MEALS = ("breakfast", "lunch", "dinner")


def _compact_meals(c: dict[str, Any]) -> dict[str, Any]:
    """Drop the raw text, and list a menu that repeats at every meal (an all-day shop) only once."""
    out = dict(c)
    first_key = ""
    for mk in _MEALS:
        m = out.get(mk)
        if not isinstance(m, dict):
            continue
        m = {k: v for k, v in m.items() if k != "text"}
        if m.get("menus"):
            if first_key and out[first_key]["menus"] == m["menus"]:
                m = {**m, "menus": [], "same_as": first_key}
            elif not first_key:
                first_key = mk
        out[mk] = m
    return out


def _dining_day(target_date: dt.date, q_clean: str, meal_key: str) -> dict[str, Any]:
    date_iso = target_date.isoformat()
    weekday_kr = ("월", "화", "수", "목", "금", "토", "일")[target_date.weekday()]
    url = f"{SNUCO_DINING_URL}?{urllib.parse.urlencode({'date': date_iso})}"

    raw, _, final_url = _http_fetch(url)
    cafeterias = parse_snuco_dining_html(raw.decode("utf-8", "replace"))

    active_meals = _MEALS if meal_key == "all" else (meal_key,)
    if q_clean:
        ql = q_clean.lower()
        cafeterias = [
            c
            for c in cafeterias
            if ql in c["name"].lower() or any(ql in c[mk]["text"].lower() for mk in active_meals)
        ]

    if meal_key != "all":
        projected: list[dict[str, Any]] = []
        for c in cafeterias:
            projected.append(
                {
                    "name": c["name"],
                    "phone": c["phone"],
                    "is_partner_or_snack": c["is_partner_or_snack"],
                    meal_key: c[meal_key],
                    "has_any_menu": bool(c[meal_key]["available"]),
                }
            )
        cafeterias = projected
    cafeterias = [_compact_meals(c) for c in cafeterias]

    return {
        "date": date_iso,
        "day_name": f"{weekday_kr}요일",
        "count": len(cafeterias),
        "open_count": sum(1 for c in cafeterias if c["has_any_menu"]),
        "cafeterias": cafeterias,
        "source_url": security.sanitize_url_for_remote(final_url),
    }


def portal_dining(
    *,
    date: str = "",
    query: str = "",
    meal: str = "all",
    days: int = 1,
) -> dict[str, Any]:
    """SNU campus cafeteria menus (`snuco.snu.ac.kr/foodmenu/`) for a KST date, or `days` days from it."""
    now_kst = clock.now()
    date_s = (date or "").strip()
    if not date_s or date_s in ("today", "오늘"):
        target_date = now_kst.date()
    elif date_s in ("tomorrow", "내일"):
        target_date = now_kst.date() + dt.timedelta(days=1)
    else:
        m = _DATE_YMD_RE.fullmatch(date_s)
        if not m:
            raise security.InputValidationError("날짜(`date`)는 `YYYY-MM-DD` 형식(예: `2026-12-14`)이어야 해.")
        try:
            target_date = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            raise security.InputValidationError(f"유효하지 않은 달력 날짜야: {date_s}") from None
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 7:
        raise security.InputValidationError("며칠치(`days`)는 1~7 사이로 줘.")

    meal_key = MEAL_KR_ALIASES.get((meal or "all").strip().lower(), "")
    if meal_key not in MEAL_FILTERS:
        raise security.InputValidationError(
            "식사 구분(`meal`)은 `all`, `breakfast`(아침), `lunch`(점심), `dinner`(저녁) 중 하나여야 해."
        )

    q_clean = (query or "").strip()
    if len(q_clean) > 120:
        raise security.InputValidationError("식당·메뉴 검색어(`query`)는 120자 이하여야 해.")

    if days == 1:
        return {"ok": True, "meal_filter": meal_key, "query": q_clean, **_dining_day(target_date, q_clean, meal_key)}

    import concurrent.futures as cf

    dates = [target_date + dt.timedelta(days=i) for i in range(days)]
    with cf.ThreadPoolExecutor(max_workers=days) as pool:
        per_day = list(pool.map(lambda d: _dining_day(d, q_clean, meal_key), dates))
    return {"ok": True, "meal_filter": meal_key, "query": q_clean, "days": per_day}
