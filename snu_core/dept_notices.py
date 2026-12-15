"""Department / college / office notice boards across SNU (public, read-only, no login).

One reader per board engine, one data line per board (see ``dept_boards.BOARDS``):

- ``wp``: SNU WordPress sites. Category RSS feed (``<category>/feed/``), search with ``?s=``.
- ``bbsidx``: SNU standard CMS (``?md=v&bbsidx=N`` rows). Search with ``sc=y&qt=t&q=``.
- ``kboard``: WordPress KBoard plugin (``?mod=document&uid=N``). Search with ``keyword=&target=title``.
- ``gnuboard``: Gnuboard (``bo_table=..&wr_id=N``). Search with ``sfl=wr_subject&stx=``.
- ``egov``: eGovFrame boards (``view.do?boardId=N``). Search with ``searchCondition=1&searchKeyword=``.
- ``wp_html``: WordPress sites with the feed switched off. List page rows, ``/page/N/`` paging.
- ``nac``: the medical campus CMS (``goToDetail('N')`` rows, read as plain detail links).
- ``psir`` / ``daae`` / ``gspa``: sites whose list comes from a small JSON call. Only the
  title, the date and the post id are read from it.
- ``rhymix`` / ``cse`` / ``career`` / ``phpboard`` / ``anthro`` / ``vid`` / ``mse`` / ``artwp`` /
  ``asp``: single-site layouts read by the same link-and-date row reader.

Output keeps only the title, the date, the link and which board it came from. Posters'
names are never read out, because board rows often show a staff member's name.

Requests: HTTPS only, the board's own host only (redirects to other hosts are refused),
4 MiB cap, short timeout, a few boards at a time. A board that fails is reported in
``failed_boards`` and the rest still answer.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import difflib
import html
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import clock, security
from .dept_boards import ABBREVIATIONS, BOARDS, PROXY_REASONS

KST = clock.KST
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) snu-skill/0.4"
MAX_BYTES = 4 * 1024 * 1024
# A WordPress feed carries each post's full body (some boards inline their photos: 5.6 MB for ten
# posts), but only title, link and date are read, so a feed may be larger on the wire.
FEED_MAX_BYTES = 24 * 1024 * 1024
TIMEOUT = 12.0
MAX_WORKERS = 6
MAX_PAGES = 5


# ── engines ─────────────────────────────────────────────────────────────────


def _no_search(_q: str) -> None:
    return None


ENGINES: dict[str, dict[str, Any]] = {
    "wp": {"rss": True, "search": lambda q: {"s": q}, "page": "paged"},
    "bbsidx": {"link": r"[?&]bbsidx=\d+", "search": lambda q: {"sc": "y", "qt": "t", "q": q}, "page": "page"},
    "bbsidx_nosearch": {"link": r"[?&]bbsidx=\d+", "search": _no_search, "page": "page"},
    "kboard": {"link": r"[?&](?:mod=document&.*\buid=\d+|uid=\d+&.*\bmod=document)", "search": lambda q: {"mod": "list", "keyword": q, "target": "title"}, "page": "pageid"},
    "gnuboard": {"link": r"board\.php\?[^#]*\bwr_id=\d+", "search": lambda q: {"sfl": "wr_subject", "stx": q}, "page": "page"},
    "egov": {"link": r"view\.do\?boardId=\d+", "search": lambda q: {"searchCondition": "1", "searchKeyword": q}, "page": "pageIndex"},
    "rhymix": {"link": r"/notice/\d+$", "search": lambda q: {"search_target": "title", "search_keyword": q}, "page": "page"},
    "cse": {"link": r"/community/notice/\d+$", "search": _no_search, "page": None},
    "career": {"link": r"/notice/view\?no=\d+", "search": _no_search, "page": "page"},
    "phpboard": {"link": r"[?&]mode=view&number=\d+", "search": _no_search, "page": "page"},
    "anthro": {"link": r"[?&]mode=view&.*\bNo=\d+", "search": _no_search, "page": "page"},
    "vid": {"link": r"[?&]vid=\d+", "search": _no_search, "page": "pageid"},
    "mse": {"link": r"^https://mse\.snu\.ac\.kr/(?!snumse-main/|category/|tag/|feed)[^?#]+/$", "search": _no_search, "page": None},
    # WordPress with the feed switched off: post permalinks are one path segment.
    "wp_html": {
        "link": r"^https://{host}/(?!category/|tag/|page/|wp-|feed|author/)[^?#/]+/$",
        "search": lambda q: {"s": q},
        "page": "path",
    },
    # College of Fine Arts: WordPress custom post type "notice".
    "artwp": {
        "link": r"^https://{host}/notice/(?!page/)[^?#/]+/",
        "search": _no_search,  # its search form needs a one-time token
        "page": "path",
        "drop": ("cate", "catemenu", "type"),
    },
    # 독어교육과: classic ASP board (answers only with a same-site Referer, which every request sends).
    "asp": {"link": r"view\.asp\?key=\d+", "search": _no_search, "page": "page"},
    # Medical campus CMS (의과대학, 치의학대학원).
    "nac": {"parse": "nac", "search": lambda q: {"searchKeyword": q}, "page": "pageIndex"},
    # JSON list calls.
    "psir": {"json": "psir", "search": _no_search, "page": "pnum"},
    "daae": {"json": "daae", "search": lambda q: {"search": q}, "page": "page"},
    "gspa": {"json": "gspa", "search": _no_search, "page": None},
}

# Hosts that hand back a stale copy of another page when asked twice within a second.
# Requests to them are spaced out (and run one at a time).
PACED_HOSTS: dict[str, float] = {"snudorm.snu.ac.kr": 1.6}
_HOST_LOCKS: dict[str, threading.Lock] = {}
_HOST_LAST: dict[str, float] = {}
_HOST_LOCKS_GUARD = threading.Lock()


def _board_dicts() -> list[dict[str, Any]]:
    out = []
    for bid, org, college, label, url, engine, aliases in BOARDS:
        out.append(
            {
                "board_id": bid,
                "org": org,
                "college": college,
                "label": label,
                "url": url,
                "engine": engine,
                "aliases": list(aliases),
            }
        )
    return out


BOARD_LIST: list[dict[str, Any]] = _board_dicts()
BOARD_HOSTS: frozenset[str] = frozenset(urllib.parse.urlsplit(b["url"]).hostname or "" for b in BOARD_LIST)


# ── matching ────────────────────────────────────────────────────────────────


def _norm(s: str) -> str:
    return re.sub(r"[\s·・\-()（）/,.]+", "", (s or "").lower())


def _unit_names(b: dict[str, Any]) -> list[str]:
    return [b["org"], b["college"], *b["aliases"]]


def match_boards(dept: str) -> list[dict[str, Any]]:
    """Boards whose unit, college or alias names contain ``dept`` (or the other way round)."""
    key = _norm(dept)
    if not key:
        return list(BOARD_LIST)
    for short, full in ABBREVIATIONS.items():
        if key == _norm(short):
            key = _norm(full)
            break
    by_id = [b for b in BOARD_LIST if b["board_id"] == dept.strip().lower()]
    if by_id:
        return by_id
    exact = [b for b in BOARD_LIST if any(_norm(n) == key for n in _unit_names(b))]
    if exact:
        return exact
    hits = []
    for b in BOARD_LIST:
        for name in _unit_names(b):
            n = _norm(name)
            if n and (key in n or (len(n) >= 3 and n in key)):
                hits.append(b)
                break
    return hits


def _proxied(dept: str, boards: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The asked-for unit when it has no readable board of its own, and the boards shown instead."""
    key = _norm(dept)
    for short, full in ABBREVIATIONS.items():
        if key == _norm(short):
            key = _norm(full)
            break
    out = []
    for unit, reason in PROXY_REASONS.items():
        if _norm(unit) != key:
            continue
        shown = [f"{b['org']} {b['label']}" for b in boards if unit in b["aliases"]]
        if shown:
            out.append({"unit": unit, "boards": shown, "reason": reason})
    return out


def _suggest(dept: str) -> list[str]:
    names = sorted({n for b in BOARD_LIST for n in _unit_names(b)})
    return difflib.get_close_matches(dept, names, n=5, cutoff=0.4)


# ── fetching ────────────────────────────────────────────────────────────────


def _quote_url(url: str) -> str:
    return urllib.parse.quote(url, safe=":/?&=%#+~,;@!$*'()")


def _with_params(url: str, params: dict[str, str]) -> str:
    if not params:
        return url
    parts = urllib.parse.urlsplit(url)
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    q = [(k, v) for k, v in q if k not in params] + list(params.items())
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(q)))


def _decode(raw: bytes, content_type: str) -> str:
    m = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    charset = m.group(1) if m else ""
    if not charset:
        m2 = re.search(rb"<meta[^>]+charset=[\"']?([\w-]+)", raw[:4096], re.I)
        charset = m2.group(1).decode("ascii", "ignore") if m2 else "utf-8"
    charset = charset.lower()
    if charset in ("euc-kr", "ks_c_5601-1987", "ksc5601"):
        charset = "cp949"
    try:
        return raw.decode(charset, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def _http_get(url: str, body: bytes | None = None) -> tuple[str, str]:
    """Fetch one board page (GET, or POST of a small JSON body for list calls).

    HTTPS only, board host only, 4 MiB cap. Returns (text, final_url).
    """
    url = _quote_url(url)
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in BOARD_HOSTS:
        raise RuntimeError("등록된 학과 게시판 주소가 아니야.")
    headers = {
        "User-Agent": USER_AGENT,
        "Accept-Language": "ko-KR,ko;q=0.9,en;q=0.6",
        # Some old boards only answer when the visit comes from their own site.
        "Referer": f"https://{host}/",
    }
    if body is not None:
        headers["Content-Type"] = "application/json;charset=UTF-8"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
    try:
        return _paced(host, lambda: _http_get_once(req, url, host))
    except RuntimeError as exc:
        if "reset" not in str(exc).lower() and "timed out" not in str(exc).lower():
            raise
        time.sleep(1.0)
        return _paced(host, lambda: _http_get_once(req, url, host))


def _paced(host: str, call: Callable[[], tuple[str, str]]) -> tuple[str, str]:
    gap = PACED_HOSTS.get(host)
    if not gap:
        return call()
    with _HOST_LOCKS_GUARD:
        lock = _HOST_LOCKS.setdefault(host, threading.Lock())
    with lock:
        wait = _HOST_LAST.get(host, 0.0) + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            return call()
        finally:
            _HOST_LAST[host] = time.monotonic()


def _http_get_once(req: urllib.request.Request, url: str, host: str) -> tuple[str, str]:
    opener = security.build_safe_opener(require_https=True, allowed_hosts=frozenset({host}))
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            final_url = resp.geturl() or url
            fhost = (urllib.parse.urlsplit(final_url).hostname or "").lower()
            if fhost != host:
                raise RuntimeError("게시판이 다른 사이트로 넘겨서 읽지 않았어.")
            if urllib.parse.urlsplit(url).path.endswith("/feed/"):
                raw = _read_feed(resp)
            else:
                raw = resp.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise RuntimeError("게시판 응답이 너무 커(4 MiB 초과).")
            return _decode(raw, resp.headers.get("Content-Type", "")), final_url
    except urllib.error.HTTPError as he:
        raise RuntimeError(f"게시판 서버가 HTTP {he.code} 응답을 줬어.") from None
    except urllib.error.URLError as ue:
        reason = security.sanitize_error_text(str(getattr(ue, "reason", ue)))
        raise RuntimeError(f"게시판 서버 연결에 실패했어: {reason}") from None
    except TimeoutError:
        raise RuntimeError("게시판 서버 응답이 늦어서 건너뛰었어.") from None


_FEED_ITEM_END = b"</item>"
_FEED_KEEP = re.compile(rb"<(title|link|pubDate)\b[^>]*>.*?</\1>", re.S | re.I)


def _read_feed(resp: Any, chunk_size: int = 65536) -> bytes:
    """Read an RSS feed, keeping only each post's title, link and date as it streams in.

    Post bodies (some carry inlined photos, megabytes each) are dropped item by item, so at most
    one post is held at a time; the download itself is capped at FEED_MAX_BYTES. A feed that ends
    before ``</channel>`` is reported as an error rather than read as a shorter list.
    """
    kept = bytearray(b"<rss><channel>")
    buf = bytearray()
    total = 0
    while True:
        chunk = resp.read(min(chunk_size, FEED_MAX_BYTES - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > FEED_MAX_BYTES:
            raise RuntimeError("게시판 피드가 너무 커(24 MiB 초과).")
        buf += chunk
        while True:
            end = buf.find(_FEED_ITEM_END)
            if end < 0:
                break
            # the feed's own title and link come before the first post; start at the post's tag
            start = buf.find(b"<item", 0, end)
            item = bytes(buf[max(start, 0) : end + len(_FEED_ITEM_END)])
            del buf[: end + len(_FEED_ITEM_END)]
            kept += b"<item>" + b"".join(m.group(0) for m in _FEED_KEEP.finditer(item)) + b"</item>"
            if len(kept) > MAX_BYTES:
                return bytes(kept)
    if b"</channel>" not in buf and b"</rss>" not in buf:
        raise RuntimeError("게시판 피드가 중간에 끊겼어.")
    return bytes(kept + b"</channel></rss>")


# ── parsing ─────────────────────────────────────────────────────────────────

_DATE_FULL = re.compile(r"(?<!\d)(20\d\d)\s*[-./년]\s*(\d{1,2})\s*[-./월]\s*(\d{1,2})(?!\d)")
_DATE_SHORT = re.compile(r"(?<![\d.])(\d\d)[-.](\d\d)[-.](\d\d)(?![\d.])")
_TIME_ONLY = re.compile(r"(?<![\d:])([01]?\d|2[0-3]):([0-5]\d)(?![\d:])")
_MONTH_DAY = re.compile(r"(?<![\d.-])(\d\d)-(\d\d)(?![\d-])")
_RSS_DATE = re.compile(r"(\d{1,2})\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+(\d{4})")
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def _today() -> dt.date:
    return clock.today()


def _valid(y: int, m: int, d: int) -> str:
    try:
        day = dt.date(y, m, d)
    except ValueError:
        return ""
    if day.year < 2000 or day > _today() + dt.timedelta(days=400):
        return ""
    return day.isoformat()


def _find_date_kind(text: str) -> tuple[str, str]:
    """Return (date, kind). kind is "full", "today" or "month_day" (the board showed no year)."""
    for m in _DATE_FULL.finditer(text):
        s = _valid(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if s:
            return s, "full"
    for m in _DATE_SHORT.finditer(text):
        s = _valid(2000 + int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if s:
            return s, "full"
    if _TIME_ONLY.search(text):
        return _today().isoformat(), "today"
    for m in _MONTH_DAY.finditer(text):
        if _valid(2000, int(m.group(1)), int(m.group(2))) or (m.group(1), m.group(2)) == ("02", "29"):
            return f"{int(m.group(1)):02d}-{int(m.group(2)):02d}", "month_day"
    return "", ""


def _year_for_month_day(md: str, year: int) -> str:
    mo, d = int(md[:2]), int(md[3:])
    for y in (year, year - 1, year - 2, year - 3):
        s = _valid(y, mo, d)
        if s:
            return s
    return ""


def find_date(text: str) -> str:
    """Pull the first plausible post date out of a row's text and give it as ``YYYY-MM-DD``.

    A board that shows only month-day (``12-08``) gets this year, or last year if that day is
    still ahead. ``parse_link_rows`` does better for whole lists, see ``_fill_years``.
    """
    date, kind = _find_date_kind(text)
    if kind != "month_day":
        return date
    today = _today()
    s = _year_for_month_day(date, today.year)
    if s > today.isoformat():
        s = _year_for_month_day(date, today.year - 1)
    return s


def _fill_years(rows: list[dict[str, Any]]) -> None:
    """Give month-day-only dates a year. Lists run newest first, so walking down the list,
    each time the month-day jumps forward we have crossed into the year before.
    Pinned rows sit outside that order and only get "this year unless still ahead"."""
    today = _today()
    year = today.year
    prev = ""
    for r in rows:
        if r.get("_kind") != "month_day":
            continue
        md = r["date"]
        if r.get("_pinned"):
            r["date"] = find_date(md)
            continue
        if not prev:
            if _year_for_month_day(md, year) > today.isoformat():
                year -= 1
        elif md > prev:
            year -= 1
        prev = md
        r["date"] = _year_for_month_day(md, year)


def _text(fragment: str) -> str:
    s = re.sub(r"<(script|style)\b.*?</\1>", " ", fragment, flags=re.S | re.I)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


_TITLE_NOISE = re.compile(r"(?:\s|^)(?:new|NEW|New|N|첨부파일|새글|Download|파일첨부|공지|Notice|HOT)(?=\s|$)")


def _clean_title(t: str) -> str:
    t = _TITLE_NOISE.sub(" ", t)
    t = re.sub(r"\s+", " ", t).strip(" -|·")
    return security.sanitize_urls_in_text(t)


_ANCHOR = re.compile(r"<a\b([^>]*)>(.*?)</a\s*>", re.S | re.I)
_HREF = re.compile(r"""href\s*=\s*(["'])(.*?)\1""", re.S | re.I)


def parse_link_rows(page: str, base_url: str, link_pattern: str, drop: tuple[str, ...] = ()) -> list[dict[str, str]]:
    """Read board rows: each link to a post, its title and the nearest date after it."""
    host = re.escape((urllib.parse.urlsplit(base_url).hostname or "").lower())
    link_re = re.compile(link_pattern.replace("{host}", host))
    hits: list[tuple[int, int, str, str]] = []
    for m in _ANCHOR.finditer(page):
        hm = _HREF.search(m.group(1))
        if not hm:
            continue
        href = html.unescape(hm.group(2)).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        absu = urllib.parse.urljoin(base_url, href)
        rel_ok = link_re.search(absu)
        if not rel_ok:
            continue
        title = _clean_title(_text(m.group(2)))
        if len(title) < 4:
            continue
        hits.append((m.start(), m.end(), absu, title))
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i, (start, end, url, title) in enumerate(hits):
        nxt = hits[i + 1][0] if i + 1 < len(hits) else len(page)
        after = _text(page[end : min(nxt, end + 2500)])
        date, kind = _find_date_kind(after)
        if not date:
            date, kind = _find_date_kind(_text(page[max(0, start - 600) : start])[-120:])
        key = _canonical(url, drop)
        if not date or key in seen:  # rows with no date are menus or banners, not posts
            continue
        seen.add(key)
        pinned = bool(_PINNED.search(page[max(0, start - 500) : start]))
        rows.append({"title": title, "date": date, "url": key, "_kind": kind, "_pinned": pinned})
    _fill_years(rows)
    return [{"title": r["title"], "date": r["date"], "url": r["url"]} for r in rows if r["date"]]


_PINNED = re.compile(r"bo_notice|notice_icon|kboard-list-notice|class=\"[^\"]*\bnotice\b", re.I)


_DROP_PARAMS = {"page", "pageid", "paged", "pageIndex", "keyword", "target", "q", "qt", "sc", "stx", "sfl", "searchKeyword", "searchCondition", "search_target", "search_keyword", "s", "cidx", "CSRFToken", "csrftoken"}


def _canonical(url: str, drop: tuple[str, ...] = ()) -> str:
    parts = urllib.parse.urlsplit(url)
    q = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if k not in _DROP_PARAMS and k not in drop
    ]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(q), fragment=""))


_ITEM = re.compile(r"<item\b.*?</item>", re.S | re.I)


def _xml_field(item: str, tag: str) -> str:
    m = re.search(rf"<{tag}\b[^>]*>(.*?)</{tag}>", item, re.S | re.I)
    if not m:
        return ""
    v = m.group(1).strip()
    cd = re.fullmatch(r"<!\[CDATA\[(.*?)\]\]>", v, re.S)
    if cd:
        v = cd.group(1)
    return html.unescape(v).strip()


def parse_rss(feed: str) -> list[dict[str, str]]:
    """Read a WordPress RSS feed. The poster field (``dc:creator``) is never read."""
    rows = []
    for item in _ITEM.findall(feed):
        title = _clean_title(_text(_xml_field(item, "title")))
        link = _xml_field(item, "link")
        pub = _xml_field(item, "pubDate")
        # SNU WordPress writes local (KST) time but labels it +0000, so use the date as written.
        m = _RSS_DATE.search(pub)
        date = _valid(int(m.group(3)), _MONTHS[m.group(2)[:3]], int(m.group(1))) if m else ""
        if title and link.startswith("https://"):
            rows.append({"title": title, "date": date, "url": link})
    return rows


_NAC_ROW = re.compile(
    r"goToDetail\('(\d+)'\).*?<span[^>]*class=\"subject[^\"]*\"[^>]*>(.*?)</span>\s*<span[^>]*class=\"date\"[^>]*>(.*?)</span>",
    re.S | re.I,
)


def parse_nac(page: str, base_url: str) -> list[dict[str, str]]:
    """Medical campus CMS rows: ``goToDetail('N')`` + subject + date. Detail pages open by GET."""
    parts = urllib.parse.urlsplit(base_url)
    bbs = dict(urllib.parse.parse_qsl(parts.query)).get("bbsId", "")
    if not re.fullmatch(r"\w{1,40}", bbs):
        return []
    rows = []
    seen: set[str] = set()
    for m in _NAC_ROW.finditer(page):
        title = _clean_title(_text(m.group(2)))
        date = find_date(_text(m.group(3)))
        url = f"{parts.scheme}://{parts.netloc}/fnt/nac/selectNoticeDetail.do?bbsId={bbs}&nttId={m.group(1)}"
        if title and date and url not in seen:
            seen.add(url)
            rows.append({"title": title, "date": date, "url": url})
    return rows


def _json_rows(kind: str, text: str, base_url: str) -> list[dict[str, str]]:
    """Read a JSON list. Only title, date and post id are used; poster fields are never read."""
    try:
        data = json.loads(text)
    except ValueError:
        raise RuntimeError("게시판이 목록 대신 다른 응답을 줬어.") from None
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(base_url))
    rows = []
    if kind == "psir":
        items = list(data.get("headerlist") or []) + list(data.get("list") or [])
        for it in items:
            pid = str(it.get("pid") or "")
            if re.fullmatch(r"[A-Za-z0-9]{1,40}", pid):
                rows.append({"title": it.get("title") or "", "date": find_date(str(it.get("regDate") or "")), "url": f"{origin}/event/{pid}"})
    elif kind == "daae":
        for it in data.get("list") or []:
            if it.get("category") not in (None, "", "notice"):
                continue
            idx = str(it.get("idx") or it.get("id") or "")
            if idx.isdigit():
                rows.append({"title": it.get("title") or "", "date": find_date(str(it.get("post_date") or "")), "url": f"{origin}/post/{idx}"})
    elif kind == "gspa":
        for it in data.get("ListBoardInfo") or []:
            idx = str(it.get("Idx") or "")
            if idx.isdigit():
                rows.append({"title": it.get("Title") or "", "date": find_date(str(it.get("RegDate") or "")), "url": f"{origin}/kr/Board/Detail/Notice/{idx}"})
    out = []
    for r in rows:
        r["title"] = _clean_title(_text(str(r["title"])))
        if r["title"] and r["date"]:
            out.append(r)
    return out


def _json_request(board: dict[str, Any], query: str, page: int) -> tuple[str, bytes | None]:
    kind = ENGINES[board["engine"]]["json"]
    parts = urllib.parse.urlsplit(board["url"])
    origin = f"{parts.scheme}://{parts.netloc}"
    if kind == "psir":
        board_type = "04" if "grad" in parts.path else "01"
        return f"{origin}/event/listProc?" + urllib.parse.urlencode({"pnum": page, "type": board_type}), None
    if kind == "daae":
        body = {"page": page, "category": "notice", "search": query}
        return f"{origin}/rest/activities/getPosts", json.dumps(body, ensure_ascii=False).encode("utf-8")
    if kind == "gspa":
        return f"{origin}/kr/Rest/Board/List/Notice", json.dumps({"PageNo": page, "Category": ""}).encode("utf-8")
    raise RuntimeError("알 수 없는 게시판 형식이야.")


# ── per-board read ──────────────────────────────────────────────────────────


def _page_urls(board: dict[str, Any], query: str, pages: int) -> list[str]:
    eng = ENGINES[board["engine"]]
    base = board["url"]
    if eng.get("rss"):
        base = base.rstrip("/") + "/feed/"
    params: dict[str, str] = {}
    server_search = eng["search"](query) if query else None
    if server_search:
        params.update(server_search)
    elif query:
        pages = max(pages, 2)  # no server search: look a little deeper and filter titles here
    page_key = eng.get("page")
    if not page_key:
        pages = 1
    urls = []
    for p in range(1, min(pages, MAX_PAGES) + 1):
        pp = dict(params)
        url = base
        if p > 1 and page_key == "path":
            parts = urllib.parse.urlsplit(base)
            url = urllib.parse.urlunsplit(parts._replace(path=parts.path.rstrip("/") + f"/page/{p}/"))
        elif p > 1:
            pp[page_key] = str(p)
        urls.append(_with_params(url, pp))
    return urls


def _requests(board: dict[str, Any], query: str, pages: int) -> list[tuple[str, bytes | None]]:
    eng = ENGINES[board["engine"]]
    if not eng.get("json"):
        return [(u, None) for u in _page_urls(board, query, pages)]
    if query and not eng["search"](query):
        pages = max(pages, 2)
    if not eng.get("page"):
        pages = 1
    return [_json_request(board, query, p) for p in range(1, min(pages, MAX_PAGES) + 1)]


def read_board(board: dict[str, Any], query: str = "", pages: int = 1, fetch: Callable[[str], tuple[str, str]] | None = None) -> list[dict[str, Any]]:
    fetch = fetch or _http_get
    eng = ENGINES[board["engine"]]
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for u, body in _requests(board, query, pages):
        text, final_url = fetch(u) if body is None else fetch(u, body)
        if eng.get("rss"):
            got = parse_rss(text)
        elif eng.get("json"):
            got = _json_rows(eng["json"], text, final_url)
        elif eng.get("parse") == "nac":
            got = parse_nac(text, final_url)
        else:
            got = parse_link_rows(text, final_url, eng["link"], tuple(eng.get("drop", ())))
        for r in got:
            if r["url"] not in seen:
                seen.add(r["url"])
                rows.append(r)
    if query:
        ql = _norm(query)
        rows = [r for r in rows if ql in _norm(r["title"])]
    out = []
    for r in rows:
        out.append(
            {
                "date": r["date"],
                "title": r["title"],
                "url": r["url"],
                "org": board["org"],
                "board": f"{board['org']} {board['label']}",
                "board_id": board["board_id"],
            }
        )
    return out


# ── public entry points ─────────────────────────────────────────────────────


def list_boards(dept: str = "") -> dict[str, Any]:
    boards = match_boards(dept) if dept else list(BOARD_LIST)
    return {
        "ok": True,
        "dept": dept,
        "count": len(boards),
        "boards": [
            {k: b[k] for k in ("board_id", "org", "college", "label", "url", "engine", "aliases")} for b in boards
        ],
        "total_boards": len(BOARD_LIST),
        "total_units": len({n for b in BOARD_LIST for n in [b["org"], *b["aliases"]]}),
    }


def dept_notices(
    dept: str = "",
    query: str = "",
    limit: int = 20,
    pages: int = 1,
    all_boards: bool = False,
    fetch: Callable[[str], tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Newest notices from one department's boards, or a title search across many boards."""
    dept = (dept or "").strip()[:60]
    query = (query or "").strip()[:100]
    limit = max(1, min(int(limit or 20), 200))
    pages = max(1, min(int(pages or 1), MAX_PAGES))
    if not dept and not query and not all_boards:
        return {
            "ok": False,
            "error": "학과(--dept)나 검색어(--query)를 주거나, 전체 게시판 최신 글이 필요하면 --all을 줘.",
        }
    boards = match_boards(dept) if dept else list(BOARD_LIST)
    if not boards:
        return {
            "ok": False,
            "error": f"'{dept}'에 맞는 게시판을 못 찾았어.",
            "suggestions": _suggest(dept),
        }
    items: list[dict[str, Any]] = []
    failed: list[dict[str, str]] = []
    with cf.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(boards))) as ex:
        futs = {ex.submit(read_board, b, query, pages, fetch): b for b in boards}
        for fut in cf.as_completed(futs):
            b = futs[fut]
            try:
                items.extend(fut.result())
            except Exception as exc:  # one board failing must not sink the rest
                failed.append(
                    {
                        "board_id": b["board_id"],
                        "board": f"{b['org']} {b['label']}",
                        "error": security.sanitize_error_text(str(exc))[:160],
                    }
                )
    # Same post on two boards (or a shared college board) is shown once.
    uniq: dict[str, dict[str, Any]] = {}
    for it in items:
        key = it["url"]
        if key not in uniq:
            uniq[key] = it
    ordered = sorted(uniq.values(), key=lambda it: (it["date"] or "0000-00-00", it["title"]), reverse=True)
    failed.sort(key=lambda f: f["board_id"])
    proxied = _proxied(dept, boards) if dept else []
    note = "검색어는 글 제목에서 찾아. 작성자 이름은 싣지 않아."
    if proxied:
        note += " " + " ".join(
            f"{p['unit']}는 {p['reason']} 대신 {', '.join(p['boards'])} 글을 보여 줘." for p in proxied
        )
    return {
        "ok": True,
        "dept": dept,
        "query": query,
        "boards_searched": len(boards),
        "boards": sorted({f"{b['org']} {b['label']}" for b in boards}),
        "failed_boards": failed,
        "count": min(len(ordered), limit),
        "total_found": len(ordered),
        "notices": ordered[:limit],
        "proxied_for": proxied,
        "note": note,
    }
