"""Campus shuttle timetable and Gwanak campus building lookup (public, read-only, no login).

Shuttles (``campus_shuttle``) are read live from the school's own pages on www.snu.ac.kr:

- ``/about/gwanak/shuttles/shuttle_stops``: the "셔틀버스 한 눈에 보기" table (every route,
  its stops and its timetable text per 학기 / 계절학기 / 방학).
- ``/about/gwanak/shuttles/campus_shuttles``: the 교내순환 1·2·3 line maps.
- ``/about/gwanak/shuttles/shuttles_for_disabled``: the wheelchair-lift vehicle for disabled students.
- ``/about/multicampus/siheung``: the Gwanak ↔ Siheung campus shuttle (Mon–Fri departures).
- ``/about/gwanak/transportation/public``: city and village buses through the campus (stops, no times).

Which timetable applies on a given day comes from the official academic calendar
(``portal.portal_calendar``): 개강..종강 is 학기, 계절수업 개강..종강 is 계절학기, any other day is
방학. The pages say nothing about weekends or public holidays, and the answer says so.

Buildings (``campus_building``) come from the curated directory in ``campus_buildings`` (numbers
and names from the official printed campus maps) plus the live 편의시설 page
(``/campuslife/facilities/amenities``) for what is inside each building. The interactive map
site (map.snu.ac.kr) refuses programmatic clients, so it is linked, not read.

Requests: HTTPS only, www.snu.ac.kr only, 4 MiB cap, short timeout, pages cached for 10 minutes.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import html
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any, Callable

from . import clock, security
from .campus_buildings import BUILDINGS, CAMPUS_MAP_ENG_PDF, CAMPUS_MAP_KOR_PDF, CAMPUS_MAP_SITE

KST = clock.KST
HOST = "www.snu.ac.kr"
BASE = f"https://{HOST}"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) snu-skill/0.4"
MAX_BYTES = 4 * 1024 * 1024
TIMEOUT = 12.0
CACHE_SECONDS = 600

PAGES: dict[str, str] = {
    "stops": f"{BASE}/about/gwanak/shuttles/shuttle_stops",
    "loops": f"{BASE}/about/gwanak/shuttles/campus_shuttles",
    "disabled": f"{BASE}/about/gwanak/shuttles/shuttles_for_disabled",
    "siheung": f"{BASE}/about/multicampus/siheung",
    "public": f"{BASE}/about/gwanak/transportation/public",
    "amenities": f"{BASE}/campuslife/facilities/amenities",
}
PAGE_LABELS = {
    "stops": "셔틀버스 정류장·배차 안내",
    "loops": "교내순환 셔틀 안내",
    "disabled": "장애학생 지원 차량 안내",
    "siheung": "시흥캠퍼스 셔틀 안내",
    "public": "대중교통(시내·마을버스) 안내",
    "amenities": "편의시설 안내",
}
PERIODS = ("학기", "계절학기", "방학")
WEEKDAYS_KO = "월화수목금토일"

Fetch = Callable[[str], str]

_CACHE: dict[str, tuple[float, str]] = {}
_CACHE_LOCK = threading.Lock()


# ── fetching ────────────────────────────────────────────────────────────────


def _http_get(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() != HOST:
        raise RuntimeError("학교 홈페이지(www.snu.ac.kr) 주소가 아니야.")
    with _CACHE_LOCK:
        hit = _CACHE.get(url)
        if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
            return hit[1]
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept-Language": "ko-KR,ko;q=0.9,en;q=0.6"}
    )
    opener = security.build_safe_opener(require_https=True, allowed_hosts=frozenset({HOST}))
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            final = resp.geturl() or url
            if (urllib.parse.urlsplit(final).hostname or "").lower() != HOST:
                raise RuntimeError("학교 홈페이지가 다른 사이트로 넘겨서 읽지 않았어.")
            raw = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as he:
        raise RuntimeError(f"학교 홈페이지가 HTTP {he.code} 응답을 줬어.") from None
    except urllib.error.URLError as ue:
        reason = security.sanitize_error_text(str(getattr(ue, "reason", ue)))
        raise RuntimeError(f"학교 홈페이지 연결에 실패했어: {reason}") from None
    except TimeoutError:
        raise RuntimeError("학교 홈페이지 응답이 늦어.") from None
    except security.SecurityPolicyError:
        raise RuntimeError("학교 홈페이지가 다른 사이트로 넘겨서 읽지 않았어.") from None
    if len(raw) > MAX_BYTES:
        raise RuntimeError("학교 홈페이지 응답이 너무 커(4 MiB 초과).")
    text = raw.decode("utf-8", "replace")
    with _CACHE_LOCK:
        _CACHE[url] = (time.monotonic(), text)
    return text


def _fetch_pages(keys: list[str], fetch: Fetch | None) -> tuple[dict[str, str], list[dict[str, str]]]:
    get = fetch or _http_get
    out: dict[str, str] = {}
    failed: list[dict[str, str]] = []
    with cf.ThreadPoolExecutor(max_workers=len(keys)) as ex:
        futs = {ex.submit(get, PAGES[k]): k for k in keys}
        for fut in cf.as_completed(futs):
            k = futs[fut]
            try:
                out[k] = fut.result()
            except Exception as exc:  # noqa: BLE001 - one page failing must not sink the rest
                failed.append({"page": PAGE_LABELS[k], "url": PAGES[k], "error": security.sanitize_error_text(str(exc))})
    failed.sort(key=lambda f: f["url"])
    return out, failed


# ── html helpers ────────────────────────────────────────────────────────────


def _text(fragment: str) -> str:
    """HTML fragment → text, keeping <br> and block ends as newlines."""
    s = re.sub(r"<img\b[^>]*\balt=\"([^\"]*)\"[^>]*>", r" \1 ", fragment, flags=re.I)
    s = re.sub(r"<br\s*/?>", "\n", s, flags=re.I)
    s = re.sub(r"</(?:p|div|li|tr)>", "\n", s, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s).replace("\xa0", " ")
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in s.split("\n")]
    out: list[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return "\n".join(out).strip()


def _one_line(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


class _TableParser(HTMLParser):
    """Collect every <table> as a grid of cell texts, with rowspan/colspan expanded."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.tables: list[list[list[str]]] = []
        self._raw_rows: list[list[tuple[str, int, int]]] | None = None
        self._row: list[tuple[str, int, int]] | None = None
        self._cell: list[str] | None = None
        self._span = (1, 1)
        self._depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "table":
            self._depth += 1
            if self._depth == 1:
                self._raw_rows = []
        elif self._depth != 1:
            if self._cell is not None:
                self._cell.append(self.get_starttag_text() or "")
        elif tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

            def _int(v: str | None) -> int:
                try:
                    return max(1, min(50, int(v or "1")))
                except ValueError:
                    return 1

            self._span = (_int(a.get("rowspan")), _int(a.get("colspan")))
        elif self._cell is not None:
            self._cell.append(self.get_starttag_text() or "")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._cell is not None:
            self._cell.append(self.get_starttag_text() or "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "table":
            if self._depth == 1 and self._raw_rows is not None:
                self.tables.append(_expand(self._raw_rows))
                self._raw_rows = None
            self._depth = max(0, self._depth - 1)
        elif self._depth != 1:
            if self._cell is not None:
                self._cell.append(f"</{tag}>")
        elif tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append((_text("".join(self._cell)), *self._span))
            self._cell = None
        elif tag == "tr" and self._row is not None and self._raw_rows is not None:
            self._raw_rows.append(self._row)
            self._row = None
        elif self._cell is not None:
            self._cell.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._cell is not None:
            self._cell.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if self._cell is not None:
            self._cell.append(f"&#{name};")


def _expand(raw_rows: list[list[tuple[str, int, int]]]) -> list[list[str]]:
    grid: list[list[str]] = []
    carry: dict[int, tuple[str, int]] = {}  # column → (text, rows still to fill)
    for raw in raw_rows:
        row: list[str] = []
        cells = list(raw)
        col = 0
        while cells or any(c >= col for c in carry):
            if col in carry:
                text, left = carry[col]
                row.append(text)
                if left > 1:
                    carry[col] = (text, left - 1)
                else:
                    del carry[col]
                col += 1
                continue
            if not cells:
                break
            text, rs, cs = cells.pop(0)
            for _ in range(cs):
                row.append(text)
                if rs > 1:
                    carry[col] = (text, rs - 1)
                col += 1
        grid.append(row)
    return grid


def parse_tables(page: str) -> list[list[list[str]]]:
    p = _TableParser()
    p.feed(page)
    p.close()
    return p.tables


# ── timetable text ──────────────────────────────────────────────────────────

_LABEL = re.compile(r"(?:(?:계절학기|학기|방학)(?:\s*,\s*(?:계절학기|학기|방학))*\s*중|연중)")
_WINDOW = re.compile(r"(\d{1,2}):(\d{2})\s*~\s*(\d{1,2}):(\d{2})\s*(?:\(([^)]*)\))?")
_HEADWAY = re.compile(r"(\d+)\s*(?:~\s*(\d+))?\s*분")
_OVERRIDE = re.compile(r"/\s*(계절학기|방학|학기)\s*(\d+)\s*(?:~\s*(\d+))?\s*분")
_TIME = re.compile(r"(?<![\d:])(\d{1,2}):(\d{2})(?![\d:])")


def _hm(h: str | int, m: str | int) -> str:
    return f"{int(h):02d}:{int(m):02d}"


def _minutes(hm: str) -> int:
    h, m = hm.split(":")
    return int(h) * 60 + int(m)


def _label_periods(label: str) -> list[str]:
    if label.strip() == "연중":
        return list(PERIODS)
    names = re.findall(r"계절학기|학기|방학", label)
    return [p for p in PERIODS if p in names]


def parse_schedule(text: str) -> dict[str, dict[str, Any]]:
    """Timetable text from the school page → {period: {"windows": [...], "times": [...], "notes": [...]}}.

    A window is a stretch with buses every N minutes; ``times`` are single departures.
    Text with no period label (e.g. the Siheung table) is read as running all year.
    """
    text = text or ""
    blocks: list[tuple[list[str], str]] = []
    marks = list(_LABEL.finditer(text))
    if not marks:
        blocks.append((list(PERIODS), text))
    else:
        lead = text[: marks[0].start()].strip()
        if lead:
            blocks.append((list(PERIODS), lead))
        for i, m in enumerate(marks):
            end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
            blocks.append((_label_periods(m.group(0)), text[m.end() : end]))
    out: dict[str, dict[str, Any]] = {}
    for periods, body in blocks:
        windows_by_period: dict[str, list[dict[str, Any]]] = {p: [] for p in periods}
        rest = body
        for wm in _WINDOW.finditer(body):
            start, end = _hm(wm.group(1), wm.group(2)), _hm(wm.group(3), wm.group(4))
            inner = wm.group(5) or ""
            hw = _HEADWAY.search(_OVERRIDE.sub("", inner))
            base = (int(hw.group(1)), int(hw.group(2) or hw.group(1))) if hw else None
            overrides = {o.group(1): (int(o.group(2)), int(o.group(3) or o.group(2))) for o in _OVERRIDE.finditer(inner)}
            for p in periods:
                every = overrides.get(p, base)
                windows_by_period[p].append(
                    {"start": start, "end": end, "every_min": list(every) if every else None}
                )
            rest = rest.replace(wm.group(0), " ", 1)
        times = [_hm(t.group(1), t.group(2)) for t in _TIME.finditer(rest)]
        notes = [
            _one_line(n)
            for n in re.findall(r"\(([^)]*)\)", rest)
            if _one_line(n) and not _TIME.fullmatch(_one_line(n))
        ]
        for p in periods:
            slot = out.setdefault(p, {"windows": [], "times": [], "notes": []})
            slot["windows"].extend(windows_by_period[p])
            slot["times"].extend(t for t in times if t not in slot["times"])
            slot["notes"].extend(n for n in notes if n not in slot["notes"])
    for slot in out.values():
        slot["times"].sort(key=_minutes)
    return out


def _every_text(every: list[int] | None) -> str:
    if not every:
        return "간격 안내 없음"
    a, b = every
    return f"{a}분" if a == b else f"{a}~{b}분"


def _span(start: str, end: str) -> tuple[int, int]:
    s, e = _minutes(start), _minutes(end)
    if e <= s:
        e += 1440
    return s, e


def next_departure(slot: dict[str, Any] | None, now_min: int) -> dict[str, Any]:
    """Where a route stands at ``now_min`` (minutes since the service day's midnight, may exceed 1440)."""
    if not slot or (not slot["windows"] and not slot["times"]):
        return {"status": "not_running", "text": "이 기간엔 운행 안 해."}
    events: list[tuple[int, dict[str, Any]]] = []
    for w in slot["windows"]:
        s, e = _span(w["start"], w["end"])
        if s <= now_min < e:
            return {
                "status": "running",
                "every": _every_text(w["every_min"]),
                "until": w["end"],
                "text": f"지금 운행 중이야: {_every_text(w['every_min'])} 간격, {w['end']}까지.",
            }
        if s > now_min:
            events.append((s, {"kind": "window", "w": w}))
    for t in slot["times"]:
        m = _minutes(t)
        if m < 180 and any(_minutes(x) >= 1200 for x in slot["times"]):
            m += 1440  # 00:xx after a late-evening list belongs to the same night
        if m >= now_min:
            events.append((m, {"kind": "time", "t": t}))
    if not events:
        return {"status": "done", "text": "오늘 운행은 끝났어."}
    events.sort(key=lambda e: e[0])
    first = events[0][1]
    if first["kind"] == "window":
        w = first["w"]
        return {
            "status": "later",
            "starts": w["start"],
            "every": _every_text(w["every_min"]),
            "until": w["end"],
            "text": f"{w['start']}부터 {_every_text(w['every_min'])} 간격으로 다녀 ({w['end']}까지).",
        }
    upcoming = [e[1]["t"] for e in events if e[1]["kind"] == "time"][:4]
    wait = events[0][0] - now_min
    more = f" 그다음 {', '.join(upcoming[1:])}." if len(upcoming) > 1 else ""
    return {
        "status": "next",
        "next": upcoming[0],
        "then": upcoming[1:],
        "wait_min": wait,
        "text": f"다음 차 {upcoming[0]} ({_wait_text(wait)}).{more}",
    }


def _first_after(
    route: dict[str, Any], service_day: dt.date, today: dt.date, period_on: Callable[[dt.date], str]
) -> dict[str, Any] | None:
    """The first run on a later service day (within a week), for "today's buses are over"."""
    for ahead in range(1, 8):
        day = service_day + dt.timedelta(days=ahead)
        if route.get("weekdays_only") and day.weekday() >= 5:
            continue
        nxt = next_departure(route["schedule"].get(period_on(day)), 0)
        start = nxt.get("starts") or nxt.get("next")
        if nxt["status"] not in ("later", "next") or not start:
            continue
        # a late-night run written as 24:30 leaves at 00:30 the next calendar day
        minutes = _minutes(start)
        if minutes >= 1440:
            minutes -= 1440
            day = day + dt.timedelta(days=1)
        clock_s = f"{minutes // 60:02d}:{minutes % 60:02d}"
        wd = WEEKDAYS_KO[day.weekday()]
        if day == today:
            label = "오늘"
        elif day == today + dt.timedelta(days=1):
            label = f"내일({wd})"
        else:
            label = f"{day.month}월 {day.day}일({wd})"
        return {"date": day.isoformat(), "weekday": wd, "time": clock_s, "text": f"{label} 첫차는 {clock_s}."}
    return None


def _wait_text(minutes: int) -> str:
    if minutes <= 0:
        return "지금 출발"
    h, m = divmod(minutes, 60)
    if not h:
        return f"{m}분 뒤"
    return f"{h}시간 {m}분 뒤" if m else f"{h}시간 뒤"


# ── period of the year ──────────────────────────────────────────────────────


def _calendar_events(day: dt.date) -> list[dict[str, Any]]:
    from . import portal

    acad = day.year if day.month >= 3 else day.year - 1
    return portal.portal_calendar(year=acad)["events"]


def _find(events: list[dict[str, Any]], *words: str) -> dt.date | None:
    for ev in events:
        t = ev.get("title", "")
        if all(w in t for w in words):
            try:
                return dt.date.fromisoformat(ev["start_date"])
            except (KeyError, ValueError):
                continue
    return None


def _calendar_per_year(calendar: Callable[[dt.date], list[dict[str, Any]]] | None) -> Callable[[dt.date], list[dict[str, Any]]]:
    """`calendar`, asked at most once per academic year (March to February), failures included."""
    fetch = calendar or _calendar_events
    seen: dict[int, Any] = {}

    def get(day: dt.date) -> list[dict[str, Any]]:
        acad = day.year if day.month >= 3 else day.year - 1
        if acad not in seen:
            try:
                seen[acad] = fetch(day)
            except Exception as exc:  # noqa: BLE001 - remembered so the same failure isn't waited for again
                seen[acad] = exc
        got = seen[acad]
        if isinstance(got, Exception):
            raise got
        return got

    return get


def detect_period(day: dt.date, calendar: Callable[[dt.date], list[dict[str, Any]]] | None = None) -> dict[str, Any]:
    """학기 / 계절학기 / 방학 for ``day``, from the official academic calendar."""
    try:
        events = (calendar or _calendar_events)(day)
        spans = [
            ("학기", "제1학기", _find(events, "제1학기", "개강"), _find(events, "제1학기", "종강")),
            ("학기", "제2학기", _find(events, "제2학기", "개강"), _find(events, "제2학기", "종강")),
            ("계절학기", "하계 계절수업", _find(events, "하계 계절수업", "개강"), _find(events, "하계 계절수업", "종강")),
            ("계절학기", "동계 계절수업", _find(events, "동계 계절수업", "개강"), _find(events, "동계 계절수업", "종강")),
        ]
        known = [s for s in spans if s[2] and s[3]]
        if len(known) < 2:
            raise RuntimeError("학사일정에서 개강·종강 날짜를 못 찾았어.")
        for period, label, start, end in known:
            if start <= day <= end:  # type: ignore[operator]
                return {"period": period, "estimated": False, "basis": f"학사일정: {label} {start}~{end}"}
        return {"period": "방학", "estimated": False, "basis": "학사일정상 학기·계절학기 기간이 아니야."}
    except Exception as exc:  # noqa: BLE001 - fall back to the usual pattern
        md = (day.month, day.day)
        if (3, 2) <= md <= (6, 15) or (9, 1) <= md <= (12, 15):
            period = "학기"
        elif (6, 22) <= md <= (8, 5) or md >= (12, 21) or md <= (1, 26):
            period = "계절학기"
        else:
            period = "방학"
        return {
            "period": period,
            "estimated": True,
            "basis": f"학사일정을 못 읽어서({security.sanitize_error_text(str(exc))[:80]}) 보통 학기 날짜로 짐작했어.",
        }


# ── shuttle pages ───────────────────────────────────────────────────────────

_ROUTE_IDS = {
    "행정관↔서울대입구역": "admin-snu-station",
    "행정관↔대학동": "admin-daehak-dong",
    "사당역→행정관": "sadang-admin",
    "서울대입구역→제2공학관": "snu-station-eng2",
    "낙성대→제1공학관": "nakseongdae-eng1",
    "순환도로": "campus-loop",
    "호암경유역방향셔틀": "hoam-reverse-loop",
    "행정관→서울대입구역": "night-admin-snu-station",
    "행정관→대학동": "night-admin-daehak-dong",
    "에너지자원신기술연구소→BK국제관,서울대입구역": "late-night",
    "교직원출근": "staff-in",
    "교직원퇴근": "staff-out",
}
_LOOP_OF = {"campus-loop": "교내순환1", "hoam-reverse-loop": "교내순환2", "late-night": "교내순환3"}


def _route_id(name: str, group: str, seen: set[str]) -> str:
    key = re.sub(r"\s+", "", name)
    rid = _ROUTE_IDS.get(key)
    if not rid:
        rid = "route-" + str(abs(hash(group + key)) % 10_000)
    if rid in seen and group.startswith("야간"):
        rid = "night-" + rid
    seen.add(rid)
    return rid


def _split_stops(route_text: str) -> tuple[list[str], list[str], bool]:
    """→ (stops, variants, bidirectional). Lines that start with → continue the previous line."""
    lines: list[str] = []
    for ln in (route_text or "").split("\n"):
        ln = ln.strip()
        if not ln:
            continue
        if lines and ln.startswith(("→", "↔")):
            lines[-1] += " " + ln
        else:
            lines.append(ln)
    if len(lines) > 1:
        return [], lines, False
    joined = lines[0] if lines else ""
    bidir = "↔" in joined
    stops = [_one_line(s) for s in re.split(r"[→↔]", joined) if _one_line(s)]
    return stops, [], bidir


def parse_shuttle_table(page: str) -> list[dict[str, Any]]:
    """Rows of the "셔틀버스 한 눈에 보기" table."""
    tables = [t for t in parse_tables(page) if t and any("배차" in c for c in t[0])]
    if not tables:
        raise RuntimeError("셔틀 안내 표 모양이 바뀌어서 못 읽었어.")
    routes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in tables[0][1:]:
        if len(row) < 4:
            continue
        group, name_cell, route_text, sched = (_one_line(row[0]), row[1], row[2], row[3])
        name_lines = [ln.strip() for ln in name_cell.split("\n") if ln.strip()]
        name, via, seats, nonstop = [], "", None, False
        for ln in name_lines:
            if "[non-stop]" in ln.lower():
                nonstop = True
                ln = re.sub(r"\[non-stop\]", "", ln, flags=re.I).strip()
            m = re.search(r"\((\d+)\s*인승\)", ln)
            if m:
                seats = int(m.group(1))
                ln = ln.replace(m.group(0), "").strip()
            if ln.startswith("※"):
                via = ln.lstrip("※ ").strip()
                continue
            if ln:
                name.append(ln)
        name_s = _one_line(" ".join(name))
        stops, variants, bidir = _split_stops(route_text)
        rid = _route_id(name_s, group, seen)
        routes.append(
            {
                "id": rid,
                "group": group,
                "name": name_s,
                "campus": "관악",
                "nonstop": nonstop,
                "seats": seats,
                "via_note": via,
                "bidirectional": bidir,
                "stops": stops,
                "variants": variants,
                "route_text": _one_line(route_text),
                "schedule_text": sched,
                "schedule": parse_schedule(sched),
                "for_staff": group.startswith("교직원"),
                "source": PAGES["stops"],
            }
        )
    return routes


_LINEMAP = re.compile(
    r'<div class="linemap only-mobile[^"]*">(.*?)</div>\s*</div>', re.S
)


def parse_linemaps(page: str) -> list[dict[str, str]]:
    """Mobile line-map blocks: title, timetable list (optional) and stop description."""
    out = []
    for m in _LINEMAP.finditer(page):
        block = m.group(1)
        t = re.search(r'<p class="title[^"]*">(.*?)</p>', block, re.S)
        lst = re.search(r'<p class="list">(.*?)</p>', block, re.S)
        desc = re.search(r'<p class="desc">(.*?)</p>', block, re.S)
        if not t:
            continue
        sched = _text(lst.group(1)) if lst else ""
        sched = re.sub(r"^배차안내\s*", "", sched).replace("–", " ")
        out.append({"title": _one_line(_text(t.group(1))), "schedule_text": sched.strip(), "desc": _text(desc.group(1)) if desc else ""})
    return out


def parse_loop_lines(page: str) -> list[dict[str, Any]]:
    lines = []
    for lm in parse_linemaps(page):
        if not lm["title"].startswith("교내순환"):
            continue
        stops = [_one_line(s) for s in re.split(r"[→▶]", lm["desc"]) if _one_line(s)]
        lines.append(
            {
                "name": lm["title"],
                "short": re.sub(r"\(.*", "", lm["title"]).strip(),
                "stops": stops,
                "schedule_text": lm["schedule_text"],
                "schedule": parse_schedule(lm["schedule_text"]),
            }
        )
    return lines


def _attach_loops(routes: list[dict[str, Any]], loops: list[dict[str, Any]]) -> None:
    by_short = {lp["short"]: lp for lp in loops}
    for r in routes:
        short = _LOOP_OF.get(r["id"])
        lp = by_short.get(short or "")
        if not lp:
            continue
        r["also_called"] = lp["name"]
        r["loop_page_stops"] = lp["stops"]
        diffs = []
        for p in PERIODS:
            a, b = r["schedule"].get(p), lp["schedule"].get(p)
            if a and b and a["windows"] != b["windows"]:
                diffs.append(p)
        if diffs:
            r["page_conflict"] = (
                f"학교 홈페이지 두 쪽이 {', '.join(diffs)} 배차를 다르게 적어 뒀어. "
                f"정류장 안내 표: {_one_line(r['schedule_text'])} / 교내순환 안내: {_one_line(lp['schedule_text'])}. "
                "다음 차 계산은 정류장 안내 표를 따랐어."
            )


def parse_siheung(page: str) -> list[dict[str, Any]]:
    out = []
    alt = re.search(r'alt="셔틀버스 운행 구간:([^"]*)"', page)
    route_note = _one_line(html.unescape(alt.group(1))) if alt else ""
    for table in parse_tables(page):
        if not table or not any("출발" in c for c in table[0]):
            continue
        weekday_only = any("월요일" in c and "금요일" in c for c in table[0])
        for row in table:
            if not row or "→" not in row[0]:
                continue
            label = _one_line(row[0])
            times: list[str] = []
            notes: list[str] = []
            for cell in row[1:]:
                for ln in cell.split("\n"):
                    tm = _TIME.search(ln)
                    if not tm:
                        continue
                    t = _hm(tm.group(1), tm.group(2))
                    extra = _one_line(ln[tm.end() :]).strip("() ")
                    if t not in times:
                        times.append(t)
                    if extra:
                        notes.append(f"{t} {extra} 출발")
            src, dst = [s.strip() for s in label.split("→", 1)]
            out.append(
                {
                    "id": "siheung-to-gwanak" if src.startswith("시흥") else "gwanak-to-siheung",
                    "group": "시흥캠퍼스 셔틀",
                    "name": f"{src} → {dst}",
                    "campus": "관악↔시흥",
                    "nonstop": False,
                    "seats": None,
                    "via_note": route_note,
                    "bidirectional": False,
                    "stops": [src, dst],
                    "variants": [],
                    "route_text": route_note,
                    "schedule_text": ", ".join(times),
                    "schedule": {p: {"windows": [], "times": sorted(times, key=_minutes), "notes": notes} for p in PERIODS},
                    "weekdays_only": weekday_only,
                    "for_staff": False,
                    "source": PAGES["siheung"],
                }
            )
    return out


def parse_disabled(page: str) -> dict[str, Any]:
    body = page
    m = re.search(r'<main\b.*?</main>', page, re.S)
    if m:
        body = m.group(0)
    phone = re.findall(r"\(02\)\s*\d{3,4}-\d{4}", _text(body))
    dept = re.search(r"담당부서.*?<span>([^<]+)</span>", body, re.S)
    return {
        "name": "장애학생 전용 지원 차량",
        "what": "휠체어 리프트가 있는 차량으로 지체·시각 장애 재학생의 교내 이동을 돕는 서비스야.",
        "how": "학기 시작 전에 신청서를 내거나, 당일 전화로 신청해.",
        "contact": _one_line(dept.group(1)) if dept else (phone[-1] if phone else ""),
        "source": PAGES["disabled"],
    }


def parse_city_buses(page: str) -> list[dict[str, Any]]:
    buses: list[dict[str, Any]] = []
    sections = re.split(r'<h2 class="common-contitle">', page)
    for sec in sections[1:]:
        station = _one_line(_text(sec.split("</h2>", 1)[0]))
        for lm in parse_linemaps(sec):
            if "출발지" in lm["desc"]:
                continue
            stops = [_one_line(s) for s in re.split(r"▶", lm["desc"]) if _one_line(s)]
            if len(stops) < 2:
                continue
            buses.append({"name": lm["title"], "from_station": station, "stops": stops, "source": PAGES["public"]})
        for table in parse_tables(sec):
            if not table or "버스번호" not in "".join(table[0]):
                continue
            for row in table[1:]:
                if len(row) >= 3:
                    buses.append(
                        {
                            "name": _one_line(row[0]),
                            "from_station": "",
                            "ends": _one_line(row[1]),
                            "via": _one_line(row[2]).rstrip(","),
                            "stops": [],
                            "source": PAGES["public"],
                        }
                    )
    return buses


# ── shuttle lookup ──────────────────────────────────────────────────────────

_QUERY_ALIASES: dict[str, tuple[str, ...]] = {
    "신공": ("301동", "제1공학관"),
    "신공학관": ("301동", "제1공학관"),
    "제1공학관": ("301동", "제1공학관"),
    "1공": ("301동", "제1공학관"),
    "2공": ("302동", "제2공학관"),
    "제2공학관": ("302동", "제2공학관"),
    "글로벌공학관": ("38동",),
    "본부": ("행정관",),
    "입구역": ("서울대입구역",),
    "샤로수길": ("서울대입구역",),
    "설입": ("서울대입구역",),
    "녹두": ("대학동",),
    "고시촌": ("대학동",),
    "기숙사": ("기숙사", "BK국제관", "관악사"),
    "관악사": ("기숙사", "BK국제관"),
    "순환": ("순환", "교내셔틀"),
    "심야": ("심야",),
    "야간": ("야간",),
    "도서관": ("도서관",),
    "통학": ("통학",),
    "시흥": ("시흥",),
    "교직원": ("교직원",),
}


def _norm(s: str) -> str:
    return re.sub(r"[\s·・()（）,\[\]]+", "", (s or "").lower())


def _query_terms(query: str) -> list[str]:
    q = _norm(query).replace("셔틀", "").replace("버스", "")
    if not q:
        return []
    terms = [q]
    for k, vals in _QUERY_ALIASES.items():
        if _norm(k) == q or (len(_norm(k)) >= 2 and _norm(k) in q):
            terms.extend(_norm(v) for v in vals)
    m = re.fullmatch(r"(\d{1,3}(?:-\d)?)동?", q)
    if m:
        terms.append(f"{m.group(1)}동")
    return list(dict.fromkeys(terms))


def _route_haystack(r: dict[str, Any]) -> str:
    parts = [r["group"], r["name"], r.get("also_called", ""), r["route_text"], *r["stops"], *r.get("loop_page_stops", []), *r["variants"]]
    return _norm(" ".join(parts))


def _parse_at(at: str) -> dt.datetime:
    now = clock.now().replace(second=0, microsecond=0)
    at = (at or "").strip()
    if not at or at == "now":
        return now
    if len(at) > 40:
        raise security.InputValidationError("`at`은 40자 이하여야 해.")
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", at)
    if m:
        return now.replace(hour=int(m.group(1)) % 24, minute=int(m.group(2)))
    try:
        parsed = dt.datetime.fromisoformat(at.replace("T", " "))
    except ValueError:
        try:
            d = dt.date.fromisoformat(at)
        except ValueError:
            raise security.InputValidationError("`at`은 'YYYY-MM-DD HH:MM', 'YYYY-MM-DD' 또는 'HH:MM' 모양이어야 해.") from None
        parsed = dt.datetime(d.year, d.month, d.day, 8, 0)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=KST)
    return parsed.astimezone(KST)


def campus_shuttle(
    query: str = "",
    at: str = "",
    period: str = "",
    include_staff: bool = False,
    fetch: Fetch | None = None,
    calendar: Callable[[dt.date], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Shuttle routes, stops and the next departure (relative to ``at``, default now in KST)."""
    query = (query or "").strip()
    if len(query) > 60:
        raise security.InputValidationError("검색어는 60자 이하여야 해.")
    if period and period not in PERIODS:
        raise security.InputValidationError("`period`는 학기, 계절학기, 방학 중 하나여야 해.")
    when = _parse_at(at)
    service_day = when.date()
    now_min = when.hour * 60 + when.minute
    if when.hour < 3:  # 00:00~02:59 belongs to the previous service day (심야셔틀 24:00~02:00)
        service_day -= dt.timedelta(days=1)
        now_min += 1440
    calendar = _calendar_per_year(calendar)  # the next-first-bus search looks at several days
    if period:
        per = {"period": period, "estimated": False, "basis": "직접 지정한 기간이야."}
    else:
        per = detect_period(service_day, calendar)

    pages, failed = _fetch_pages(["stops", "loops", "siheung", "disabled", "public"], fetch)
    routes: list[dict[str, Any]] = []
    if "stops" in pages:
        try:
            routes = parse_shuttle_table(pages["stops"])
        except RuntimeError as exc:
            failed.append({"page": PAGE_LABELS["stops"], "url": PAGES["stops"], "error": str(exc)})
    loops = parse_loop_lines(pages["loops"]) if "loops" in pages else []
    _attach_loops(routes, loops)
    if not routes and loops:  # the main table failed: fall back to the loop page
        for lp in loops:
            routes.append(
                {
                    "id": lp["short"], "group": "교내셔틀", "name": lp["name"], "campus": "관악", "nonstop": False,
                    "seats": None, "via_note": "", "bidirectional": False, "stops": lp["stops"], "variants": [],
                    "route_text": " → ".join(lp["stops"]), "schedule_text": lp["schedule_text"],
                    "schedule": lp["schedule"], "for_staff": False, "source": PAGES["loops"],
                }
            )
    if "siheung" in pages:
        routes.extend(parse_siheung(pages["siheung"]))
    if not routes:
        return {
            "ok": False,
            "error": "학교 홈페이지에서 셔틀 안내를 못 읽었어. 잠시 뒤 다시 해 줘.",
            "failed_sources": failed,
        }

    terms = _query_terms(query)
    wants_staff = include_staff or any("교직원" in t for t in terms)
    picked = []
    for r in routes:
        if r["for_staff"] and not wants_staff:
            continue
        if terms and not any(t in _route_haystack(r) for t in terms):
            continue
        picked.append(r)

    weekday = WEEKDAYS_KO[service_day.weekday()]
    is_weekend = service_day.weekday() >= 5
    periods: dict[dt.date, str] = {service_day: per["period"]}

    def period_on(day: dt.date) -> str:
        if day not in periods:
            periods[day] = period if period else detect_period(day, calendar)["period"]
        return periods[day]

    for r in picked:
        slot = r["schedule"].get(per["period"])
        if r.get("weekdays_only") and is_weekend:
            nxt = {"status": "not_running", "text": "월~금에만 다녀. 주말엔 운행 안 해."}
        else:
            nxt = next_departure(slot, now_min)
        if nxt["status"] == "done" and service_day != when.date():
            nxt = {**nxt, "text": f"{weekday}요일 운행은 끝났어."}  # past midnight "today" would mean the new day
        if nxt["status"] in ("done", "not_running"):
            first = _first_after(r, service_day, when.date(), period_on)
            if first:
                nxt = {**nxt, "first_next": first, "text": f"{nxt['text']} {first['text']}"}
        r["today"] = slot or {"windows": [], "times": [], "notes": []}
        r["next"] = nxt

    order = {"running": 0, "next": 1, "later": 2, "done": 3, "not_running": 4}
    picked.sort(key=lambda r: order.get(r["next"]["status"], 9))

    buses: list[dict[str, Any]] = []
    if terms and "public" in pages:
        for b in parse_city_buses(pages["public"]):
            hay = _norm(" ".join([b["name"], b.get("from_station", ""), b.get("ends", ""), b.get("via", ""), *b["stops"]]))
            if any(t in hay for t in terms):
                buses.append(b)

    disabled = None
    if "disabled" in pages and (not terms or any(k in _norm(query) for k in ("장애", "휠체어", "리프트"))):
        disabled = parse_disabled(pages["disabled"])

    notes = [
        "학교 안내에는 주말·공휴일 운행 여부가 따로 적혀 있지 않아. 주말·공휴일엔 캠퍼스관리과((02) 880-5135)에 확인하는 게 안전해.",
        "배차 간격은 학교가 안내한 계획이야. 실제 도착 시각은 교통 상황에 따라 달라져.",
    ]
    if is_weekend:
        notes.insert(0, f"{service_day}은 {weekday}요일이야. 위 시간은 평일 기준 안내라서 그날은 다르게 다닐 수 있어.")
    if per["estimated"]:
        notes.insert(0, per["basis"])
    sources = [{"page": PAGE_LABELS[k], "url": PAGES[k]} for k in ("stops", "loops", "siheung", "public", "disabled") if k in pages]
    return {
        "ok": True,
        "query": query,
        "at": when.strftime("%Y-%m-%d %H:%M"),
        "service_day": service_day.isoformat(),
        # the weekday of the date shown; before 03:00 the service day is the night before
        "weekday": WEEKDAYS_KO[when.weekday()],
        "service_weekday": weekday,
        "period": per["period"],
        "period_basis": per["basis"],
        "period_estimated": per["estimated"],
        "count": len(picked),
        "total_routes": len(routes),
        "routes": picked,
        "city_buses": buses,
        "disabled_support": disabled,
        "notes": notes,
        "sources": sources,
        "failed_sources": failed,
        **({"suggestions": sorted({r["name"] for r in routes if not r["for_staff"]})} if terms and not picked and not buses else {}),
    }


# ── buildings ───────────────────────────────────────────────────────────────

_SOURCE_NOTE = {
    "site": "학교 홈페이지에 이 번호와 함께 적힌 이름",
    "map": "공식 캠퍼스맵이 이 건물에 둔 기관 이름",
    "translated": "영문 캠퍼스맵 이름을 옮긴 것(건물 공식 한글 이름과 다를 수 있어)",
}


def _building_dicts() -> list[dict[str, Any]]:
    out = []
    for num, zone, ko, en, src, aliases in BUILDINGS:
        out.append({"number": num, "zone": zone, "name_ko": ko, "name_en": en, "name_source": src, "aliases": list(dict.fromkeys(aliases))})
    return out


BUILDING_LIST = _building_dicts()
BUILDING_BY_NUMBER = {b["number"]: b for b in BUILDING_LIST}


def map_links(number: str = "", name: str = "") -> dict[str, str]:
    label = f"서울대학교 {number}동" if number else f"서울대학교 {name}".strip()
    q = urllib.parse.quote(label)
    return {
        "kakao": f"https://map.kakao.com/link/search/{q}",
        "naver": f"https://map.naver.com/p/search/{q}",
        "official_campus_map": CAMPUS_MAP_SITE,
    }


def parse_room_code(query: str) -> tuple[str, str] | None:
    """'301-118', '301동 118호', '26-B101', '43-1-101', '83동' → (building number, room)."""
    q = (query or "").strip()
    q = re.sub(r"\s*동\s*", "-", q)
    q = re.sub(r"\s*호\s*$", "", q)
    q = re.sub(r"\s+", "-", q).strip("-")
    m = re.fullmatch(r"(\d{1,3})(?:-(\d{1,2}))?(?:-([A-Za-z]?\d{1,4}[A-Za-z]?))?", q)
    m2 = re.fullmatch(r"(\d{1,3})-([A-Za-z]\d{1,4}[A-Za-z]?|\d{3,4}[A-Za-z]?)", q)
    if m and m.group(2) and f"{m.group(1)}-{m.group(2)}" in BUILDING_BY_NUMBER:
        return f"{m.group(1)}-{m.group(2)}", (m.group(3) or "")
    if m2:
        return m2.group(1), m2.group(2)
    if m:
        if m.group(2) and not m.group(3):
            # "30-2": a one- or two-digit suffix names a building next to 30 (rooms have 3+ digits).
            return f"{m.group(1)}-{m.group(2)}", ""
        return m.group(1), (f"{m.group(2)}{m.group(3)}" if m.group(2) and m.group(3) else "")
    return None


def _floor_guess(room: str) -> str:
    r = room.upper()
    m = re.match(r"B(\d)", r)
    if m:
        return f"지하 {m.group(1)}층"
    m = re.match(r"(\d+)", r)
    if not m:
        return ""
    digits = m.group(1)
    if len(digits) == 3:
        return f"{digits[0]}층"
    if len(digits) == 4:
        return f"{int(digits[:2])}층" if digits[0] != "0" else f"{digits[1]}층"
    return ""


def parse_amenities(page: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    category = ""
    pos = 0
    pat = re.compile(r'class="common-contitle">(.*?)</|<div class="ameneties-group">(.*?)<!--|<div class="ameneties-group">(.*?)</div>\s*</div>', re.S)
    for m in pat.finditer(page, pos):
        if m.group(1) is not None:
            category = _one_line(_text(m.group(1).split("<a", 1)[0]))
            continue
        block = m.group(2) or m.group(3) or ""
        name = re.search(r'class="common-smalltitle">(.*?)</p>', block, re.S)
        loc = re.search(r'class="icon map">(.*?)</p>', block, re.S)
        tel = re.search(r'class="icon tel"[^>]*>(.*?)</a>', block, re.S)
        if not name:
            continue
        loc_s = _one_line(_text(loc.group(1))) if loc else ""
        bm = re.search(r"(\d{1,3}(?:-\d{1,2})?)\s*동", loc_s)
        fm = re.search(r"(지하\s*\d+층|\d+(?:~\d+)?층)", loc_s)
        out.append(
            {
                "category": category,
                "name": _one_line(_text(name.group(1))),
                "location": loc_s,
                "building": bm.group(1) if bm else "",
                "floor": _one_line(fm.group(1)) if fm else "",
                "phone": _one_line(_text(tel.group(1))) if tel else "",
            }
        )
    return out


def _bnorm(s: str) -> str:
    return re.sub(r"[\s·・()（）,\-/]+", "", (s or "").lower())


def _match_buildings(query: str) -> list[dict[str, Any]]:
    key = _bnorm(query)
    if not key:
        return []
    exact, partial = [], []
    for b in BUILDING_LIST:
        names = [b["name_ko"], b["name_en"], *b["aliases"]]
        normed = [_bnorm(n) for n in names if n]
        if key in normed:
            exact.append(b)
        elif len(key) >= 2 and any(key in n for n in normed):
            partial.append(b)
    return exact or partial


def _building_out(b: dict[str, Any], facilities: list[dict[str, Any]], room: str = "") -> dict[str, Any]:
    out = dict(b)
    out["name_source_note"] = _SOURCE_NOTE.get(b["name_source"], "")
    out["map_links"] = map_links(b["number"])
    if b["zone"]:
        out["printed_map"] = {"zone": b["zone"], "note": f"공식 캠퍼스맵(2018) {b['zone']}구역", "pdf": CAMPUS_MAP_KOR_PDF}
    out["facilities"] = [f for f in facilities if f["building"] == b["number"]]
    if room:
        out["room"] = room
        guess = _floor_guess(room)
        if guess:
            out["floor_guess"] = f"{guess} (호실 번호로 짐작한 거야)"
    return out


def campus_building(query: str, fetch: Fetch | None = None) -> dict[str, Any]:
    """Find a Gwanak building by number, classroom code, name, nickname or a facility inside it."""
    query = (query or "").strip()
    if not query:
        raise security.InputValidationError("찾을 건물 번호·이름·강의실(예: 301, 학관, 26-B101)을 줘.")
    if len(query) > 60:
        raise security.InputValidationError("검색어는 60자 이하여야 해.")
    pages, failed = _fetch_pages(["amenities"], fetch)
    facilities = parse_amenities(pages["amenities"]) if "amenities" in pages else []

    results: list[dict[str, Any]] = []
    matched_facilities: list[dict[str, Any]] = []
    kind = ""
    code = parse_room_code(query)
    if code:
        num, room = code
        kind = "number"
        b = BUILDING_BY_NUMBER.get(num)
        if b:
            results.append(_building_out(b, facilities, room))
        else:
            unknown = {
                "number": num,
                "zone": "",
                "name_ko": "",
                "name_en": "",
                "name_source": "",
                "aliases": [],
                "note": "건물 목록에 이름이 없는 번호야. 지도 링크로 위치를 확인해 줘.",
            }
            parent = BUILDING_BY_NUMBER.get(num.split("-")[0]) if "-" in num else None
            if parent:
                unknown["note"] += f" 번호로 보면 {parent['number']}동({parent['name_ko']}) 곁에 있는 건물일 가능성이 커."
            names = {f["location"].split("(")[0].strip() for f in facilities if f["building"] == num and "(" in f["location"]}
            if names:
                unknown["name_ko"] = sorted(names)[0]
                unknown["name_source"] = "site"
            results.append(_building_out(unknown, facilities, room))
    else:
        found = _match_buildings(query)
        if found:
            kind = "name"
            results = [_building_out(b, facilities) for b in found[:30]]
        key = _bnorm(query)
        if len(key) >= 2 and not found:
            matched_facilities = [f for f in facilities if key in _bnorm(f["name"])] or [
                f for f in facilities if key in _bnorm(f["category"])
            ]
        if matched_facilities and not kind:
            kind = "facility"
            nums = list(dict.fromkeys(f["building"] for f in matched_facilities if f["building"]))
            results = [_building_out(BUILDING_BY_NUMBER[n], facilities) for n in nums if n in BUILDING_BY_NUMBER]
        for f in matched_facilities:
            f["map_links"] = map_links(f["building"]) if f["building"] else map_links(name=f["name"])

    if not results and not matched_facilities:
        return {
            "ok": False,
            "query": query,
            "error": f"'{query}'에 맞는 건물을 못 찾았어. 건물 번호(예: 301), 강의실(예: 26-B101), 이름이나 별명(예: 학관, 중도)으로 다시 찾아 줘.",
            "map_links": map_links(name=query),
            "failed_sources": failed,
        }
    sources = [
        {"page": "관악캠퍼스 지도(국문, 2018) 구역 색인", "url": CAMPUS_MAP_KOR_PDF},
        {"page": "관악캠퍼스 지도(영문, 2013) 건물 색인", "url": CAMPUS_MAP_ENG_PDF},
    ]
    if "amenities" in pages:
        sources.append({"page": PAGE_LABELS["amenities"], "url": PAGES["amenities"]})
    return {
        "ok": True,
        "query": query,
        "match": kind,
        "count": len(results),
        "buildings": results,
        "facilities": matched_facilities,
        "notes": [
            "건물 번호·이름은 학교 공식 캠퍼스맵 색인에서 가져왔어. 이후 새로 지은 건물이나 바뀐 이름은 지도 링크로 확인해 줘.",
            "학교 캠퍼스맵 사이트(map.snu.ac.kr)는 프로그램 접속을 막아서 링크만 줘.",
        ],
        "sources": sources,
        "failed_sources": failed,
    }
