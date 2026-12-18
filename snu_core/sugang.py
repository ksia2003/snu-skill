"""
SNU Course Catalog, Syllabus & Real-Time Seat Availability Module (`snu_core.sugang`).

Provides zero-dependency tools against `sugang.snu.ac.kr` and `shine.snu.ac.kr`:
1. `sugang_search` (`access_tier="public"`): Search courses by title, course code, professor, offering
   department or college (`resolve_department`), 교과구분 (classification),
   academic year, semester (`1`, `summer`, `2`, `winter`), degree (`undergrad`/`grad`), grade year,
   and seat availability (`available_only`), returning live enrollment/quota/cart counts.
2. `sugang_syllabus` (`access_tier="public"`): Fetch full structured syllabus (`cc101ajax`,
   `cc107ajax`, `cc103ajax`) — course metadata, enrollment restriction rules (`openLtRemk`),
   course summary, grading breakdown, generative AI policy, 15-week lecture schedule,
   textbooks (with SNU Central Library `record_id` linkage), and syllabus attachment metadata.
   Performs zero local disk writes in `public` mode.
3. `sugang_seats` (`access_tier="public"`): Fast real-time quota, enrolled count, current-student
   quota, remaining seats, `장바구니` cart count, competition ratio, and section-level enrollment
   restrictions across all sections of a course.
4. `sugang_download` (`access_tier="personal-read"`): Safely stream-download an attached syllabus
   document (`.pdf`, `.docx`, `.hwp`, `.hwpx`, `.pptx`, `.xlsx`, etc.) from `shine.snu.ac.kr`
   into `paths.downloads_dir()` (`0600`) with magic-byte validation and instant PDF viewer chaining.

Security invariants:
- Outbound HTTPS exclusively via `security.build_safe_opener(require_https=True)` (proxy-free,
  DNS-pinned against SSRF/rebinding, cross-origin credential stripping).
- Strict host allowlists (`sugang.snu.ac.kr` for catalog/syllabus APIs; `shine.snu.ac.kr` for
  syllabus attachment downloads only).
- Bounded response sizes (`4 MiB` for HTML/JSON, `25 MiB` for streamed syllabus attachments).
- `O(n)` `HTMLParser` parsing (zero catastrophic regex backtracking).
"""

from __future__ import annotations

import concurrent.futures as cf
import hashlib
import html
import json
import math
import os
import re
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable

from . import clock, etl, library, paths, security, sugang_depts
from .adapters import delivery, pdf

KST = clock.KST
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) snu-skill/0.4"

SUGANG_HOST = "https://sugang.snu.ac.kr"
SHINE_DOWNLOAD_URL = "https://shine.snu.ac.kr/com/download/noflt/downloadWebFile.action"

# At most two requests to the course server at a time, across every search running in this process
# (the campus firewall blocks addresses that open many connections at once).
_SUGANG_SLOTS = threading.BoundedSemaphore(2)
_LOOK_AHEAD = threading.BoundedSemaphore(1)
MAX_SUGANG_HTTP_BYTES = 4 * 1024 * 1024        # 4 MiB hard ceiling on HTML/JSON responses
MAX_SYLLABUS_DOWNLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB hard ceiling on syllabus files
MAX_SEAT_DETAIL_SECTIONS = 10

SEMESTER_SPECS: dict[str, tuple[str, str, str]] = {
    "1": ("U000200001", "U000300001", "1학기"),
    "summer": ("U000200001", "U000300002", "여름학기"),
    "2": ("U000200002", "U000300001", "2학기"),
    "winter": ("U000200002", "U000300002", "겨울학기"),
}

SEMESTER_ALIASES: dict[str, str] = {
    "1": "1",
    "1학기": "1",
    "제1학기": "1",
    "봄": "1",
    "봄학기": "1",
    "spring": "1",
    "u000200001u000300001": "1",
    "summer": "summer",
    "s": "summer",
    "여름": "summer",
    "여름학기": "summer",
    "하계": "summer",
    "하계계절": "summer",
    "u000200001u000300002": "summer",
    "2": "2",
    "2학기": "2",
    "제2학기": "2",
    "가을": "2",
    "가을학기": "2",
    "fall": "2",
    "autumn": "2",
    "u000200002u000300001": "2",
    "winter": "winter",
    "w": "winter",
    "겨울": "winter",
    "겨울학기": "winter",
    "동계": "winter",
    "동계계절": "winter",
    "u000200002u000300002": "winter",
}

COURSE_TYPE_CODES: dict[str, str] = {
    "": "",
    "all": "",
    "전체": "",
    "undergrad": "U040800001",
    "bachelor": "U040800001",
    "학사": "U040800001",
    "학부": "U040800001",
    "grad": "U040800002",
    "graduate": "U040800002",
    "대학원": "U040800002",
}

# 교과구분 (`SUBMATT` common codes, in the site's own checkbox order). The search form sends each
# picked code in its own `srchOpenSubmattFgCd{slot}` field, slot = 1-based position in this list.
CLASSIFICATION_CODES: tuple[tuple[str, str], ...] = (
    ("A", "교양"),
    ("B", "전필"),
    ("C", "전선"),
    ("D", "일선"),
    ("E", "교직"),
    ("F", "논문"),
    ("G", "대학원"),
    ("I", "공통"),
    ("K", "학사"),
)

CLASSIFICATION_ALIASES: dict[str, str] = {
    "a": "A", "교양": "A", "liberal": "A", "general": "A", "ge": "A",
    "b": "B", "전필": "B", "전공필수": "B", "major_required": "B", "required": "B",
    "c": "C", "전선": "C", "전공선택": "C", "major_elective": "C", "elective": "C",
    "d": "D", "일선": "D", "일반선택": "D", "free_elective": "D",
    "e": "E", "교직": "E", "teaching": "E",
    "f": "F", "논문": "F", "thesis": "F",
    "g": "G", "대학원": "G", "graduate": "G",
    "i": "I", "공통": "I", "common": "I",
    "k": "K", "학사": "K", "bachelor": "K",
    # "전공" alone means both major tracks (전필 + 전선).
    "전공": "B,C", "major": "B,C",
}

# SNU course codes: e.g. `4190.408`, `M1522.000800`, `L0440.000600`, `F21.100`, `053.003`,
# optionally followed by `(001)`, `-001`, or ` 001`.
_COURSE_CODE_SPEC_RE = re.compile(
    r"^([A-Za-z0-9]{2,8}\.[A-Za-z0-9]{2,10})(?:(?:\s*\(\s*(\d{1,3})\s*\)|\s*-\s*(\d{1,3}))|\s+(\d{1,3}))?$"
)
_SECTION_RE = re.compile(r"^\d{1,3}$")
_ATTACH_UUID_RE = re.compile(r"^[A-Za-z0-9\-]{8,80}$")
_SIZE_SUFFIX_RE = re.compile(r"\s*\([0-9.,]+\s*[KMG]?B\)\s*$", re.I)
_PRIMO_RECORD_RE = re.compile(r"(82SNU_INST\d+)")


def _clean_line(text: str) -> str:
    unescaped = re.sub(r"<br\s*/?>", " ", html.unescape(text or ""), flags=re.I)
    collapsed = re.sub(r"[ \t\r\f\v\u00a0]+", " ", unescaped).strip()
    return security.sanitize_urls_in_text(collapsed)


def _clean_multiline(raw: Any) -> str:
    if raw is None:
        return ""
    return security.sanitize_urls_in_text(etl.strip_html(str(raw)))


def _assert_sugang_url(url: str, *, allow_shine: bool = False) -> None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    allowed = {"sugang.snu.ac.kr", "shine.snu.ac.kr"} if allow_shine else {"sugang.snu.ac.kr"}
    if parsed.scheme != "https" or host not in allowed:
        raise security.SecurityPolicyError("허용되지 않은 수강편람 도메인 요청을 차단했어.")


def _sugang_fetch(
    path_or_url: str,
    *,
    form: dict[str, Any] | None = None,
    is_ajax: bool = False,
    timeout: float = 15.0,
) -> bytes:
    url = path_or_url if path_or_url.startswith("https://") else f"{SUGANG_HOST}{path_or_url}"
    _assert_sugang_url(url, allow_shine=False)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
        "Referer": f"{SUGANG_HOST}/sugang/cc/cc100.action",
    }
    data_bytes: bytes | None = None
    method = "GET"
    if form is not None:
        method = "POST"
        data_bytes = urllib.parse.urlencode({k: str(v) for k, v in form.items()}).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
    if is_ajax:
        headers["X-Requested-With"] = "XMLHttpRequest"
        headers["Accept"] = "application/json, text/javascript, */*; q=0.01"

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    opener = security.build_safe_opener(require_https=True, allowed_hosts={"sugang.snu.ac.kr"})
    try:
        with _SUGANG_SLOTS, opener.open(req, timeout=timeout) as resp:
            final_url = resp.geturl() or url
            _assert_sugang_url(final_url, allow_shine=False)
            raw = resp.read(MAX_SUGANG_HTTP_BYTES + 1)
            if len(raw) > MAX_SUGANG_HTTP_BYTES:
                raise RuntimeError("수강편람 서버 응답 크기가 허용 상한(4 MiB)을 초과했어.")
            return raw
    except urllib.error.HTTPError as he:
        raise RuntimeError(f"수강편람 서버가 HTTP {he.code} 응답을 반환했어.") from None
    except urllib.error.URLError as ue:
        reason_s = security.sanitize_error_text(str(getattr(ue, "reason", ue)))
        raise RuntimeError(f"수강편람 서버 연결에 실패했어: {reason_s}") from None


def _parse_finite_json_float(num_s: str) -> float:
    val = float(num_s)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float in JSON: {num_s!r}")
    return val


def _sugang_post_json(path: str, form: dict[str, Any]) -> dict[str, Any]:
    raw = _sugang_fetch(path, form=form, is_ajax=True)
    try:
        parsed = json.loads(
            raw.decode("utf-8", "replace"),
            parse_float=_parse_finite_json_float,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Non-finite JSON constant: {c}")),
        )
    except (json.JSONDecodeError, ValueError):
        raise RuntimeError("수강편람 상세 JSON 응답을 해석하지 못했어.") from None
    if not isinstance(parsed, dict):
        raise RuntimeError("수강편람 서버가 예상치 못한 응답 형식을 반환했어.")
    return parsed


def _normalize_section(section: str, *, allow_empty: bool = False) -> str:
    s = (section or "").strip()
    if not s:
        if allow_empty:
            return ""
        return "001"
    if not _SECTION_RE.fullmatch(s):
        raise security.InputValidationError("분반 번호(`section`)는 `001` 또는 `1` 같은 1~3자리 숫자여야 해.")
    val = int(s)
    if val <= 0:
        raise security.InputValidationError("분반 번호(`section`)는 1 이상이어야 해.")
    return f"{val:03d}"


def _parse_course_spec(raw: str) -> tuple[str, str, bool]:
    """Return `(code_or_query, section_or_empty, is_course_code)`."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return "", "", False
    if len(cleaned) > 200:
        raise security.InputValidationError("강좌 검색어 또는 교과목번호는 200자 이하여야 해.")
    m = _COURSE_CODE_SPEC_RE.fullmatch(cleaned)
    if m:
        code = m.group(1).upper()
        sec_raw = m.group(2) or m.group(3) or m.group(4) or ""
        sec = _normalize_section(sec_raw, allow_empty=True)
        return code, sec, True
    return cleaned, "", False


def _semester_label_from_codes(shtm_fg: str, deta_fg: str) -> str:
    combo = f"{shtm_fg}{deta_fg}".lower()
    key = SEMESTER_ALIASES.get(combo, "")
    return SEMESTER_SPECS[key][2] if key in SEMESTER_SPECS else f"{shtm_fg}{deta_fg}"


def _resolve_year_and_semester(
    year: int | None, semester: str
) -> tuple[int, str, str, str, bool]:
    """
    Resolve `(open_year, shtm_fg, deta_fg, sem_label, explicit_semester)`.
    Queries `/sugang/cc/cc100ajax.action` dynamically when either `year` or `semester` is omitted.
    """
    if year is not None:
        if isinstance(year, bool) or not isinstance(year, int) or not (2015 <= year <= 2100):
            raise security.InputValidationError("학년도(`year`)는 2015~2100 사이의 정수여야 해.")

    sem_raw = (semester or "").strip().lower()
    explicit_sem = bool(sem_raw)
    if explicit_sem:
        sem_key = SEMESTER_ALIASES.get(sem_raw, "")
        if not sem_key:
            raise security.InputValidationError(
                "학기(`semester`)는 `1`(1학기), `summer`(여름학기), `2`(2학기), `winter`(겨울학기) 중 하나여야 해."
            )
    else:
        sem_key = ""

    if year is not None and sem_key:
        shtm_fg, deta_fg, label = SEMESTER_SPECS[sem_key]
        return year, shtm_fg, deta_fg, label, True

    now_kst = clock.now()
    fallback_year = year if year is not None else (now_kst.year if now_kst.month >= 2 else now_kst.year - 1)
    fallback_sem_key = sem_key or ("1" if 1 <= now_kst.month <= 6 else "2")

    try:
        meta = _sugang_post_json("/sugang/cc/cc100ajax.action", {"openSchyy": str(fallback_year)})
        srv_year_s = str(meta.get("currSchyy") or "").strip()
        srv_shtm = str(meta.get("currShtmFg") or "").strip()
        srv_deta = str(meta.get("currDetaShtmFg") or "").strip()
        resolved_year = year if year is not None else (int(srv_year_s) if srv_year_s.isdigit() else fallback_year)
        if sem_key:
            shtm_fg, deta_fg, label = SEMESTER_SPECS[sem_key]
            return resolved_year, shtm_fg, deta_fg, label, True
        combo_key = SEMESTER_ALIASES.get(f"{srv_shtm}{srv_deta}".lower(), "")
        if combo_key:
            shtm_fg, deta_fg, label = SEMESTER_SPECS[combo_key]
            return resolved_year, shtm_fg, deta_fg, label, False
    except Exception:
        pass

    shtm_fg, deta_fg, label = SEMESTER_SPECS[fallback_sem_key]
    return fallback_year, shtm_fg, deta_fg, label, explicit_sem


# ==============================================================================
# 0. Department (개설학과) and 교과구분 filters
# ==============================================================================

_DEPT_NORM_DROP_RE = re.compile(r"[\s·・.\-_/(),]+")
_DEPT_SUFFIXES = ("대학원", "학부", "학과", "대학", "전공", "부", "과")
_DEPT_CODE_RE = re.compile(r"^[A-Za-z0-9]{1,6}$")
_LIVE_DEPT_CACHE: dict[tuple[int, str], list[dict[str, str]]] = {}

# Everyday names that don't match the official name by spelling (normalized key -> department code).
_DEPT_ALIASES: dict[str, str] = {
    "수학": "3341", "수학과": "3341", "수리과학": "3341",
    "화공": "458", "화학공학": "458", "화학공학과": "458",
    "전기전자": "430", "전자공학": "430", "전기공학": "430", "전전": "430",
    "컴퓨터과학": "4190", "컴퓨터공학과": "4190", "cs": "4190",
    "자전": "856A", "자유전공": "856A",
}


def _norm_dept_name(raw: str) -> str:
    return _DEPT_NORM_DROP_RE.sub("", (raw or "").lower())


def _dept_name_variants(name: str) -> set[str]:
    base = _norm_dept_name(name)
    if base.startswith("협동과정"):
        base_wo = base[len("협동과정"):]
    else:
        base_wo = base
    out = {base, base_wo}
    for b in (base, base_wo):
        for suf in _DEPT_SUFFIXES:
            if b.endswith(suf) and len(b) - len(suf) >= 2:
                out.add(b[: -len(suf)])
    return {v for v in out if v}


def _is_subsequence(needle: str, hay: str) -> bool:
    it = iter(hay)
    return all(ch in it for ch in needle)


def _snapshot_department_rows() -> list[dict[str, str]]:
    colleges = {c[0]: c[1] for c in sugang_depts.COLLEGES}
    rows = [
        {"kind": "college", "college_code": cd, "dept_code": "", "name": _clean_line(nm),
         "name_en": en, "college": _clean_line(nm)}
        for cd, nm, en in sugang_depts.COLLEGES
    ]
    rows.extend(
        {"kind": "department", "college_code": up, "dept_code": cd, "name": _clean_line(nm), "name_en": en,
         "college": _clean_line(colleges.get(up, ""))}
        for up, cd, nm, en in sugang_depts.DEPARTMENTS
    )
    return rows


def _live_department_rows(open_year: int, shtm: str) -> list[dict[str, str]]:
    """Ask the site for every college and its departments (one request per college); cached per process."""
    key = (open_year, shtm)
    if key in _LIVE_DEPT_CACHE:
        return _LIVE_DEPT_CACHE[key]
    meta = _sugang_post_json(
        "/sugang/cc/cc100ajax.action", {"srchOpenSchyy": str(open_year), "srchOpenShtm": shtm}
    )
    rows: list[dict[str, str]] = []
    for up in meta.get("UP_DEPT") or []:
        if not isinstance(up, dict):
            continue
        up_cd = str(up.get("deptCd") or "").strip()
        up_nm = _clean_line(str(up.get("deptKorNm") or ""))
        if not up_cd or not _DEPT_CODE_RE.fullmatch(up_cd):
            continue
        rows.append({"kind": "college", "college_code": up_cd, "dept_code": "", "name": up_nm,
                     "name_en": _clean_line(str(up.get("deptEngNm") or "")), "college": up_nm})
        data = _sugang_post_json(
            "/sugang/cc/cc100DeptAjax.action",
            {"openUpDeptCd": up_cd, "srchOpenSchyy": str(open_year), "srchOpenShtm": shtm},
        )
        for d in data.get("DEPT") or []:
            if not isinstance(d, dict):
                continue
            d_cd = str(d.get("deptCd") or "").strip()
            if not d_cd or not _DEPT_CODE_RE.fullmatch(d_cd):
                continue
            rows.append({"kind": "department", "college_code": up_cd, "dept_code": d_cd,
                         "name": _clean_line(str(d.get("deptKorNm") or "")),
                         "name_en": _clean_line(str(d.get("deptEngNm") or "")), "college": up_nm})
    _LIVE_DEPT_CACHE[key] = rows
    return rows


def _match_department_rows(query: str, rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """Best-tier matches: code, exact name (suffix-insensitive), substring, then abbreviation (화생공)."""
    raw = (query or "").strip()
    q = _norm_dept_name(raw)
    if not q:
        return []
    code_hits = [r for r in rows if raw in (r["dept_code"], r["college_code"]) and
                 (r["dept_code"] == raw or (r["kind"] == "college" and r["college_code"] == raw))]
    if code_hits:
        return code_hits
    alias_cd = _DEPT_ALIASES.get(q)
    if alias_cd:
        alias_hits = [r for r in rows if r["dept_code"] == alias_cd]
        if alias_hits:
            return alias_hits
    q_vars = _dept_name_variants(raw)
    tiers: list[list[dict[str, str]]] = [[], [], [], []]
    for r in rows:
        name_n = _norm_dept_name(r["name"])
        en_n = _norm_dept_name(r["name_en"])
        if q_vars & _dept_name_variants(r["name"]) or (en_n and q == en_n):
            tiers[0].append(r)
        elif q in name_n or (len(q) >= 3 and en_n and q in en_n):
            tiers[1].append(r)
        elif len(q) >= 2 and any(v and _is_subsequence(v, name_n) for v in q_vars if len(v) >= 2) \
                and name_n[:1] == q[:1]:
            tiers[2].append(r)
    for tier in tiers:
        if tier:
            return tier
    return []


def _collapse_department_matches(hits: list[dict[str, str]]) -> list[dict[str, str]]:
    # A college plus only its own departments (e.g. "경영" -> 경영대학 + 경영학과) -> the college.
    colleges = [h for h in hits if h["kind"] == "college"]
    if len(colleges) == 1:
        up = colleges[0]["college_code"]
        if all(h["kind"] == "college" or h["college_code"] == up for h in hits):
            return colleges
    seen: set[tuple[str, str]] = set()
    out = []
    for h in hits:
        k = (h["college_code"], h["dept_code"])
        if k not in seen:
            seen.add(k)
            out.append(h)
    return out


def _dept_label(row: dict[str, str]) -> str:
    if row["kind"] == "college":
        return f"{row['name']} (단과대학 전체, 코드 {row['college_code']})"
    return f"{row['name']} ({row['college']}, 코드 {row['dept_code']})"


def resolve_department(
    name: str, *, open_year: int | None = None, shtm: str = ""
) -> dict[str, str]:
    """
    Map a Korean/English department or college name (or code) to the catalog's filter codes.

    Returns `{"kind", "college_code", "dept_code", "name", "college"}`. Raises `InputValidationError`
    listing candidates when the name is ambiguous or unknown. Uses the built-in snapshot first and the
    live site only when the snapshot has no match.
    """
    raw = (name or "").strip()
    if not raw:
        raise security.InputValidationError("학과·단과대학 이름(`dept`)이 비어 있어.")
    if len(raw) > 60:
        raise security.InputValidationError("학과·단과대학 이름(`dept`)은 60자 이하여야 해.")
    hits = _collapse_department_matches(_match_department_rows(raw, _snapshot_department_rows()))
    if not hits and open_year is not None and shtm:
        try:
            live = _live_department_rows(open_year, shtm)
        except Exception:
            live = []
        hits = _collapse_department_matches(_match_department_rows(raw, live))
    if len(hits) == 1:
        h = hits[0]
        return {k: h[k] for k in ("kind", "college_code", "dept_code", "name", "college")}
    if not hits:
        raise security.InputValidationError(
            f"'{raw}'에 맞는 학과·단과대학을 수강편람에서 못 찾았어. 정식 이름(예: 화학생물공학부, 공과대학)으로 다시 해 줘."
        )
    shown = hits[:12]
    more = f" 외 {len(hits) - len(shown)}곳" if len(hits) > len(shown) else ""
    cand = "; ".join(_dept_label(h) for h in shown)
    raise security.InputValidationError(
        f"'{raw}'에 맞는 곳이 여러 개야: {cand}{more}. 이 중 하나의 이름이나 코드로 다시 해 줘."
    )


def _norm_major_name(raw: str) -> str:
    s = _norm_dept_name(raw)
    for pre in ("연합전공", "연계전공", "융합전공", "학생설계전공"):
        if s.startswith(pre) and len(s) > len(pre):
            s = s[len(pre):]
    return s


def _union_major_rows(open_year: int, shtm: str) -> list[dict[str, str]]:
    meta = _sugang_post_json(
        "/sugang/cc/cc100ajax.action", {"srchOpenSchyy": str(open_year), "srchOpenShtm": shtm}
    )
    rows: list[dict[str, str]] = []
    for u in meta.get("UNION_DEPT") or []:
        if not isinstance(u, dict):
            continue
        raw_cd = str(u.get("deptCd") or "").strip()
        up_cd, _, dept_cd = raw_cd.partition("|")
        if not (_DEPT_CODE_RE.fullmatch(up_cd or "") and _DEPT_CODE_RE.fullmatch(dept_cd or "")):
            continue
        rows.append({
            "kind": "union_major",
            "code": raw_cd,
            "college_code": up_cd,
            "dept_code": dept_cd,
            "name": _clean_line(str(u.get("deptKorNm") or "")),
            "name_en": _clean_line(str(u.get("deptEngNm") or "")),
        })
    return rows


def _detail_major_rows(dept_row: dict[str, str], open_year: int, shtm: str) -> list[dict[str, str]]:
    if dept_row.get("kind") != "department":
        return []
    data = _sugang_post_json(
        "/sugang/cc/cc100MjAjax.action",
        {
            "openUpDeptCd": dept_row["college_code"],
            "openDeptCd": dept_row["dept_code"],
            "srchOpenSchyy": str(open_year),
            "srchOpenShtm": shtm,
        },
    )
    rows: list[dict[str, str]] = []
    for m in data.get("MJ") or []:
        if not isinstance(m, dict):
            continue
        cd = str(m.get("deptCd") or "").strip()
        if not cd or not _DEPT_CODE_RE.fullmatch(cd):
            continue
        rows.append({
            "kind": "major",
            "code": cd,
            "name": _clean_line(str(m.get("deptKorNm") or "")),
            "name_en": _clean_line(str(m.get("deptEngNm") or "")),
        })
    return rows


def _pick_major(raw: str, rows: list[dict[str, str]]) -> list[dict[str, str]]:
    q = raw.strip()
    exact_code = [r for r in rows if r["code"].lower() == q.lower()]
    if exact_code:
        return exact_code
    nq = _norm_major_name(q)
    if not nq:
        return []
    exact = [r for r in rows if _norm_major_name(r["name"]) == nq or _norm_dept_name(r["name"]) == _norm_dept_name(q)]
    if exact:
        return exact
    return [
        r for r in rows
        if nq in _norm_major_name(r["name"]) or (r.get("name_en") and nq in _norm_dept_name(r["name_en"]))
    ]


def resolve_major(
    major: str,
    *,
    dept_row: dict[str, str] | None,
    open_year: int,
    shtm: str,
) -> tuple[dict[str, str], dict[str, str]]:
    """
    Map a 세부전공 (major inside a department) or a 연합·연계전공 name/code to search form fields.

    Returns `(major_row, form_fields)`. With a department the department's own majors are tried first;
    연합·연계전공 are tried after that (and alone when no department is given).
    """
    raw = (major or "").strip()
    if not raw:
        raise security.InputValidationError("전공 이름(`major`)이 비어 있어.")
    if len(raw) > 60:
        raise security.InputValidationError("전공 이름(`major`)은 60자 이하여야 해.")
    detail = _detail_major_rows(dept_row, open_year, shtm) if dept_row else []
    hits = _pick_major(raw, detail)
    if not hits:
        hits = _pick_major(raw, _union_major_rows(open_year, shtm))
    if len(hits) == 1:
        h = hits[0]
        if h["kind"] == "major":
            return h, {"srchOpenMjCd": h["code"]}
        return h, {"srchOpenUpDeptCd": h["college_code"], "srchOpenDeptCd": h["dept_code"]}
    if not hits:
        where = f"{dept_row['name']}의 세부전공이나 " if dept_row else ""
        raise security.InputValidationError(
            f"'{raw}'에 맞는 {where}연합·연계전공을 못 찾았어. \ue000sugang_majors\ue001\ue002(`snu sugang majors`)\ue003로 목록을 보고 다시 해 줘."
        )
    cand = "; ".join(f"{h['name']}({h['code']})" for h in hits[:12])
    raise security.InputValidationError(f"'{raw}'에 맞는 전공이 여러 개야: {cand}. 이 중 하나로 다시 해 줘.")


def sugang_majors(
    department: str = "",
    *,
    year: int | None = None,
    semester: str = "",
) -> dict[str, Any]:
    """List the 세부전공 of a department (if given) and every 연합·연계전공 open in the term."""
    open_year, shtm_fg, deta_fg, sem_label, _explicit = _resolve_year_and_semester(year, semester)
    shtm = f"{shtm_fg}{deta_fg}"
    out: dict[str, Any] = {"ok": True, "year": open_year, "semester_label": sem_label}
    if department and isinstance(department, str) and department.strip():
        row = resolve_department(department.strip(), open_year=open_year, shtm=shtm)
        out["department"] = row
        if row["kind"] == "department":
            majors = _detail_major_rows(row, open_year, shtm)
            out["majors"] = [{k: m[k] for k in ("code", "name", "name_en")} for m in majors]
            if not majors:
                out["note"] = "이 학과는 수강편람에 따로 나뉜 세부전공이 없어. 학과 전체로 검색하면 돼."
        else:
            out["note"] = "단과대학을 줬어. 세부전공은 학과(부) 이름으로 물어봐야 나와."
    union = _union_major_rows(open_year, shtm)
    out["union_majors"] = [{k: u[k] for k in ("code", "name", "name_en")} for u in union]
    out["how_to_use"] = "강좌 검색(\ue000sugang_search\ue001)의 `major`에 이름이나 코드를 넣으면 그 전공 강좌만 나와. 세부전공은 `department`도 같이 줘."
    return out


def _parse_classifications(raw: Any) -> list[str]:
    """`'전필,전선'`, `['전공']`, `'major_required'` -> ordered unique 교과구분 codes (`['B', 'C']`)."""
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r"[,\s/]+", raw)
    elif isinstance(raw, (list, tuple)):
        parts = []
        for x in raw:
            if not isinstance(x, str):
                raise security.InputValidationError("교과구분(`classification`)은 문자열이어야 해.")
            parts.extend(re.split(r"[,\s/]+", x))
    else:
        raise security.InputValidationError("교과구분(`classification`)은 문자열이어야 해.")
    picked: list[str] = []
    for p in parts:
        key = p.strip().lower()
        if not key or key in ("all", "전체"):
            continue
        codes = CLASSIFICATION_ALIASES.get(key)
        if not codes:
            allowed = ", ".join(nm for _cd, nm in CLASSIFICATION_CODES)
            raise security.InputValidationError(
                f"교과구분 '{p.strip()[:20]}'은 몰라. {allowed}, 전공(전필+전선) 중에서 골라 줘."
            )
        for c in codes.split(","):
            if c not in picked:
                picked.append(c)
    order = [cd for cd, _nm in CLASSIFICATION_CODES]
    return sorted(picked, key=order.index)


def _classification_form_fields(codes: list[str]) -> dict[str, str]:
    order = [cd for cd, _nm in CLASSIFICATION_CODES]
    return {f"srchOpenSubmattFgCd{order.index(c) + 1}": c for c in codes}


# ==============================================================================
# 1. Course Catalog Search (`snu sugang search`)
# ==============================================================================


class _SugangSearchHTMLParser(HTMLParser):
    """Linear-time `O(n)` parser for `/sugang/cc/cc100InterfaceSrch.action`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.total_count: int | None = None
        self.raw_items: list[dict[str, Any]] = []

        self._in_result_con = 0
        self._in_orange_em = False
        self._orange_buf: list[str] = []

        self._item_depth = 0
        self._cur: dict[str, Any] = {}

        self._in_course_name = 0
        self._name_buf: list[str] = []

        self._in_course_info = False
        self._li_kind = ""  # "txt" | "state" | ""
        self._txt_li_idx = 0
        self._span_depth = 0
        self._span_buf: list[str] = []

        self._in_carts = False
        self._cart_buf: list[str] = []

    def _finish_item(self) -> None:
        if self._cur.get("inputs"):
            self.raw_items.append(self._cur)
        self._cur = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        classes = {tok for tok in (ad.get("class") or "").split() if tok}

        if tag == "div":
            if self._in_result_con > 0:
                self._in_result_con += 1
            elif "search-result-con" in classes:
                self._in_result_con = 1

            if self._item_depth > 0:
                self._item_depth += 1
                if self._in_course_name > 0:
                    self._in_course_name += 1
                elif "course-name" in classes:
                    self._in_course_name = 1
                    self._name_buf = []
            elif "course-info-item" in classes:
                self._item_depth = 1
                self._cur = {
                    "inputs": {},
                    "course_name_raw": "",
                    "txt_rows": [],
                    "flags": [],
                    "carts_raw": "",
                }
                self._flags_set: set[str] = set()
                self._in_course_name = 0
                self._in_course_info = False
                self._li_kind = ""
                self._txt_li_idx = 0
                self._span_depth = 0
                self._in_carts = False
            return

        if self._in_result_con > 0 and tag == "em" and "fc-orange" in classes and self.total_count is None:
            self._in_orange_em = True
            self._orange_buf = []
            return

        if self._item_depth <= 0:
            return

        if tag == "input" and (ad.get("type") or "").lower() == "hidden":
            nm = (ad.get("name") or "").strip()
            if nm:
                self._cur["inputs"][nm] = (ad.get("value") or "").strip()
        elif tag == "ul" and "course-info" in classes:
            self._in_course_info = True
            self._txt_li_idx = 0
        elif tag == "li" and self._in_course_info:
            if "txt" in classes:
                self._li_kind = "txt"
                self._txt_li_idx += 1
                self._cur["txt_rows"].append([])
            elif "state" in classes:
                self._li_kind = "state"
            else:
                self._li_kind = ""
            self._span_depth = 0
        elif tag == "span":
            if "carts" in classes:
                self._in_carts = True
                self._cart_buf = []
            elif self._in_course_info and self._li_kind in ("txt", "state"):
                if self._li_kind == "state" and ad.get("title"):
                    ttl = _clean_line(ad["title"])
                    if ttl and ttl not in self._flags_set:
                        self._flags_set.add(ttl)
                        self._cur["flags"].append(ttl)
                if self._span_depth == 0:
                    self._span_buf = []
                self._span_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "em" and self._in_orange_em:
            self._in_orange_em = False
            num_s = re.sub(r"[^\d]", "", "".join(self._orange_buf))
            if num_s.isdigit():
                self.total_count = int(num_s)
            return

        if tag == "div":
            if self._in_result_con > 0:
                self._in_result_con -= 1
            if self._in_course_name > 0:
                self._in_course_name -= 1
                if self._in_course_name == 0 and self._item_depth > 0:
                    self._cur["course_name_raw"] = _clean_line("".join(self._name_buf))
            if self._item_depth > 0:
                self._item_depth -= 1
                if self._item_depth == 0:
                    self._finish_item()
            return

        if self._item_depth <= 0:
            return

        if tag == "span":
            if self._in_carts:
                self._in_carts = False
                self._cur["carts_raw"] = _clean_line("".join(self._cart_buf))
            elif self._in_course_info and self._span_depth > 0:
                self._span_depth -= 1
                if self._span_depth == 0:
                    txt = _clean_line("".join(self._span_buf))
                    if self._li_kind == "txt" and self._cur["txt_rows"]:
                        if txt or self._txt_li_idx == 1:
                            self._cur["txt_rows"][-1].append(txt)
                    elif txt and self._li_kind == "state" and txt not in self._flags_set:
                        self._flags_set.add(txt)
                        self._cur["flags"].append(txt)
        elif tag == "li" and self._in_course_info:
            self._li_kind = ""
        elif tag == "ul" and self._in_course_info:
            self._in_course_info = False

    def handle_data(self, data: str) -> None:
        if self._in_orange_em:
            self._orange_buf.append(data)
        if self._item_depth <= 0:
            return
        if self._in_course_name > 0:
            self._name_buf.append(data)
        if self._in_carts:
            self._cart_buf.append(data)
        elif self._in_course_info and self._span_depth > 0:
            self._span_buf.append(data)


def _parse_sugang_search_html_with_meta(html_text: str) -> tuple[int, int | None, list[dict[str, Any]]]:
    parser = _SugangSearchHTMLParser()
    parser.feed(html_text)
    parser.close()

    courses: list[dict[str, Any]] = []
    for raw in parser.raw_items:
        inp = raw["inputs"]
        code = _clean_line(inp.get("sbjtCd", ""))
        section = _clean_line(inp.get("ltNo", "")) or "001"
        sub_code = _clean_line(inp.get("sbjtSubhCd", "")) or "000"
        title = _clean_line(inp.get("sbjtNm", ""))
        year_s = _clean_line(inp.get("openSchyy", ""))
        shtm_fg = _clean_line(inp.get("openShtmFg", ""))
        deta_fg = _clean_line(inp.get("openDetaShtmFg", ""))
        if not code:
            continue

        tags = re.findall(r"\[([^\[\]]+)\]", raw.get("course_name_raw") or "")
        degree = tags[0].strip() if len(tags) >= 1 else ""
        classification = tags[1].strip() if len(tags) >= 2 else ""
        if not title:
            title = re.sub(r"^(?:\[[^\[\]]+\]\s*)+", "", raw.get("course_name_raw") or "").strip()

        txt_rows: list[list[str]] = raw.get("txt_rows") or []
        row0 = txt_rows[0] if len(txt_rows) >= 1 else []
        professor = row0[0] if len(row0) >= 1 and not _COURSE_CODE_SPEC_RE.fullmatch(row0[0]) else ""
        department = row0[1] if len(row0) >= 2 and not _COURSE_CODE_SPEC_RE.fullmatch(row0[1]) else ""

        enrolled: int | None = None
        quota: int | None = None
        current_student_quota: int | None = None
        total_enrolled: int | None = None
        credits: int | float = 0
        schedule_parts: list[str] = []

        for row in txt_rows[1:]:
            for seg in row:
                m_eq = re.search(r"수강신청인원/정원(?:\(재학생\))?\s*(\d+)\s*/\s*(\d+)(?:\s*\((\d+)\))?", seg)
                if m_eq:
                    enrolled = int(m_eq.group(1))
                    quota = int(m_eq.group(2))
                    if m_eq.group(3) is not None:
                        current_student_quota = int(m_eq.group(3))
                    continue
                m_tot = re.search(r"총수강인원\s*(\d+)", seg)
                if m_tot:
                    total_enrolled = int(m_tot.group(1))
                    continue
                m_cr = re.search(r"학점\s*(\d+(?:\.\d+)?)", seg)
                if m_cr:
                    cr_f = float(m_cr.group(1))
                    if math.isfinite(cr_f):
                        credits = int(cr_f) if cr_f.is_integer() else cr_f
                    continue
                schedule_parts.append(seg)

        cart_digits = re.sub(r"[^\d]", "", raw.get("carts_raw") or "")
        cart_count = int(cart_digits) if cart_digits.isdigit() else 0
        if enrolled is not None and quota is not None:
            remaining_seats: int | None = max(0, quota - enrolled)
            is_full: bool | None = bool(enrolled >= quota)
            comp_ratio: float | None = round(cart_count / quota, 2) if quota > 0 else None
        else:
            remaining_seats = None
            is_full = None
            comp_ratio = None

        courses.append(
            {
                "year": int(year_s) if year_s.isdigit() else None,
                "semester_code": f"{shtm_fg}{deta_fg}",
                "semester_label": _semester_label_from_codes(shtm_fg, deta_fg),
                "course_code": code,
                "section": section,
                "sub_code": sub_code,
                "title": title,
                "degree": degree,
                "classification": classification,
                "professor": professor,
                "department": department,
                "credits": credits,
                "schedule": " ".join(schedule_parts),
                "enrolled": enrolled,
                "quota": quota,
                "current_student_quota": current_student_quota,
                "remaining_seats": remaining_seats,
                "total_enrolled": total_enrolled,
                "cart_count": cart_count,
                "competition_ratio": comp_ratio,
                "is_full": is_full,
                "flags": raw.get("flags") or [],
            }
        )

    total = parser.total_count if parser.total_count is not None else len(courses)
    return total, parser.total_count, courses


def parse_sugang_search_html(html_text: str) -> tuple[int, list[dict[str, Any]]]:
    total, _, courses = _parse_sugang_search_html_with_meta(html_text)
    return total, courses


_ET_AL_PROF_RE = re.compile(r"(?:^|[\s(\[+,;/·|])외\s*(\d+)\s*(?:명|인)\b")
_SINGLE_LEAD_ROLE_RE = re.compile(r"\(\s*(?:대표교수|lead\s+instructor)\s*\)", re.I)


def _parse_professor_roster(raw_prof: str) -> tuple[set[str], int | None, bool]:
    """Return `(normalized_names, expected_total_or_None, is_abbreviated)`."""
    raw_unesc = html.unescape(raw_prof or "")
    extra_counts = [int(m.group(1)) for m in _ET_AL_PROF_RE.finditer(raw_unesc)]
    has_etal = len(extra_counts) > 0
    extra_sum = sum(extra_counts)

    s = re.sub(r"\([^()]*\)|\[[^\[\]]*\]", " ", raw_unesc)
    s = _ET_AL_PROF_RE.sub(" ", s)
    parts = re.split(r"[/;·|]+|,(?=\s*[가-힣])", s)
    names: set[str] = set()
    for p in parts:
        norm = re.sub(r"\s+", " ", p).strip().lower()
        if norm:
            names.add(norm)

    is_single_lead = len(names) == 1 and (not has_etal) and bool(_SINGLE_LEAD_ROLE_RE.search(raw_unesc))
    is_abbreviated = has_etal or is_single_lead
    expected_total: int | None = None if is_single_lead else (len(names) + extra_sum if names else 0)
    return names, expected_total, is_abbreviated


def _normalize_professor_names(raw_prof: str) -> set[str]:
    """Extract normalized full instructor names (stripping `(대표교수)` / `외 N명` role suffixes)."""
    names, _, _ = _parse_professor_roster(raw_prof)
    return names


def _professors_same_person(prof_a: str, prof_b: str) -> bool:
    """Return True only when two instructor rosters represent the same instructor(s) and compatible counts."""
    names_a, tot_a, abbr_a = _parse_professor_roster(prof_a)
    names_b, tot_b, abbr_b = _parse_professor_roster(prof_b)
    if not names_a or not names_b:
        return False
    if tot_a is not None and tot_b is not None and tot_a != tot_b:
        return False
    if names_a == names_b:
        return True
    if abbr_a and names_a < names_b:
        return True
    if abbr_b and names_b < names_a:
        return True
    return False


def _detail_roster_satisfies_filter(prof_filter: str, row_prof: str, detail_prof: str) -> bool:
    """Verify `detail_prof` actually includes `prof_filter` (even when `detail_prof` is an abbreviated lead roster)."""
    fp = (prof_filter or "").strip()
    if not fp or not detail_prof:
        return True
    filter_names = _normalize_professor_names(fp)
    row_names = _normalize_professor_names(row_prof)
    detail_names = _normalize_professor_names(detail_prof)
    if filter_names and row_names and filter_names <= row_names:
        return bool(detail_names and filter_names <= detail_names)
    return _professor_matches(fp, detail_prof)


def _professor_matches(filter_prof: str, actual_prof: str) -> bool:
    fp = (filter_prof or "").strip().lower()
    if not fp:
        return True
    ap = (actual_prof or "").strip().lower()
    return bool(ap and fp in ap)


def _search_form(
    *,
    open_year: int,
    shtm_fg: str,
    deta_fg: str,
    page: int,
    code_filter: str,
    name_filter: str,
    professor: str,
    course_type_code: str,
    grade_year: int | None,
    available_only: bool,
    extra_form: dict[str, str] | None,
) -> dict[str, Any]:
    form: dict[str, Any] = {
        "workType": "S",
        "pageNo": str(page),
        "srchOpenSchyy": str(open_year),
        "srchOpenShtm": f"{shtm_fg}{deta_fg}",
        "srchSbjtCd": code_filter,
        "srchSbjtNm": name_filter,
        "srchProfNm": professor,
    }
    if course_type_code:
        form["srchOpenSubmattCorsFg"] = course_type_code
    if grade_year is not None:
        form["srchOpenShyr"] = str(grade_year)
    if available_only:
        form["srchIsAplyAvailable"] = "Y"
    if extra_form:
        form.update(extra_form)
    return form


def _execute_sugang_search_once(
    *,
    open_year: int,
    shtm_fg: str,
    deta_fg: str,
    code_filter: str,
    name_filter: str,
    section_filter: str,
    professor: str,
    course_type_code: str,
    grade_year: int | None,
    available_only: bool,
    page: int,
    limit: int,
    include_blank_professor: bool = False,
    extra_form: dict[str, str] | None = None,
    first_page: cf.Future | None = None,
) -> tuple[int, int, bool, list[dict[str, Any]]]:
    """Search one term. `first_page`, when given, is the raw answer for `page` fetched ahead of time."""
    pages_needed = max(1, min(3, (limit + 9) // 10))
    collected: list[dict[str, Any]] = []
    total_reported = 0
    raw_seen = 0
    explicit_zero_confirmed = False

    for offset_idx in range(pages_needed):
        cur_page = page + offset_idx
        if offset_idx == 0 and first_page is not None:
            raw = first_page.result()
        else:
            raw = _sugang_fetch(
                "/sugang/cc/cc100InterfaceSrch.action",
                form=_search_form(
                    open_year=open_year, shtm_fg=shtm_fg, deta_fg=deta_fg, page=cur_page, code_filter=code_filter,
                    name_filter=name_filter, professor=professor, course_type_code=course_type_code,
                    grade_year=grade_year, available_only=available_only, extra_form=extra_form,
                ),
            )
        tot, explicit_tot, batch = _parse_sugang_search_html_with_meta(raw.decode("utf-8", "replace"))
        if offset_idx == 0:
            total_reported = tot
            explicit_zero_confirmed = (explicit_tot == 0 and len(batch) == 0)
        raw_seen += len(batch)
        if not batch:
            break
        for item in batch:
            if section_filter and item["section"] != section_filter:
                continue
            item_prof = str(item.get("professor") or "").strip()
            if professor and not (
                (include_blank_professor and not item_prof) or _professor_matches(professor, item_prof)
            ):
                continue
            if available_only and (item["remaining_seats"] is None or item["remaining_seats"] <= 0):
                continue
            collected.append(item)
            if len(collected) >= limit:
                break
        if len(collected) >= limit or len(batch) < 10 or (cur_page * 10) >= max(total_reported, 10):
            break

    return total_reported, raw_seen, explicit_zero_confirmed, collected[:limit]


def _in_background(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> cf.Future:
    """Start `fn` in a daemon thread and return its future (a result nobody asks for is dropped)."""
    fut: cf.Future = cf.Future()

    def run() -> None:
        if not fut.set_running_or_notify_cancel():
            return
        try:
            fut.set_result(fn(*args, **kwargs))
        except BaseException as exc:  # noqa: BLE001 - handed to whoever reads the result
            fut.set_exception(exc)

    threading.Thread(target=run, daemon=True).start()
    return fut


def sugang_search(
    query: str = "",
    *,
    year: int | None = None,
    semester: str = "",
    professor: str = "",
    course_type: str = "",
    grade_year: int | None = None,
    available_only: bool = False,
    page: int = 1,
    limit: int = 10,
    department: str = "",
    classification: Any = "",
    major: str = "",
    _include_blank_professor: bool = False,
) -> dict[str, Any]:
    """
    Search SNU Course Catalog (`sugang.snu.ac.kr`) with live enrollment, quota, and cart counts.

    `department` filters by the offering department or college (name, abbreviation like `화생공`,
    or code); `classification` by 교과구분 (`교양`, `전필`, `전선`, `전공` = 전필+전선, ...). With
    either filter the keyword `query` may be empty.
    """
    if isinstance(page, bool) or not isinstance(page, int) or not (1 <= page <= 500):
        raise security.InputValidationError("페이지(`page`)는 1~500 사이의 정수여야 해.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 30):
        raise security.InputValidationError("조회 건수(`limit`)는 1~30 사이의 정수여야 해.")

    prof_clean = (professor or "").strip()
    if len(prof_clean) > 100:
        raise security.InputValidationError("교수명(`professor`)은 100자 이하여야 해.")

    ct_raw = (course_type or "").strip().lower()
    if ct_raw not in COURSE_TYPE_CODES:
        raise security.InputValidationError(
            "과정 구분(`course_type`)은 `all`, `undergrad`(학사), `grad`(대학원) 중 하나여야 해."
        )
    ct_code = COURSE_TYPE_CODES[ct_raw]

    if grade_year is not None:
        if isinstance(grade_year, bool) or not isinstance(grade_year, int) or not (1 <= grade_year <= 5):
            raise security.InputValidationError("학년(`grade_year`)은 1~5 사이의 정수여야 해.")

    parsed_q, sec_filter, is_code = _parse_course_spec(query)
    code_filter = parsed_q if is_code else ""
    name_filter = "" if is_code else parsed_q

    class_codes = _parse_classifications(classification)
    dept_raw = (department or "").strip() if isinstance(department, str) else ""
    if department and not isinstance(department, str):
        raise security.InputValidationError("학과·단과대학(`department`)은 문자열이어야 해.")

    open_year, shtm_fg, deta_fg, sem_label, explicit_sem = _resolve_year_and_semester(year, semester)

    dept_row: dict[str, str] | None = None
    extra_form: dict[str, str] = {}
    if dept_raw:
        dept_row = resolve_department(dept_raw, open_year=open_year, shtm=f"{shtm_fg}{deta_fg}")
        extra_form["srchOpenUpDeptCd"] = dept_row["college_code"]
        if dept_row["kind"] == "department":
            extra_form["srchOpenDeptCd"] = dept_row["dept_code"]
    major_row: dict[str, str] | None = None
    if major:
        if not isinstance(major, str):
            raise security.InputValidationError("전공(`major`)은 문자열이어야 해.")
        major_row, major_fields = resolve_major(
            major, dept_row=dept_row, open_year=open_year, shtm=f"{shtm_fg}{deta_fg}"
        )
        if major_row["kind"] == "union_major":
            extra_form.pop("srchOpenUpDeptCd", None)
            extra_form.pop("srchOpenDeptCd", None)
        extra_form.update(major_fields)
    extra_form.update(_classification_form_fields(class_codes))

    common = dict(
        code_filter=code_filter,
        name_filter=name_filter,
        section_filter=sec_filter,
        professor=prof_clean,
        course_type_code=ct_code,
        grade_year=grade_year,
        available_only=bool(available_only),
        page=page,
        limit=limit,
        include_blank_professor=_include_blank_professor,
        extra_form=extra_form,
    )
    # During summer/winter seasonal periods a search that finds nothing falls back to a regular
    # semester (below). The course search can take 15-25 s, so when that fallback is possible the
    # first regular semester is searched at the same time instead of after.
    may_fall_back = (
        not available_only
        and not explicit_sem
        and deta_fg == "U000300002"
        and bool(parsed_q or prof_clean or dept_row or class_codes or major_row)
    )
    candidates: list[tuple[int, str]] = []
    if may_fall_back:
        # In winter the next year's 1학기 catalog is usually already published (December), and that
        # is what a student searching then is planning for, so try it before the 2학기 that just ended.
        if shtm_fg == SEMESTER_SPECS["winter"][0]:
            candidates.append((open_year + 1, SEMESTER_SPECS["1"][0]))
        candidates.append((open_year, shtm_fg))
    early: dict[tuple[int, str], cf.Future] = {}
    if candidates and _LOOK_AHEAD.acquire(blocking=False):
        # The first page of the first regular semester, fetched in a daemon thread at the same time:
        # when the seasonal search finds the course nothing waits for it (not even the CLI on exit),
        # and when it doesn't, that page is reused. One look-ahead at a time per process, so it
        # never takes both request slots from searches that are needed.
        cand_year, cand_shtm = candidates[0]
        form = _search_form(
            open_year=cand_year, shtm_fg=cand_shtm, deta_fg="U000300001", page=page,
            code_filter=code_filter, name_filter=name_filter, professor=prof_clean, course_type_code=ct_code,
            grade_year=grade_year, available_only=bool(available_only), extra_form=extra_form,
        )

        def look_ahead() -> bytes:
            try:
                return _sugang_fetch("/sugang/cc/cc100InterfaceSrch.action", form=form)
            finally:
                _LOOK_AHEAD.release()

        try:
            early[candidates[0]] = _in_background(look_ahead)
        except RuntimeError:  # no thread to spare: give the slot back and search one after the other
            _LOOK_AHEAD.release()
    total, raw_seen, explicit_zero, courses = _execute_sugang_search_once(
        open_year=open_year, shtm_fg=shtm_fg, deta_fg=deta_fg, **common
    )

    auto_fallback_from = ""
    if may_fall_back and not courses and explicit_zero and total == 0 and raw_seen == 0:
        # Fall back ONLY when the seasonal search page explicitly confirmed 0 matching courses
        # (`fc-orange == 0`).
        auto_fallback_from = sem_label
        for cand_year, cand_shtm in candidates:
            res_c = _execute_sugang_search_once(
                open_year=cand_year, shtm_fg=cand_shtm, deta_fg="U000300001",
                first_page=early.get((cand_year, cand_shtm)), **common,
            )
            open_year, shtm_fg, deta_fg = cand_year, cand_shtm, "U000300001"
            total, raw_seen, explicit_zero, courses = res_c
            if courses or total:
                break
        sem_label = _semester_label_from_codes(shtm_fg, deta_fg)

    out: dict[str, Any] = {
        "ok": True,
        "year": open_year,
        "semester_code": f"{shtm_fg}{deta_fg}",
        "semester_label": sem_label,
        "query": (query or "").strip(),
        "professor": prof_clean,
        "available_only": bool(available_only),
        "page": page,
        "total": total,
        "count": len(courses),
        "courses": courses,
        "source_url": f"{SUGANG_HOST}/sugang/cc/cc100.action",
    }
    if dept_row:
        out["department"] = dept_row
    if major_row:
        out["major"] = {k: major_row[k] for k in ("kind", "code", "name")}
    if class_codes:
        names = dict(CLASSIFICATION_CODES)
        out["classification"] = [names[c] for c in class_codes]
    if auto_fallback_from:
        out["auto_fallback_from_seasonal"] = auto_fallback_from
    return out


# ==============================================================================
# 2. Full Course Syllabus & Metadata (`snu sugang syllabus`)
# ==============================================================================


def _resolve_target_course_keys(
    course: str,
    *,
    section: str = "",
    year: int | None = None,
    semester: str = "",
    professor: str = "",
) -> tuple[int, str, str, str, str, str, str, dict[str, Any] | None]:
    """
    Resolve `(open_year, shtm_fg, deta_fg, sem_label, sbjt_cd, lt_no, sub_cd, matched_search_row)`.
    Accepts either a course code (`4190.408`, `4190.408(001)`, `4190.408-001`) or a title keyword.
    """
    raw = (course or "").strip()
    if not raw:
        raise security.InputValidationError("교과목번호(예: `4190.408`) 또는 과목명을 입력해 줘.")

    parsed_q, inline_sec, is_code = _parse_course_spec(raw)
    explicit_sec = _normalize_section(section, allow_empty=True) if (section or "").strip() else inline_sec

    srch = sugang_search(
        parsed_q,
        year=year,
        semester=semester,
        professor=professor,
        limit=20,
        _include_blank_professor=bool((professor or "").strip()),
    )
    open_year = int(srch["year"])
    sem_combo = str(srch["semester_code"])
    shtm_fg, deta_fg = sem_combo[:10], sem_combo[10:20]
    sem_label = str(srch["semester_label"])
    prof_filter = (professor or "").strip()
    rows: list[dict[str, Any]] = [
        r
        for r in srch["courses"]
        if (not str(r.get("professor") or "").strip())
        or _professor_matches(prof_filter, str(r.get("professor") or ""))
    ]

    if is_code:
        target_sec = explicit_sec or "001"
        same_code = [r for r in rows if r["course_code"].upper() == parsed_q.upper()]
        if prof_filter and not explicit_sec:
            confirmed_code = [r for r in same_code if str(r.get("professor") or "").strip()]
            pool_code = confirmed_code if confirmed_code else same_code
        else:
            pool_code = same_code

        exact_rows = [r for r in pool_code if r["section"] == target_sec]
        if exact_rows:
            r0 = exact_rows[0]
            return (
                open_year,
                shtm_fg,
                deta_fg,
                sem_label,
                r0["course_code"],
                r0["section"],
                r0.get("sub_code") or "000",
                r0,
            )
        if not explicit_sec and pool_code:
            r0 = pool_code[0]
            return (
                open_year,
                shtm_fg,
                deta_fg,
                sem_label,
                r0["course_code"],
                r0["section"],
                r0.get("sub_code") or "000",
                r0,
            )
        if (professor or "").strip():
            raise security.InputValidationError(
                f"{open_year}학년도 {sem_label}에서 교수명 '{professor.strip()}' 조건과 일치하는 `{parsed_q}`"
                + (f"({explicit_sec})" if explicit_sec else "")
                + " 강좌를 찾지 못했어."
            )
        return open_year, shtm_fg, deta_fg, sem_label, parsed_q, target_sec, "000", None

    if not rows:
        raise security.InputValidationError(
            f"{open_year}학년도 {sem_label}에서 '{raw}' 조건과 일치하는 강좌를 찾지 못했어."
        )

    candidates = rows
    if explicit_sec:
        sec_filtered = [r for r in candidates if r["section"] == explicit_sec]
        if not sec_filtered:
            avail_secs = ", ".join(f"{r['course_code']}({r['section']})" for r in candidates[:8])
            raise security.InputValidationError(
                f"'{raw}' 검색 결과에 `{explicit_sec}` 분반이 없어(조회된 분반: {avail_secs})."
            )
        candidates = sec_filtered

    exact_title = [r for r in candidates if r["title"].lower() == parsed_q.lower()]
    pool = exact_title if exact_title else candidates

    distinct_codes = {r["course_code"] for r in pool}
    if prof_filter and not explicit_sec and len(distinct_codes) == 1:
        confirmed_pool = [r for r in pool if str(r.get("professor") or "").strip()]
        if confirmed_pool:
            pool = confirmed_pool
            distinct_codes = {r["course_code"] for r in pool}
    if len(pool) > 1 and (len(distinct_codes) > 1 or not explicit_sec):
        opts = ", ".join(
            f"{r['title']} {r['course_code']}({r['section']}, {r['professor'] or '교수미정'})"
            for r in pool[:8]
        )
        if len(distinct_codes) == 1 and not explicit_sec:
            raise security.InputValidationError(
                f"'{raw}' 강좌가 여러 분반으로 열려 있어. 정확한 `교과목번호(분반)` 또는 `section`을 지정해 줘: {opts}"
            )
        raise security.InputValidationError(
            f"'{raw}' 검색어에 해당하는 강좌가 여러 개야. 정확한 교과목번호를 지정해 줘: {opts}"
        )
    chosen = pool[0]

    return (
        open_year,
        shtm_fg,
        deta_fg,
        sem_label,
        chosen["course_code"],
        chosen["section"],
        chosen.get("sub_code") or "000",
        chosen,
    )


def _strip_size_suffix(raw_filename: str) -> tuple[str, str]:
    txt = _clean_line(raw_filename)
    m = _SIZE_SUFFIX_RE.search(txt)
    if not m:
        return txt, ""
    size_lbl = m.group(0).strip().strip("()")
    return txt[: m.start()].strip(), size_lbl


def _extract_syllabus_attachments(raw_list: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_list, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    for row in raw_list:
        if not isinstance(row, dict):
            continue
        for lang_code, locale_param, fn_key, no_key, deta_key in (
            ("ko", "ko_KR", "korFileNm", "korAttachNo", "korAttachDetaNo"),
            ("en", "en_US", "engFileNm", "engAttachNo", "engAttachDetaNo"),
        ):
            att_no = str(row.get(no_key) or "").strip()
            raw_fn = str(row.get(fn_key) or "").strip()
            deta_raw = row.get(deta_key)
            if not att_no or not raw_fn or deta_raw is None:
                continue
            if not _ATTACH_UUID_RE.fullmatch(att_no):
                continue
            try:
                deta_int = int(deta_raw)
            except (TypeError, ValueError):
                continue
            if deta_int < 0 or (att_no, deta_int) in seen:
                continue
            seen.add((att_no, deta_int))
            clean_fn, size_lbl = _strip_size_suffix(raw_fn)
            if not clean_fn:
                continue
            dl_url = (
                f"{SHINE_DOWNLOAD_URL}?"
                + urllib.parse.urlencode(
                    {
                        "cscLocale": locale_param,
                        "attcFileNo": att_no,
                        "attcFileDetaNo": str(deta_int),
                    }
                )
            )
            out.append(
                {
                    "lang": lang_code,
                    "filename": clean_fn,
                    "size_label": size_lbl,
                    "attach_no": att_no,
                    "detail_no": deta_int,
                    "download_url": dl_url,
                }
            )
    return out


def _extract_grading_breakdown(mrks: Any) -> list[dict[str, Any]]:
    if not isinstance(mrks, dict):
        return []
    fields = (
        ("midterm", "중간고사", "mid", "midRemk"),
        ("final", "기말고사", "final", "finalRemk"),
        ("assignment", "과제", "homeWork", "homeWorkRemk"),
        ("attendance", "출석", "attendance", "attendanceRemk"),
        ("quiz", "퀴즈", "quiz", "quizRemk"),
        ("attitude", "수업태도·참여", "attitude", "attitudeRemk"),
        ("other", "기타", "etc", "etcRemk"),
    )
    items: list[dict[str, Any]] = []
    for key, label_kr, val_k, rem_k in fields:
        raw_val = mrks.get(val_k)
        rem_s = _clean_line(str(mrks.get(rem_k) or ""))
        weight: int | float = 0
        if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
            fval = float(raw_val)
            if math.isfinite(fval):
                weight = int(fval) if fval.is_integer() else round(fval, 4)
        elif isinstance(raw_val, str) and re.fullmatch(r"\d+(?:\.\d+)?", raw_val.strip()):
            fval = float(raw_val.strip())
            if math.isfinite(fval):
                weight = int(fval) if fval.is_integer() else round(fval, 4)
        if weight > 0 or rem_s:
            items.append(
                {
                    "component": key,
                    "label": label_kr,
                    "weight_percent": weight,
                    "remark": rem_s,
                }
            )
    return items


def _extract_weekly_plan(raw_weeks: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_weeks, list):
        return []
    weeks: list[dict[str, Any]] = []
    for row in raw_weeks:
        if not isinstance(row, dict):
            continue
        seq = row.get("ltPlanDocWekClsfSeq")
        try:
            wk_num = int(seq)
        except (TypeError, ValueError):
            wk_num = len(weeks) + 1
        topic_kr = _clean_multiline(row.get("wekClsfLtPlanCtnt"))
        topic_en = _clean_multiline(row.get("wekClsfLtPlanEngCtnt"))
        if topic_kr or topic_en:
            weeks.append({"week": wk_num, "topic": topic_kr, "topic_en": topic_en})
    weeks.sort(key=lambda x: x["week"])
    return weeks


def _extract_textbooks(raw_books: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_books, list):
        return []
    books: list[dict[str, Any]] = []
    for row in raw_books:
        if not isinstance(row, dict):
            continue
        title = _clean_line(str(row.get("ltTeachmNm") or ""))
        if not title:
            continue
        lib_url_raw = str(row.get("ltTeachmLibrryUrl") or "").strip()
        lib_url = security.sanitize_url_for_remote(lib_url_raw) if lib_url_raw.startswith("https://") else ""
        m_rec = _PRIMO_RECORD_RE.search(lib_url_raw)
        books.append(
            {
                "role": _clean_line(str(row.get("ltTeachmFgNm") or "교재")),
                "material_type": _clean_line(str(row.get("ltTeachmTypeFgNm") or "")),
                "title": title,
                "author": _clean_line(str(row.get("ltTeachmAuthNm") or "")),
                "publisher": _clean_line(str(row.get("ltTeachmPubcoNm") or "")),
                "year": _clean_line(str(row.get("ltTeachmPublshYy") or "")),
                "isbn": _clean_line(str(row.get("ltTeachmIsbnNo") or "")),
                "in_snu_library": str(row.get("librryPosessYn") or "").upper() == "Y",
                "library_record_id": m_rec.group(1) if m_rec else "",
                "library_url": lib_url,
            }
        )
    return books


def _not_provided(overview: dict[str, Any], grading: list[Any], weekly: list[Any], books: list[Any]) -> list[str]:
    """Parts the syllabus leaves empty (in Korean and English), so a missing section reads as "not
    written" rather than as something the tool failed to show."""
    def any_of(*keys: str) -> bool:
        return any(overview.get(k) for k in keys)

    return [
        label
        for label, present in (
            ("수업 개요", any_of("plan_overview", "plan_overview_en", "summary", "summary_en", "purpose", "purpose_en")),
            ("성적비중", bool(grading)),
            ("생성형 AI 방침", any_of("ai_policy", "ai_policy_en")),
            ("주차별 강의계획", bool(weekly)),
            ("교재·참고문헌", bool(books)),
        )
        if not present
    ]


def sugang_syllabus(
    course: str,
    *,
    section: str = "",
    year: int | None = None,
    semester: str = "",
    professor: str = "",
) -> dict[str, Any]:
    """Fetch complete SNU course metadata, enrollment restrictions, grading, weekly plan, and syllabus attachment links."""
    (
        open_year,
        shtm_fg,
        deta_fg,
        sem_label,
        sbjt_cd,
        lt_no,
        sub_cd,
        search_row,
    ) = _resolve_target_course_keys(
        course,
        section=section,
        year=year,
        semester=semester,
        professor=professor,
    )

    ajax_form = {
        "openSchyy": str(open_year),
        "openShtmFg": shtm_fg,
        "openDetaShtmFg": deta_fg,
        "sbjtCd": sbjt_cd,
        "ltNo": lt_no,
        "sbjtSubhCd": sub_cd,
        "t_lang": "ko",
    }

    j101 = _sugang_post_json("/sugang/cc/cc101ajax.action", ajax_form)
    tab01 = j101.get("LISTTAB01") if isinstance(j101.get("LISTTAB01"), dict) else {}
    if not tab01 or not tab01.get("sbjtCd"):
        raise security.InputValidationError(
            f"{open_year}학년도 {sem_label}에서 `{sbjt_cd}({lt_no})` 강좌 상세 정보를 찾지 못했어."
        )
    prof_req = (professor or "").strip()
    search_prof = _clean_line(str((search_row or {}).get("professor") or ""))
    tab01_prof = _clean_line(str(tab01.get("profNm") or ""))
    if search_prof and tab01_prof and not _professors_same_person(search_prof, tab01_prof):
        err_cls = security.InputValidationError if prof_req else RuntimeError
        raise err_cls(
            f"{open_year}학년도 {sem_label} `{sbjt_cd}({lt_no})` 상세 담당교수('{tab01_prof}')가 "
            f"검색된 교수명('{search_prof}')과 일치하지 않아 병합을 중단했어."
        )
    if prof_req and tab01_prof and not _detail_roster_satisfies_filter(prof_req, search_prof, tab01_prof):
        raise security.InputValidationError(
            f"{open_year}학년도 {sem_label} `{sbjt_cd}({lt_no})` 강좌 담당교수('{tab01_prof}')가 "
            f"지정한 교수명('{prof_req}')과 일치하지 않아."
        )

    j107 = _sugang_post_json("/sugang/cc/cc107ajax.action", ajax_form)
    tab02 = j107.get("LISTTAB02") if isinstance(j107.get("LISTTAB02"), dict) else {}

    j103 = _sugang_post_json("/sugang/cc/cc103ajax.action", ajax_form)
    tab03 = j103.get("LISTTAB03") if isinstance(j103.get("LISTTAB03"), dict) else {}
    tab03_prof = _clean_line(str(tab03.get("profNm") or ""))
    if tab01_prof and tab03_prof and not _professors_same_person(tab01_prof, tab03_prof):
        err_cls = security.InputValidationError if prof_req else RuntimeError
        raise err_cls(
            f"{open_year}학년도 {sem_label} `{sbjt_cd}({lt_no})` 기본 정보 교수('{tab01_prof}')와 "
            f"강의계획서 교수('{tab03_prof}')가 일치하지 않아 병합을 중단했어."
        )
    if search_prof and tab03_prof and not _professors_same_person(search_prof, tab03_prof):
        err_cls = security.InputValidationError if prof_req else RuntimeError
        raise err_cls(
            f"{open_year}학년도 {sem_label} `{sbjt_cd}({lt_no})` 강의계획서 교수('{tab03_prof}')가 "
            f"검색된 교수명('{search_prof}')과 일치하지 않아 병합을 중단했어."
        )

    final_prof = tab01_prof or tab03_prof or search_prof
    if prof_req:
        if (
            not final_prof
            or not _detail_roster_satisfies_filter(prof_req, search_prof, final_prof)
            or (tab03_prof and not _detail_roster_satisfies_filter(prof_req, search_prof, tab03_prof))
        ):
            shown_prof = (
                tab03_prof
                if (tab03_prof and not _detail_roster_satisfies_filter(prof_req, search_prof, tab03_prof))
                else final_prof
            )
            raise security.InputValidationError(
                f"{open_year}학년도 {sem_label} `{sbjt_cd}({lt_no})` 강좌 담당교수('{shown_prof or '미정'}')가 "
                f"지정한 교수명('{prof_req}')과 일치하지 않아."
            )
    plan_list = j103.get("LISTTAB03_LIST_PLAN")
    plan0 = plan_list[0] if isinstance(plan_list, list) and plan_list and isinstance(plan_list[0], dict) else {}
    scor = j101.get("SCOR") if isinstance(j101.get("SCOR"), dict) else {}

    lt_times = [
        _clean_line(str(x))
        for x in (j101.get("ltTime") if isinstance(j101.get("ltTime"), list) else [])
        if str(x).strip()
    ]
    lt_rooms = list(
        dict.fromkeys(
            _clean_line(str(x))
            for x in (j101.get("ltRoom") if isinstance(j101.get("ltRoom"), list) else [])
            if str(x).strip()
        )
    )

    quota_raw = tab01.get("tlsnAplyCapaCnt")
    quota_val = int(quota_raw) if isinstance(quota_raw, int) or str(quota_raw or "").isdigit() else (
        search_row["quota"] if search_row else 0
    )
    tot_enr_raw = scor.get("tlsnRcnt")
    tot_enr_val = int(tot_enr_raw) if isinstance(tot_enr_raw, int) or str(tot_enr_raw or "").isdigit() else (
        search_row["total_enrolled"] if search_row else 0
    )

    emails = [
        _clean_line(str(e))
        for e in (tab03.get("profEmail"), tab03.get("profEmail2"))
        if e and str(e).strip()
    ]
    dedup_emails = list(dict.fromkeys(emails))

    course_info: dict[str, Any] = {
        "year": open_year,
        "semester_code": f"{shtm_fg}{deta_fg}",
        "semester_label": sem_label,
        "course_code": _clean_line(str(tab01.get("sbjtCd") or sbjt_cd)),
        "section": _clean_line(str(tab01.get("ltNo") or lt_no)),
        "sub_code": _clean_line(str(tab01.get("sbjtSubhCd") or sub_cd)),
        "title": _clean_line(str(tab01.get("sbjtNm") or "")),
        "title_en": _clean_line(str(tab01.get("sbjtEngNm") or "")),
        "college": _clean_line(str(tab01.get("univsKorNm") or "")),
        "department": _clean_line(str(tab01.get("departmentKorNm") or tab01.get("deptKorNm") or "")),
        "major": _clean_line(str(tab01.get("majorKorNm") or "")),
        "degree": _clean_line(str(tab01.get("submattCors") or tab01.get("cptnCorsFgNm") or "")),
        "classification": _clean_line(str(tab01.get("submattFgNm") or "")),
        "recommended_year": _clean_line(str(tab01.get("openShyr") or "")),
        "credits": tab01.get("openPnt"),
        "grading_scale": _clean_line(str(tab01.get("mrksGvMthd") or tab03.get("mrksGvMthdFgNm") or "")),
        "evaluation_method": _clean_line(str(tab03.get("mrksRelevalYnNm") or "")),
        "language": _clean_line(str(tab01.get("lsnProgLang") or "")),
        "lesson_type": _clean_line(str(tab01.get("lsnProgType") or "")),
        "professor": final_prof,
        "professor_position": _clean_line(str(tab03.get("wkgdNm") or "")),
        "professor_emails": dedup_emails,
        "schedule": lt_times or ([search_row["schedule"]] if (search_row and search_row.get("schedule")) else []),
        "classrooms": lt_rooms,
        "schedule_room_summary": _clean_line(str(tab01.get("lsnTmtablFormaSmryCtnt") or "")),
        "quota": quota_val,
        "total_enrolled": tot_enr_val,
        "restrictions": _clean_multiline(tab01.get("openLtRemk")),
        "restrictions_en": _clean_multiline(tab01.get("openLtEngRemk")),
    }
    if search_row is not None:
        course_info["enrolled"] = search_row["enrolled"]
        course_info["current_student_quota"] = search_row["current_student_quota"]
        course_info["remaining_seats"] = search_row["remaining_seats"]
        course_info["cart_count"] = search_row["cart_count"]
        course_info["competition_ratio"] = search_row["competition_ratio"]
        course_info["is_full"] = search_row["is_full"]

    overview = {
        "purpose": _clean_multiline(tab03.get("ltPurp")),
        "purpose_en": _clean_multiline(tab03.get("ltEngPurp")),
        "summary": _clean_multiline(tab02.get("sbjtSmryCtnt")),
        "summary_en": _clean_multiline(tab02.get("sbjtSmryEngCtnt")),
        "plan_overview": _clean_multiline(plan0.get("ltPlanCtnt")),
        "plan_overview_en": _clean_multiline(plan0.get("ltPlanEngCtnt")),
        "prerequisite": _clean_multiline(tab03.get("preCptnSbjtNm")),
        "ai_policy": _clean_multiline(tab03.get("genrAiUtlzKorCtnt")),
        "ai_policy_en": _clean_multiline(tab03.get("genrAiUtlzEngCtnt")),
        "attendance_policy": _clean_multiline(plan0.get("attendRegulKorCtnt")),
        "grading_notes": _clean_multiline(tab03.get("mrksApprCtnt")),
    }

    attachments = _extract_syllabus_attachments(j103.get("LISTTAB03_LIST_ATTACH"))
    grading = _extract_grading_breakdown(j103.get("LISTTAB03_LIST_MRKS"))
    weekly = _extract_weekly_plan(j103.get("LISTTAB03_LIST_WEEK_PLAN"))
    books = _extract_textbooks(j103.get("LISTTAB03_LIST_TEACHM_BOOK"))
    not_provided = _not_provided(overview, grading, weekly, books)

    return {
        "ok": True,
        "course": course_info,
        "overview": overview,
        "grading": grading,
        "weekly_plan": weekly,
        "textbooks": books,
        "attachments": attachments,
        "has_attachment": bool(attachments),
        "not_provided": not_provided,
        **(
            {"not_provided_note": "강의계획서에 적혀 있지 않은 항목이야." + (" 첨부 강의계획서 파일에 있을 수 있어." if attachments else "")}
            if not_provided
            else {}
        ),
        "source_url": f"{SUGANG_HOST}/sugang/cc/cc100.action",
    }


# ==============================================================================
# 3. Real-Time Seat, Quota & Cart Dashboard (`snu sugang seats`)
# ==============================================================================


def sugang_seats(
    course: str,
    *,
    section: str = "",
    year: int | None = None,
    semester: str = "",
    professor: str = "",
) -> dict[str, Any]:
    """Check real-time seats, quota, current-student quota, `장바구니` cart count, and enrollment restrictions."""
    raw = (course or "").strip()
    if not raw:
        raise security.InputValidationError("여석을 조회할 교과목번호(예: `4190.408`) 또는 과목명을 입력해 줘.")

    parsed_q, inline_sec, is_code = _parse_course_spec(raw)
    sec_filter = _normalize_section(section, allow_empty=True) if (section or "").strip() else inline_sec

    srch = sugang_search(
        parsed_q,
        year=year,
        semester=semester,
        professor=professor,
        limit=20,
        _include_blank_professor=bool((professor or "").strip()),
    )
    prof_filter = (professor or "").strip()
    rows: list[dict[str, Any]] = [
        r
        for r in srch["courses"]
        if (not str(r.get("professor") or "").strip())
        or _professor_matches(prof_filter, str(r.get("professor") or ""))
    ]
    if is_code:
        rows = [r for r in rows if r["course_code"].upper() == parsed_q.upper()]
    if sec_filter:
        rows = [r for r in rows if r["section"] == sec_filter]
    if prof_filter:
        # Prioritize confirmed non-blank professor matches ahead of blank-professor candidates.
        rows = sorted(rows, key=lambda r: 0 if str(r.get("professor") or "").strip() else 1)

    if not rows:
        raise security.InputValidationError(
            f"{srch['year']}학년도 {srch['semester_label']}에서 '{raw}' 조건에 맞는 개설 분반을 찾지 못했어."
        )

    open_year = int(srch["year"])
    sem_combo = str(srch["semester_code"])
    shtm_fg, deta_fg = sem_combo[:10], sem_combo[10:20]

    sections_out: list[dict[str, Any]] = []
    unverified_blank_rows: list[dict[str, Any]] = []
    checked_rows = rows[:MAX_SEAT_DETAIL_SECTIONS]
    unchecked_rows = rows[MAX_SEAT_DETAIL_SECTIONS:]
    truncated = len(unchecked_rows) > 0
    detail_errors = 0
    for r in checked_rows:
        restrictions: str | None = None
        restrictions_available = False
        classrooms: list[str] = []
        row_prof = _clean_line(str(r.get("professor") or ""))
        effective_prof = row_prof
        skip_section = False
        detail_fetched_ok = False
        try:
            j101 = _sugang_post_json(
                "/sugang/cc/cc101ajax.action",
                {
                    "openSchyy": str(open_year),
                    "openShtmFg": shtm_fg,
                    "openDetaShtmFg": deta_fg,
                    "sbjtCd": r["course_code"],
                    "ltNo": r["section"],
                    "sbjtSubhCd": r.get("sub_code") or "000",
                    "t_lang": "ko",
                },
            )
            tab01 = j101.get("LISTTAB01") if isinstance(j101.get("LISTTAB01"), dict) else {}
            if tab01:
                detail_fetched_ok = True
                detail_prof = _clean_line(str(tab01.get("profNm") or ""))
                detail_conflicts_row = bool(
                    row_prof and detail_prof and not _professors_same_person(row_prof, detail_prof)
                )
                detail_fails_filter = bool(
                    prof_filter
                    and (
                        (not detail_prof and not row_prof)
                        or (detail_prof and not _detail_roster_satisfies_filter(prof_filter, row_prof, detail_prof))
                    )
                )
                if detail_fails_filter:
                    skip_section = True
                elif detail_conflicts_row:
                    detail_errors += 1
                else:
                    if not effective_prof and detail_prof:
                        effective_prof = detail_prof
                    restrictions = _clean_multiline(tab01.get("openLtRemk"))
                    restrictions_available = True
                    classrooms = list(
                        dict.fromkeys(
                            _clean_line(str(x))
                            for x in (j101.get("ltRoom") if isinstance(j101.get("ltRoom"), list) else [])
                            if str(x).strip()
                        )
                    )
            else:
                detail_errors += 1
        except Exception:
            detail_errors += 1

        if skip_section:
            continue
        if prof_filter and not row_prof and not detail_fetched_ok:
            # Never count a blank-professor section as a confirmed match when detail lookup failed.
            unverified_blank_rows.append(r)
            continue

        sections_out.append(
            {
                "course_code": r["course_code"],
                "section": r["section"],
                "title": r["title"],
                "professor": effective_prof,
                "department": r["department"],
                "degree": r["degree"],
                "classification": r["classification"],
                "credits": r["credits"],
                "schedule": r["schedule"],
                "classrooms": classrooms,
                "enrolled": r["enrolled"],
                "quota": r["quota"],
                "current_student_quota": r["current_student_quota"],
                "remaining_seats": r["remaining_seats"],
                "total_enrolled": r["total_enrolled"],
                "cart_count": r["cart_count"],
                "competition_ratio": r["competition_ratio"],
                "is_full": r["is_full"],
                "flags": r["flags"],
                "restrictions": restrictions,
                "restrictions_available": restrictions_available,
            }
        )

    pending_rows = [*unverified_blank_rows, *unchecked_rows]
    if not sections_out and not pending_rows:
        raise security.InputValidationError(
            f"{open_year}학년도 {srch['semester_label']}에서 '{raw}'"
            + (f" (교수명: '{prof_filter}')" if prof_filter else "")
            + " 조건과 일치하는 개설 분반을 찾지 못했어."
        )

    res_out: dict[str, Any] = {
        "ok": True,
        "year": open_year,
        "semester_code": sem_combo,
        "semester_label": srch["semester_label"],
        "query": raw,
        "count": len(sections_out),
        "open_sections_count": sum(
            1
            for s in sections_out
            if s["remaining_seats"] is not None and s["remaining_seats"] > 0
        ),
        "unknown_seats_count": sum(1 for s in sections_out if s["remaining_seats"] is None),
        "partial": bool(detail_errors > 0 or (bool(pending_rows) and not sections_out)),
        "detail_errors_count": detail_errors,
        "truncated": truncated,
        "unchecked_sections_count": len(pending_rows),
        "sections": sections_out,
        "source_url": f"{SUGANG_HOST}/sugang/cc/cc100.action",
    }
    if pending_rows:
        res_out["unchecked_sections"] = [f"{u['course_code']}({u['section']})" for u in pending_rows[:10]]
        if not sections_out:
            res_out["message"] = (
                f"상세 조회 실패 또는 상한({MAX_SEAT_DETAIL_SECTIONS}개 분반)으로 인해 일치 분반을 확정하지 못했고 "
                f"미확인 분반 {len(pending_rows)}개가 남아 있어. `section`을 지정해 개별 분반을 조회해 줘."
            )
    return res_out


# ==============================================================================
# 4. Syllabus Attachment Download (`snu sugang download`, `personal-read`)
# ==============================================================================


def _write_syllabus_bytes_atomic(
    dest: Path, chunks_iter, *, expected_length: int | None = None
) -> int:
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=f".{dest.name}.", suffix=".part")
    tmp_path = Path(tmp_name)
    total = 0
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "wb") as f:
            for chunk in chunks_iter:
                total += len(chunk)
                if total > MAX_SYLLABUS_DOWNLOAD_BYTES:
                    raise ValueError("첨부 강의계획서 파일 크기가 허용 상한(25 MB)을 초과했어.")
                f.write(chunk)
        if total <= 0:
            raise RuntimeError("빈 첨부파일 응답(0 bytes)이라 저장을 중단했어.")
        if expected_length is not None and total != expected_length:
            raise RuntimeError(
                f"첨부 강의계획서 다운로드가 중간에 끊겼어 ({total}/{expected_length} bytes)."
            )
        if (
            dest.exists()
            and not paths._is_link_or_junction(dest)
            and dest.stat().st_size == total
            and dest.read_bytes() == tmp_path.read_bytes()
        ):
            # Preserve existing file `mtime_ns` when bytes are identical so active signed `/files/...` URLs stay valid.
            tmp_path.unlink(missing_ok=True)
            return total
        os.replace(tmp_path, dest)
        return total
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def sugang_download(
    course: str,
    *,
    section: str = "",
    year: int | None = None,
    semester: str = "",
    professor: str = "",
    lang: str = "auto",
    out_path: str = "",
    discord_channel: str = "",
    message: str = "",
    allow_auto_webhook: bool = False,
) -> dict[str, Any]:
    """Download an attached syllabus file from `shine.snu.ac.kr` into `downloads_dir()` (`0600`)."""
    lang_norm = (lang or "auto").strip().lower()
    if lang_norm not in ("auto", "ko", "en"):
        raise security.InputValidationError("언어 선택(`lang`)은 `auto`, `ko`, `en` 중 하나여야 해.")

    syl = sugang_syllabus(
        course,
        section=section,
        year=year,
        semester=semester,
        professor=professor,
    )
    c_info = syl["course"]
    attachments: list[dict[str, Any]] = syl["attachments"]
    if not attachments:
        raise RuntimeError(
            f"`{c_info['course_code']}({c_info['section']}) {c_info['title']}` 강좌에는 별도 첨부된 강의계획서 파일이 없어(웹 강의계획서 본문은 \ue000sugang_syllabus\ue001로 바로 조회 가능)."
        )

    chosen = attachments[0]
    if lang_norm in ("ko", "en"):
        lang_matches = [a for a in attachments if a["lang"] == lang_norm]
        if not lang_matches:
            avail_langs = ", ".join(sorted({str(a.get("lang") or "") for a in attachments if a.get("lang")}))
            raise security.InputValidationError(
                f"요청한 언어(`{lang_norm}`)의 첨부 강의계획서가 없어(제공 언어: {avail_langs or '없음'}, `lang='auto'`로 조회 가능)."
            )
        chosen = lang_matches[0]

    display_name = str(chosen["filename"]).strip()
    dl_url = str(chosen["download_url"]).strip()
    _assert_sugang_url(dl_url, allow_shine=True)

    ext = etl._determine_safe_extension(display_name, "")
    raw_stem = display_name[: -len(Path(display_name).suffix)] if Path(display_name).suffix else display_name
    code_tag = re.sub(r"[^A-Za-z0-9]+", "_", f"{c_info['course_code']}_{c_info['section']}").strip("_")
    sem_slug = (
        SEMESTER_ALIASES.get(str(c_info.get("semester_code") or "").lower())
        or SEMESTER_ALIASES.get(str(c_info.get("semester_label") or "").lower())
        or "term"
    )
    att_hash = hashlib.sha256(
        f"{chosen.get('attach_no', '')}:{chosen.get('detail_no', '')}".encode("utf-8")
    ).hexdigest()[:8]
    safe_stem = library.sanitize_filename(raw_stem, fallback=f"syllabus_{code_tag}")

    if out_path:
        dest = security.validate_cli_attachment_output_path(
            out_path, allowed_exts=paths.SAFE_SERVABLE_DOWNLOAD_EXTS
        )
        if dest.suffix.lower() != ext:
            raise security.InputValidationError(
                f"첨부 강의계획서 확장자('{ext}')와 저장 경로 확장자('{dest.suffix.lower()}')가 일치해야 해."
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        dest = paths.downloads_dir() / f"{safe_stem}_{c_info['year']}_{sem_slug}_{code_tag}_{att_hash}{ext}"

    req = urllib.request.Request(
        dl_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Referer": f"{SUGANG_HOST}/sugang/cc/cc100.action",
        },
    )
    opener = security.build_safe_opener(require_https=True, allowed_hosts={"shine.snu.ac.kr"})
    try:
        with opener.open(req, timeout=30) as resp:
            final_url = resp.geturl() or dl_url
            _assert_sugang_url(final_url, allow_shine=True)
            status_code = getattr(resp, "status", None) or getattr(resp, "code", 200)
            if status_code == 206:
                raise RuntimeError("부분 응답(HTTP 206)은 전체 파일로 저장할 수 없어.")
            cl_hdr = resp.headers.get("Content-Length")
            declared_len: int | None = None
            if cl_hdr is not None:
                cl_s = cl_hdr.strip()
                if not (cl_s.isascii() and cl_s.isdigit()):
                    raise RuntimeError(f"유효하지 않은 Content-Length 헤더야: {cl_s!r}")
                declared_len = int(cl_s)
                if declared_len <= 0:
                    raise RuntimeError("원격 첨부파일 크기가 0 바이트야.")
                if declared_len > MAX_SYLLABUS_DOWNLOAD_BYTES:
                    raise ValueError("첨부 강의계획서 크기가 25 MB 상한을 초과해 다운로드를 중단했어.")

            resp_ctype = (resp.headers.get("Content-Type") or "").lower()
            first_chunk = resp.read(8192)
            head_lower = first_chunk[:512].lstrip().lower()
            if "text/html" in resp_ctype or head_lower.startswith((b"<!doctype html", b"<html")):
                raise RuntimeError("첨부파일 대신 HTML 안내 페이지가 반환되어 저장을 중단했어.")

            expected_body_len = declared_len
            if ext == ".pdf":
                pdf_pos = first_chunk.find(b"%PDF-")
                if pdf_pos == -1:
                    raise RuntimeError("내려받은 강의계획서가 유효한 PDF 문서 형식(`%PDF-`)이 아니야.")
                first_slice = first_chunk[pdf_pos:]
                if expected_body_len is not None and expected_body_len >= pdf_pos:
                    expected_body_len -= pdf_pos
            else:
                first_slice = first_chunk
                etl._validate_attachment_magic_bytes(ext, first_slice)

            def _chunks():
                yield first_slice
                while True:
                    buf = resp.read(65536)
                    if not buf:
                        break
                    yield buf

            written_bytes = _write_syllabus_bytes_atomic(dest, _chunks(), expected_length=expected_body_len)
    except urllib.error.HTTPError as he:
        raise RuntimeError(f"강의계획서 첨부파일 서버가 HTTP {he.code} 응답을 반환했어.") from None
    except urllib.error.URLError as ue:
        reason_s = security.sanitize_error_text(str(getattr(ue, "reason", ue)))
        raise RuntimeError(f"강의계획서 첨부파일 서버 연결에 실패했어: {reason_s}") from None

    size_mb = round(written_bytes / (1024 * 1024), 3)
    out: dict[str, Any] = {
        "ok": True,
        "course_code": c_info["course_code"],
        "section": c_info["section"],
        "course_title": c_info["title"],
        "year": c_info["year"],
        "semester_label": c_info["semester_label"],
        "title": display_name,
        "lang": chosen["lang"],
        "extension": ext,
        "is_pdf": ext == ".pdf",
        "filename": dest.name,
        "file_path": str(dest),
        "size_bytes": written_bytes,
        "size_mb": size_mb,
        "source_url": dl_url,
    }
    if ext == ".pdf":
        pdf_meta = pdf.get_pdf_info(dest)
        out["pdf_path"] = str(dest)
        out["pdf_filename"] = dest.name
        out["pages"] = pdf_meta.get("pages")

    if library._should_deliver_discord(discord_channel, allow_auto_webhook=allow_auto_webhook):
        pages_note = f"{out.get('pages') or '?'}쪽, " if ext == ".pdf" else ""
        msg = message or (
            f"📎 **[{c_info['course_code']}({c_info['section']}) {c_info['title']}] {display_name}** "
            f"({pages_note}{size_mb} MB)"
        )
        out["discord_delivery"] = delivery.send_to_discord_if_requested(
            channel_id=discord_channel, message=msg, files=[dest]
        )

    return out
