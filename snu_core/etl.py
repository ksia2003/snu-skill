"""
Seoul National University New eTL (`etl.snu.ac.kr` & `myetl.snu.ac.kr`) Engine (`snu_core.etl`).

Architecture & Security Boundaries:
- Zero third-party Python dependencies (Python >= 3.10 stdlib only).
- Public portal queries (`etl_public`: New eTL system announcements, SNUON open courses, e-Class)
  require zero authentication (`access_tier="public"`).
- Personal LMS queries (`etl_courses`, `etl_upcoming`, `etl_assignments`, `etl_notices`,
  `etl_materials`, `etl_download`) support TWO standard authentication methods seamlessly:
  1) Personal Canvas Access Token (`SNU_ETL_TOKEN` env var or `0600` `etl_auth.json` outside repo),
  2) Shared SNU PassNi SSO browser session cookies (`browser_state.json`) with automatic headless
     SSO refresh and Canvas `while(1);` JSON prefix stripping.
- All HTTP(S) connections use DNS-pinned `security.build_safe_opener()` with cross-origin credential
  stripping, strict `https://myetl.snu.ac.kr` Link-pagination validation, Canvas `verifier` token
  redaction, and `downloads_dir()` (`0600`) file sandboxing.
"""

from __future__ import annotations

import datetime as dt
import html as html_lib
import http.cookiejar
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import auth, clock, library, paths, security, sso
from .adapters import delivery, pdf

KST = clock.KST

ETL_PORTAL_HOST = auth.ETL_PORTAL_HOST  # https://etl.snu.ac.kr
MYETL_HOST = auth.MYETL_HOST            # https://myetl.snu.ac.kr

CATALOG_IDS = {
    "main": "61c539ec12db1521b9401b12",
    "snuon": "626f6c4f87f21a3b476d7419",
    "eclass": "630871871954c05b9a4584eb",
}
SYSTEM_NOTICE_BOARD_ID = 4

MAX_ETL_DOWNLOAD_BYTES = 80 * 1024 * 1024  # 80 MB cap
MAX_PAGINATED_PAGES = 6
MAX_UPCOMING_COURSES = 25
MAX_NOTICE_COURSES = 25

_MIME_TO_SAFE_EXT = {
    "application/pdf": ".pdf",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "application/zip": ".zip",
    "application/x-zip-compressed": ".zip",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "text/csv": ".csv",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/vnd.ms-powerpoint": ".ppt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.ms-excel": ".xls",
    "application/x-hwp": ".hwp",
    "application/haansofthwp": ".hwp",
    "application/vnd.hancom.hwp": ".hwp",
    "application/vnd.hancom.hwpx": ".hwpx",
}
_FORBIDDEN_DOWNLOAD_EXTS = {
    ".html",
    ".htm",
    ".xhtml",
    ".svg",
    ".xml",
    ".js",
    ".mjs",
    ".cjs",
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".scr",
    ".com",
    ".sh",
    ".dll",
    ".so",
    ".dylib",
}
_SAFE_OPENER = security.build_safe_opener(require_https=True)
_ASCII_ID_RE = re.compile(r"^[1-9][0-9]{0,17}$")


_PERMISSION_401_RE = re.compile(r'"status"\s*:\s*"unauthorized"|not authorized to perform', re.I)


def _is_canvas_permission_401(code: int, body: str) -> bool:
    """Canvas's 401 for "you may not do/see this" (not a lost login)."""
    return code == 401 and bool(_PERMISSION_401_RE.search(body or ""))


class _CanvasForbiddenError(PermissionError):
    """Raised when an authenticated student lacks permission for a disabled course tab/item."""


_BLOCK_CLOSE_TAGS = frozenset(
    {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "section"}
)
_CLOSE_SCRIPT_START_RE = re.compile(r"</script(?=[>\s/])", re.I)
_CLOSE_STYLE_START_RE = re.compile(r"</style(?=[>\s/])", re.I)


def _linear_strip_html_tags(s: str) -> str:
    """Strictly `O(n)` single-pass HTML tag & script/style stripper (zero backtracking on malformed HTML)."""
    n = len(s)
    out: list[str] = []
    pos = 0
    gt_cursor = 0
    no_close_script = False
    no_close_style = False

    while pos < n:
        lt = s.find("<", pos)
        if lt == -1:
            out.append(s[pos:])
            break
        if lt > pos:
            out.append(s[pos:lt])
        if lt + 1 >= n:
            out.append("<")
            break

        nxt = s[lt + 1]
        if not (nxt.isascii() and (nxt.isalpha() or nxt in ("/", "!", "?"))):
            out.append("<")
            pos = lt + 1
            continue

        if gt_cursor <= lt:
            gt_cursor = s.find(">", lt + 1)
        if gt_cursor == -1:
            out.append(s[lt:])
            break

        tag_end = gt_cursor
        is_close = nxt == "/"
        name_start = lt + 2 if is_close else lt + 1
        name_end = name_start
        while name_end < tag_end and s[name_end].isascii() and (
            s[name_end].isalnum() or s[name_end] in ("-", ":", "_")
        ):
            name_end += 1
        has_tag_boundary = name_end == tag_end or s[name_end].isspace() or s[name_end] == "/"
        tag_name = s[name_start:name_end].lower() if has_tag_boundary else ""

        # In HTML5, `<script>` and `<style>` are raw-text elements (never self-closing via trailing `/`,
        # e.g. `<style data-path=/assets/>...</style>`).
        if not is_close and tag_name == "script" and not no_close_script:
            m_sc = _CLOSE_SCRIPT_START_RE.search(s, tag_end + 1)
            end_gt = s.find(">", m_sc.end()) if m_sc is not None else -1
            if end_gt != -1:
                out.append(" ")
                pos = end_gt + 1
                continue
            no_close_script = True
        elif not is_close and tag_name == "style" and not no_close_style:
            m_st = _CLOSE_STYLE_START_RE.search(s, tag_end + 1)
            end_gt = s.find(">", m_st.end()) if m_st is not None else -1
            if end_gt != -1:
                out.append(" ")
                pos = end_gt + 1
                continue
            no_close_style = True

        if tag_name == "br" and not is_close:
            out.append("\n")
        elif is_close and tag_name in _BLOCK_CLOSE_TAGS:
            out.append("\n")
        elif not is_close and tag_name == "li":
            out.append("- ")
        else:
            out.append(" ")
        pos = tag_end + 1

    return "".join(out)


def strip_html(raw: Any, *, max_chars: int = 2500) -> str:
    """Convert Canvas / eTL / SNU HTML content into clean plain text in strictly `O(n)` time."""
    if not raw:
        return ""
    s = _linear_strip_html_tags(str(raw))
    s = html_lib.unescape(s)
    lines = [re.sub(r"[ \t\f\v]+", " ", ln).strip() for ln in s.splitlines()]
    compact: list[str] = []
    for ln in lines:
        if ln:
            compact.append(ln)
        elif compact and compact[-1] != "":
            compact.append("")
    out = security.sanitize_urls_in_text("\n".join(compact).strip())
    if max_chars > 0 and len(out) > max_chars:
        return out[:max_chars].rstrip() + "..."
    return out


def parse_iso_datetime(raw: Any) -> dt.datetime | None:
    """Parse ISO-8601 datetime strings cleanly across Python 3.10+ (including trailing 'Z')."""
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(KST)


def format_kst(raw: Any, *, date_only: bool = False) -> str:
    parsed = parse_iso_datetime(raw)
    if parsed is None:
        return str(raw or "").strip()
    return parsed.strftime("%Y-%m-%d" if date_only else "%Y-%m-%d %H:%M")


def _extract_embedded_canvas_files(html_text: Any) -> list[dict[str, Any]]:
    """Extract `/courses/<cid>/files/<fid>` references from HTML without exposing `?verifier=` tokens."""
    if not html_text or not isinstance(html_text, str):
        return []
    found: list[dict[str, Any]] = []
    seen: set[int] = set()
    for m in re.finditer(
        r'<a\b[^>]*href=["\']([^"\']*/files/(\d+)[^"\']*)["\'][^>]*>(.*?)</a>',
        html_text,
        flags=re.I | re.S,
    ):
        fid = int(m.group(2))
        if fid in seen:
            continue
        seen.add(fid)
        label = security.sanitize_urls_in_text(strip_html(m.group(3), max_chars=160)) or f"file_{fid}"
        found.append(
            {
                "file_id": fid,
                "filename": label,
                "url": f"{MYETL_HOST}/files/{fid}",
            }
        )
    return found


# ---------------------------------------------------------------------------
# 1. Public New eTL Portal (`https://etl.snu.ac.kr`, `access_tier="public"`)
# ---------------------------------------------------------------------------
def _open_etl_portal_session() -> tuple[urllib.request.OpenerDirector, dict[str, str]]:
    jar = http.cookiejar.CookieJar(policy=auth.StrictHostCookiePolicy())
    opener = security.build_safe_opener(urllib.request.HTTPCookieProcessor(jar))
    req = urllib.request.Request(
        f"{ETL_PORTAL_HOST}/",
        headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0"},
    )
    with opener.open(req, timeout=12) as resp:
        final_host = (urllib.parse.urlparse(resp.geturl()).hostname or "").lower()
        if final_host != "etl.snu.ac.kr":
            raise RuntimeError("서울대 eTL 공개 포털 연결 주소를 검증하지 못했어.")
        html = resp.read(500_000).decode("utf-8", "replace")
    m_csrf = re.search(
        r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']', html, re.I
    )
    hdrs = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "application/json",
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"{ETL_PORTAL_HOST}/",
    }
    if m_csrf:
        hdrs["X-CSRF-TOKEN"] = m_csrf.group(1)
    return opener, hdrs


def etl_public(
    *,
    category: str = "notices",
    query: str = "",
    post_id: int = 0,
    limit: int = 10,
) -> dict[str, Any]:
    """Query public New eTL announcements, SNUON open lectures, or e-Class catalog without login."""
    cat = (category or "notices").strip().lower()
    if cat not in ("notices", "snuon", "eclass", "all-open"):
        raise security.InputValidationError(
            "category는 'notices', 'snuon', 'eclass', 'all-open' 중 하나여야 해."
        )
    clamped_limit = max(1, min(int(limit), 30))
    kw = (query or "").strip()
    opener, hdrs = _open_etl_portal_session()

    if cat == "notices":
        cid = CATALOG_IDS["main"]
        base_board = f"{ETL_PORTAL_HOST}/api/v1/catalogs/{cid}/boards_v2/boards/{SYSTEM_NOTICE_BOARD_ID}/posts"
        if int(post_id) > 0:
            pid = int(post_id)
            req = urllib.request.Request(f"{base_board}/{pid}", headers=hdrs)
            with opener.open(req, timeout=12) as resp:
                detail = json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
            if not isinstance(detail, dict) or not detail.get("id"):
                raise RuntimeError(f"eTL 공개 공지사항(ID: {pid})을 찾지 못했어.")
            atts = [
                {
                    "name": str(a.get("name") or a.get("filename") or ""),
                    "size": int(a.get("size") or 0),
                }
                for a in (detail.get("attachments") or [])
                if isinstance(a, dict)
            ]
            return {
                "ok": True,
                "category": "notices",
                "post": {
                    "id": detail.get("id"),
                    "title": str(detail.get("title") or "").strip(),
                    "category_name": ((detail.get("category") or {}).get("name") if isinstance(detail.get("category"), dict) else ""),
                    "author": str(detail.get("user_name") or "eTL"),
                    "created_at": format_kst(detail.get("created_at")),
                    "updated_at": format_kst(detail.get("post_updated_at") or detail.get("updated_at")),
                    "view_count": int(detail.get("view_count") or 0),
                    "content_text": strip_html(detail.get("content"), max_chars=8000),
                    "attachments": atts,
                    "url": f"{ETL_PORTAL_HOST}/catalogs/{cid}/boards_v2/{SYSTEM_NOTICE_BOARD_ID}/posts/{detail.get('id')}",
                },
            }

        fetch_size = 30 if kw else clamped_limit
        req = urllib.request.Request(f"{base_board}?page=1&page_size={fetch_size}", headers=hdrs)
        with opener.open(req, timeout=12) as resp:
            payload = json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise RuntimeError("eTL 공개 공지사항 목록 응답 형식이 올바르지 않아.")
        raw_items = payload["items"]
        items_out: list[dict[str, Any]] = []
        for it in raw_items or []:
            if not isinstance(it, dict):
                continue
            title = str(it.get("title") or "").strip()
            if kw and kw.lower() not in title.lower():
                continue
            pid_val = it.get("id")
            items_out.append(
                {
                    "id": pid_val,
                    "title": title,
                    "category_name": ((it.get("category") or {}).get("name") if isinstance(it.get("category"), dict) else ""),
                    "is_notice": bool(it.get("is_notice")),
                    "created_at": format_kst(it.get("created_at"), date_only=True),
                    "view_count": int(it.get("view_count") or 0),
                    "attachment_count": int(it.get("attachment_count") or 0),
                    "url": f"{ETL_PORTAL_HOST}/catalogs/{cid}/boards_v2/{SYSTEM_NOTICE_BOARD_ID}/posts/{pid_val}",
                }
            )
            if len(items_out) >= clamped_limit:
                break
        return {
            "ok": True,
            "category": "notices",
            "query": kw,
            "count": len(items_out),
            "items": items_out,
        }

    params: dict[str, Any] = {
        "page_index": 1,
        "page_size": clamped_limit,
        "published": "true",
        "only_applicable": "true",
    }
    if cat in ("snuon", "eclass"):
        params["catalog[catalog_id]"] = CATALOG_IDS[cat]
    if kw:
        params["search_term"] = kw
    qs = urllib.parse.urlencode(params)
    req = urllib.request.Request(f"{ETL_PORTAL_HOST}/api/v1/courses?{qs}", headers=hdrs)
    with opener.open(req, timeout=15) as resp:
        total_hdr = resp.headers.get("X-Total-Count")
        raw_courses = json.loads(resp.read(3_000_000).decode("utf-8", "replace"))
    if not isinstance(raw_courses, list):
        raise RuntimeError("eTL 공개 강좌 검색 응답 형식이 올바르지 않아.")

    courses_out: list[dict[str, Any]] = []
    for c in raw_courses:
        if not isinstance(c, dict):
            continue
        cid_str = str(c.get("course_id") or "")
        cat_obj = c.get("catalog") if isinstance(c.get("catalog"), dict) else {}
        courses_out.append(
            {
                "course_id": cid_str,
                "canvas_course_id": c.get("canvas_course_id"),
                "title": str(c.get("title") or "").strip(),
                "professors": str(c.get("professors_summary") or "").strip(),
                "catalog": str(cat_obj.get("title") or ""),
                "haksu_code": str(c.get("haksu_code") or c.get("code") or "").strip(),
                "credits": c.get("credits"),
                "status": str(c.get("status") or ""),
                "start_at": format_kst(c.get("start_at"), date_only=True),
                "end_at": format_kst(c.get("end_at"), date_only=True),
                "summary": strip_html(c.get("description"), max_chars=300),
                "url": f"{ETL_PORTAL_HOST}/courses/{cid_str}" if cid_str else ETL_PORTAL_HOST,
            }
        )

    total_count = int(total_hdr) if (total_hdr and str(total_hdr).isdigit()) else len(courses_out)
    return {
        "ok": True,
        "category": cat,
        "query": kw,
        "total": total_count,
        "count": len(courses_out),
        "items": courses_out,
    }


# ---------------------------------------------------------------------------
# 2. Authenticated `myetl.snu.ac.kr` Canvas LMS + LearningX Transport
# ---------------------------------------------------------------------------
def _assert_myetl_https_url(url: str) -> str:
    clean = security.validate_external_url(url)
    parsed = urllib.parse.urlparse(clean)
    if (
        parsed.scheme.lower() != "https"
        or (parsed.hostname or "").lower() != "myetl.snu.ac.kr"
        or parsed.port not in (None, 443)
    ):
        raise security.SecurityPolicyError("eTL 인증 요청은 공식 https://myetl.snu.ac.kr 주소로만 전송할 수 있어.")
    return clean


def _parse_next_link_header(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="next"' in part or "rel=next" in part:
            m = re.search(r"<([^>]+)>", part)
            if m:
                cand = m.group(1).strip()
                _assert_myetl_https_url(cand)
                return cand
    return None


def _is_canvas_token_auth_failure(code: int, body_text: str) -> bool:
    if code == 401:
        return True
    low = (body_text or "").lower()
    return any(
        phrase in low
        for phrase in ("invalid access token", "unauthenticated", "access token is expired", "revoked")
    )


def _myetl_request_raw(url_or_path: str, *, allow_refresh: bool = True) -> tuple[Any, str | None]:
    full_url = (
        url_or_path
        if url_or_path.startswith("https://")
        else f"{MYETL_HOST}/{url_or_path.lstrip('/')}"
    )
    _assert_myetl_https_url(full_url)

    tok, tok_src = auth.get_configured_etl_token()
    bound = sso.current()
    bound.hold_value("etl_credential", auth.etl_credential_id(tok))  # one token (or the SSO) per action
    base_headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "application/json",
    }

    if tok:
        req = urllib.request.Request(
            full_url,
            headers={**base_headers, "Authorization": f"Bearer {tok}"},
        )
        try:
            with _SAFE_OPENER.open(req, timeout=18) as resp:
                _assert_myetl_https_url(resp.geturl())
                raw_txt = resp.read(5_000_000).decode("utf-8", "replace")
                next_u = _parse_next_link_header(resp.headers.get("Link"))
                return auth.parse_canvas_json(raw_txt), next_u
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_body = e.read(65536).decode("utf-8", "replace")
            except Exception:
                pass
            if _is_canvas_permission_401(e.code, err_body):
                raise _CanvasForbiddenError("해당 과목 메뉴 또는 자료에 대한 접근 권한이 제한되어 있어.") from e
            if _is_canvas_token_auth_failure(e.code, err_body):
                hint = "`SNU_ETL_TOKEN` 환경변수를" if tok_src == "env" else "`snu auth etl-token`으로 저장된 토큰을"
                raise auth.AuthRequiredError(
                    f"eTL(Canvas) 액세스 토큰 인증에 실패했어. {hint} 다시 발급해 갱신해 줘."
                ) from e
            if e.code == 403:
                raise _CanvasForbiddenError("해당 과목 메뉴 또는 자료에 대한 접근 권한이 제한되어 있어.") from e
            raise

    # Cookie-based SNU SSO session mode: every request of the action, the retry after a renewal
    # too, goes out only under the action's login (even when that is "no SSO login").
    opened_from = bound.hold()
    for attempt in range(2):
        opener, _fp = auth.etl_cookie_opener(opened_from)
        req = urllib.request.Request(
            full_url,
            headers={**base_headers, "X-Requested-With": "XMLHttpRequest"},
        )
        need_refresh = False
        try:
            with opener.open(req, timeout=18) as resp:
                final_parsed = urllib.parse.urlparse(resp.geturl())
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if (
                    final_parsed.scheme.lower() != "https"
                    or (final_parsed.hostname or "").lower() != "myetl.snu.ac.kr"
                    or (final_parsed.path or "").startswith("/login")
                    or "html" in ctype
                ):
                    need_refresh = True
                else:
                    raw_txt = resp.read(5_000_000).decode("utf-8", "replace")
                    next_u = _parse_next_link_header(resp.headers.get("Link"))
                    return auth.parse_canvas_json(raw_txt), next_u
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_body = e.read(65536).decode("utf-8", "replace")
            except Exception:
                pass
            if _is_canvas_permission_401(e.code, err_body):
                # Canvas answers 401 "unauthorized" for a page the user may not open; the login is fine.
                raise _CanvasForbiddenError("해당 과목 메뉴 또는 자료에 대한 접근 권한이 제한되어 있어.") from e
            if e.code == 401 or "unauthenticated" in err_body.lower():
                need_refresh = True
            elif e.code == 403:
                if auth.verify_etl_cookie_opener(opener) is not None:
                    raise _CanvasForbiddenError("해당 과목 메뉴 또는 자료에 대한 접근 권한이 제한되어 있어.") from e
                need_refresh = True
            else:
                raise

        if need_refresh:
            if attempt == 0 and allow_refresh:
                auth.refresh_etl_session(opened_from=opened_from)
                continue
            sso.lost("eTL", "새로 들어가도 eTL이 세션을 받아 주지 않았어")

    sso.lost("eTL", "eTL 세션을 확인하지 못했어")


def _extract_canvas_error_detail(payload: Any) -> str:
    if isinstance(payload, dict):
        errs = payload.get("errors")
        if isinstance(errs, list) and errs:
            first = errs[0]
            if isinstance(first, dict) and first.get("message"):
                return str(first["message"])
            return str(first)
        if isinstance(errs, dict):
            return json.dumps(errs, ensure_ascii=False)[:200]
        for k in ("message", "error", "status"):
            if isinstance(payload.get(k), str) and payload[k].strip():
                return payload[k].strip()
    return f"예상치 못한 응답 형식({type(payload).__name__})"


def _myetl_get_json(path_and_query: str) -> Any:
    data, _ = _myetl_request_raw(path_and_query)
    return data


def _myetl_paginated_list_with_meta(
    path_and_query: str, *, max_items: int = 100, strict: bool = False
) -> tuple[list[dict[str, Any]], bool]:
    items: list[dict[str, Any]] = []
    next_target: str | None = path_and_query
    pages = 0
    hit_item_cap = False
    while next_target and pages < MAX_PAGINATED_PAGES and len(items) < max_items:
        pages += 1
        batch, next_target = _myetl_request_raw(next_target)
        if not isinstance(batch, list):
            raise RuntimeError(f"eTL 목록 조회 응답 오류: {_extract_canvas_error_detail(batch)}")
        for idx, entry in enumerate(batch):
            if strict and not isinstance(entry, dict):
                raise RuntimeError("eTL 목록에 알아볼 수 없는 항목이 있어.")
            if isinstance(entry, dict):
                items.append(entry)
                if len(items) >= max_items:
                    if idx + 1 < len(batch) or next_target is not None:
                        hit_item_cap = True
                    break
    truncated = hit_item_cap or (next_target is not None)
    return items, truncated


def _myetl_paginated_list(path_and_query: str, *, max_items: int = 100) -> list[dict[str, Any]]:
    items, _ = _myetl_paginated_list_with_meta(path_and_query, max_items=max_items)
    return items


# ---------------------------------------------------------------------------
# 3. Enrolled Courses & Course Resolver (`etl_courses`)
# ---------------------------------------------------------------------------
def _normalize_course(c: dict[str, Any]) -> dict[str, Any]:
    cid = c.get("id")
    term_obj = c.get("term") if isinstance(c.get("term"), dict) else {}
    teachers_raw = c.get("teachers") if isinstance(c.get("teachers"), list) else []
    teachers = [
        str(t.get("display_name") or t.get("name") or "").strip()
        for t in teachers_raw
        if isinstance(t, dict) and (t.get("display_name") or t.get("name"))
    ]
    restricted = bool(c.get("access_restricted_by_date"))
    name = str(c.get("name") or c.get("original_name") or (f"과목 #{cid}" if cid else "미공개 과목")).strip()
    return {
        "course_id": int(cid) if isinstance(cid, int) or str(cid or "").isdigit() else cid,
        "name": name,
        "course_code": str(c.get("course_code") or "").strip(),
        "term": str(term_obj.get("name") or "").strip(),
        "teachers": teachers,
        "is_favorite": bool(c.get("is_favorite")),
        "workflow_state": str(c.get("workflow_state") or ("restricted" if restricted else "")),
        "access_restricted": restricted,
        "start_at": format_kst(c.get("start_at"), date_only=True),
        "end_at": format_kst(c.get("end_at"), date_only=True),
        "url": f"{MYETL_HOST}/courses/{cid}" if cid else MYETL_HOST,
    }


def _fetch_enrolled_courses_with_meta(*, state: str = "active") -> tuple[list[dict[str, Any]], bool]:
    st = (state or "active").strip().lower()
    qs = "include[]=term&include[]=teachers&include[]=favorites&per_page=50"
    if st == "active":
        qs += "&enrollment_state=active"
    elif st == "completed":
        qs += "&enrollment_state=completed"
    raw, truncated = _myetl_paginated_list_with_meta(f"api/v1/courses?{qs}", max_items=200)
    out = [_normalize_course(c) for c in raw if isinstance(c, dict) and c.get("id")]
    out.sort(
        key=lambda x: (
            0 if not x["access_restricted"] else 1,
            0 if x["is_favorite"] else 1,
            -int(x["course_id"]) if isinstance(x["course_id"], int) else 0,
        )
    )
    return out, truncated


def _fetch_enrolled_courses(*, state: str = "active") -> list[dict[str, Any]]:
    courses, _ = _fetch_enrolled_courses_with_meta(state=state)
    return courses


def _resolve_course_target(course: str) -> dict[str, Any]:
    raw = (course or "").strip()
    if not raw:
        raise security.InputValidationError("과목명 또는 과목 ID(course)를 지정해 줘.")
    if _ASCII_ID_RE.fullmatch(raw):
        cid = int(raw)
        try:
            c_obj = _myetl_get_json(f"api/v1/courses/{cid}?include[]=term&include[]=teachers")
            if isinstance(c_obj, dict) and c_obj.get("id"):
                return _normalize_course(c_obj)
            raise RuntimeError(f"eTL 과목(ID: {cid}) 조회 응답 오류: {_extract_canvas_error_detail(c_obj)}")
        except _CanvasForbiddenError:
            return {
                "course_id": cid,
                "name": f"과목 #{cid}",
                "course_code": "",
                "term": "",
                "teachers": [],
                "url": f"{MYETL_HOST}/courses/{cid}",
            }
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise security.InputValidationError(f"eTL에서 과목 ID {cid}를 찾을 수 없어.") from e
            raise

    kw = raw.lower()
    active_courses = _fetch_enrolled_courses(state="active")
    pool = active_courses or _fetch_enrolled_courses(state="all")

    exact = [
        c
        for c in pool
        if c["name"].lower() == kw or c["course_code"].lower() == kw
    ]
    if len(exact) == 1:
        return exact[0]

    matches = [
        c
        for c in pool
        if kw in c["name"].lower() or kw in c["course_code"].lower()
    ]
    if not matches and pool is active_courses:
        all_courses = _fetch_enrolled_courses(state="all")
        matches = [
            c
            for c in all_courses
            if kw in c["name"].lower() or kw in c["course_code"].lower()
        ]

    if not matches:
        raise security.InputValidationError(
            f"수강 과목 목록에서 '{raw}'에 해당하는 과목을 찾지 못했어. `snu etl courses`로 과목 ID를 확인해 줘."
        )
    if len(matches) > 1:
        choices = ", ".join(f"{m['name']} (ID: {m['course_id']})" for m in matches[:6])
        raise security.InputValidationError(
            f"'{raw}'에 일치하는 과목이 여러 개야. 정확한 과목 ID를 지정해 줘: {choices}"
        )
    return matches[0]


def etl_courses(*, state: str = "active", query: str = "", limit: int = 30) -> dict[str, Any]:
    """List enrolled SNU eTL courses (`active`, `completed`, or `all`)."""
    st = (state or "active").strip().lower()
    if st not in ("active", "completed", "all"):
        raise security.InputValidationError("state는 'active', 'completed', 'all' 중 하나여야 해.")
    clamped = max(1, min(int(limit), 100))
    courses, api_truncated = _fetch_enrolled_courses_with_meta(state=st)
    kw = (query or "").strip().lower()
    if kw:
        courses = [
            c
            for c in courses
            if kw in c["name"].lower()
            or kw in c["course_code"].lower()
            or kw in c["term"].lower()
            or any(kw in t.lower() for t in c["teachers"])
        ]
    sliced = courses[:clamped]
    return {
        "ok": True,
        "state": st,
        "query": query.strip(),
        "truncated": bool(api_truncated or len(courses) > clamped),
        "count": len(sliced),
        "courses": sliced,
    }


# ---------------------------------------------------------------------------
# 4. Assignments, Quizzes & Upcoming Deadlines (`etl_assignments`, `etl_upcoming`)
# ---------------------------------------------------------------------------
def _parse_assignment_entry(
    a: dict[str, Any],
    *,
    course_id: int | Any,
    course_name: str,
    now_kst: dt.datetime,
    include_description: bool = True,
    replay: bool = False,
) -> dict[str, Any]:
    """Normalize one Canvas assignment.

    With ``replay=True``, ``now_kst`` is a past "as of" moment. Canvas only reports the
    current submission, so the state at that moment is rebuilt from ``submitted_at``:
    a submission timestamped after ``now_kst`` counts as not yet submitted then, and
    Canvas's current ``missing`` flag is ignored in favour of the due date check.
    """
    aid = a.get("id")
    sub = a.get("submission") if isinstance(a.get("submission"), dict) else {}
    wf = str(sub.get("workflow_state") or "unsubmitted").lower()
    submitted_at = sub.get("submitted_at")
    is_submitted = bool(
        submitted_at
        or wf in ("submitted", "graded", "pending_review", "complete")
        or sub.get("excused") is True
    )
    submitted_later = False
    if replay and is_submitted:
        sub_dt = parse_iso_datetime(submitted_at)
        if sub_dt is not None and sub_dt > now_kst:
            submitted_later = True
            is_submitted = False
    sub_types = [str(x) for x in (a.get("submission_types") or []) if x]
    no_submission_needed = sub_types in (["none"], ["not_graded"]) or "on_paper" in sub_types

    due_dt = parse_iso_datetime(a.get("due_at"))
    hours_left: float | None = None
    days_left: int | None = None
    is_overdue = False
    if due_dt is not None:
        delta_sec = (due_dt - now_kst).total_seconds()
        hours_left = round(delta_sec / 3600.0, 1)
        days_left = (due_dt.date() - now_kst.date()).days
        is_overdue = (delta_sec < 0) and (not is_submitted) and (not no_submission_needed)

    desc_html = a.get("description") or ""
    entry: dict[str, Any] = {
        "assignment_id": aid,
        "course_id": course_id,
        "course_name": course_name,
        "title": str(a.get("name") or "").strip(),
        "is_quiz": bool(a.get("quiz_id") or "online_quiz" in sub_types),
        "due_at": format_kst(a.get("due_at")),
        "lock_at": format_kst(a.get("lock_at")),
        "hours_left": hours_left,
        "days_left": days_left,
        "points_possible": a.get("points_possible"),
        "submission_types": sub_types,
        "submitted": is_submitted,
        "submission_state": "submitted" if is_submitted else ("unsubmitted" if submitted_later else wf),
        "submitted_at": "" if submitted_later else format_kst(submitted_at),
        "missing": is_overdue if replay else (bool(sub.get("missing")) or is_overdue),
        "late": bool(sub.get("late")),
        "score": sub.get("score"),
        "grade": sub.get("grade"),
        "attachments": _extract_embedded_canvas_files(desc_html),
        "url": f"{MYETL_HOST}/courses/{course_id}/assignments/{aid}" if (course_id and aid) else MYETL_HOST,
    }
    if replay:
        entry["submitted_later_at"] = format_kst(submitted_at) if submitted_later else ""
    if include_description:
        entry["description_text"] = strip_html(desc_html, max_chars=2500)
    return entry


def etl_assignments(
    course: str,
    *,
    bucket: str = "all",
    limit: int = 30,
) -> dict[str, Any]:
    """List assignments & quizzes for a course with submission status, deadlines, and instructions."""
    b = (bucket or "all").strip().lower()
    allowed_buckets = ("all", "upcoming", "undated", "past", "unsubmitted", "overdue")
    if b not in allowed_buckets:
        raise security.InputValidationError(f"bucket은 {allowed_buckets} 중 하나여야 해.")
    clamped = max(1, min(int(limit), 100))
    c_info = _resolve_course_target(course)
    cid = c_info["course_id"]

    qs = "include[]=submission&order_by=due_at&per_page=50"
    if b in ("upcoming", "undated", "past", "unsubmitted", "overdue"):
        qs += f"&bucket={b}"
    raw_list, truncated = _myetl_paginated_list_with_meta(
        f"api/v1/courses/{cid}/assignments?{qs}", max_items=clamped
    )
    now_kst = clock.now()
    parsed = [
        _parse_assignment_entry(
            a,
            course_id=cid,
            course_name=c_info["name"],
            now_kst=now_kst,
            include_description=True,
        )
        for a in raw_list
    ]
    return {
        "ok": True,
        "course": c_info,
        "bucket": b,
        "truncated": truncated,
        "count": len(parsed),
        "assignments": parsed,
    }


_AS_OF_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}))?")
_AS_OF_EARLIEST = dt.datetime(2000, 1, 1, tzinfo=KST)
REPLAY_NOTE = (
    "과거 날짜 기준 재현이야. eTL은 지금의 제출 기록만 주니까, 제출 여부는 마지막 제출 시각이 "
    "그날보다 앞서는지로 되짚었어. 그 뒤에 다시 낸 과제는 그날 미제출로 보일 수 있고, "
    "점수·지각 표시와 과제 목록 자체는 지금 기준이야."
)


def parse_as_of(raw: str, *, now: dt.datetime | None = None) -> dt.datetime | None:
    """Parse an ``as_of`` value ("YYYY-MM-DD" or "YYYY-MM-DD HH:MM", KST). Empty → None."""
    text = (raw or "").strip()
    if not text:
        return None
    m = _AS_OF_RE.fullmatch(text)
    if not m:
        raise security.InputValidationError("as_of는 YYYY-MM-DD 또는 YYYY-MM-DD HH:MM 형식이어야 해.")
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour = int(m.group(4) or 0)
    minute = int(m.group(5) or 0)
    try:
        moment = dt.datetime(year, month, day, hour, minute, tzinfo=KST)
    except ValueError as e:
        raise security.InputValidationError(f"as_of 날짜가 올바르지 않아: {text}") from e
    current = now or clock.now()
    if moment > current:
        raise security.InputValidationError("as_of는 지금보다 과거여야 해(미래 날짜 재현은 지원하지 않아).")
    if moment < _AS_OF_EARLIEST:
        raise security.InputValidationError("as_of는 2000-01-01 이후여야 해.")
    return moment


def _courses_due_between(start: dt.datetime, end: dt.datetime) -> set[str] | None:
    """Ids of the courses with something due between `start` and `end`, from Canvas's planner: one
    request across every course instead of two per course (25 courses took 30 s). None when the
    planner can't tell, so the caller reads every course as before."""
    query = urllib.parse.urlencode({
        # whole days with a day to spare: the planner reads dates in the account's time zone
        "start_date": (start - dt.timedelta(days=1)).strftime("%Y-%m-%d"),
        "end_date": (end + dt.timedelta(days=1)).strftime("%Y-%m-%d"),
        "per_page": 100,
    })
    try:
        items, truncated = _myetl_paginated_list_with_meta(f"api/v1/planner/items?{query}", max_items=1000, strict=True)
    except sso.SESSION_ERRORS:
        raise
    except Exception:  # noqa: BLE001 - no planner answer: read every course
        return None
    if truncated:
        return None
    courses: set[str] = set()
    for i in items:
        if not isinstance(i, dict):
            return None
        cid = i.get("course_id")
        if cid is None or not str(cid).isdigit():
            if i.get("plannable_type") in _PLANNER_WITHOUT_COURSE:
                continue  # the student's own notes and calendar events belong to no course
            return None  # a course item that doesn't say its course: read every course
        courses.add(str(cid))
    return courses


_PLANNER_WITHOUT_COURSE = frozenset({"planner_note", "calendar_event"})


def etl_upcoming(
    *,
    days: int = 14,
    include_submitted: bool = False,
    course: str = "",
    limit: int = 30,
    as_of: str = "",
) -> dict[str, Any]:
    """Unified upcoming assignment/quiz deadline dashboard across active SNU eTL courses.

    ``as_of`` ("YYYY-MM-DD" or "YYYY-MM-DD HH:MM", KST) replays the dashboard as if it
    were that past moment, e.g. to check a past term's deadlines while on leave.
    Canvas's ``bucket=upcoming``/``overdue`` filters are relative to the real now, so
    replay mode fetches every assignment and filters by ``due_at`` itself; submission
    state is rebuilt from the current ``submitted_at`` (see ``_parse_assignment_entry``).
    """
    window_days = max(1, min(int(days), 90))
    clamped_limit = max(1, min(int(limit), 100))
    real_now_kst = clock.now()
    as_of_kst = parse_as_of(as_of, now=real_now_kst)
    replay = as_of_kst is not None
    now_kst = as_of_kst if as_of_kst is not None else real_now_kst
    recent_overdue_floor = now_kst - dt.timedelta(days=3)
    horizon = now_kst + dt.timedelta(days=window_days)

    unchecked_courses: list[dict[str, Any]] = []
    courses_truncated = False
    if course.strip():
        to_read = [_resolve_course_target(course)]
        total_eligible_courses = 1
    else:
        fetched_active, courses_truncated = _fetch_enrolled_courses_with_meta(state="active")
        eligible = [c for c in fetched_active if not c.get("access_restricted")]
        total_eligible_courses = len(eligible)
        to_read = eligible
        if len(eligible) > 1:
            # every item kept below is due between the overdue floor and the horizon, so only the
            # courses the planner lists for that span are read (and count against the cap)
            due_in = _courses_due_between(recent_overdue_floor, horizon)
            if due_in is not None:
                to_read = [c for c in eligible if str(c["course_id"]) in due_in]
        for extra in to_read[MAX_UPCOMING_COURSES:]:
            unchecked_courses.append(
                {"course_id": extra["course_id"], "name": extra["name"], "reason": "course_cap"}
            )
        to_read = to_read[:MAX_UPCOMING_COURSES]
    checked_courses_count = total_eligible_courses - len(unchecked_courses)

    upcoming_items: list[tuple[dt.datetime, dict[str, Any]]] = []
    skipped_courses: list[dict[str, Any]] = []
    assignments_truncated = False

    for c_info in to_read:
        cid = c_info["course_id"]
        try:
            if include_submitted or replay:
                raw_asns, c_trunc = _myetl_paginated_list_with_meta(
                    f"api/v1/courses/{cid}/assignments?include[]=submission&order_by=due_at&per_page=50",
                    max_items=200,
                )
                assignments_truncated = assignments_truncated or c_trunc
            else:
                up_asns, up_trunc = _myetl_paginated_list_with_meta(
                    f"api/v1/courses/{cid}/assignments?include[]=submission&bucket=upcoming&order_by=due_at&per_page=50",
                    max_items=120,
                )
                ov_asns, ov_trunc = _myetl_paginated_list_with_meta(
                    f"api/v1/courses/{cid}/assignments?include[]=submission&bucket=overdue&order_by=due_at&per_page=50",
                    max_items=120,
                )
                assignments_truncated = assignments_truncated or up_trunc or ov_trunc
                seen_aids: set[Any] = set()
                raw_asns = []
                for cand_a in (*up_asns, *ov_asns):
                    aid_key = cand_a.get("id")
                    if aid_key is not None and aid_key in seen_aids:
                        continue
                    if aid_key is not None:
                        seen_aids.add(aid_key)
                    raw_asns.append(cand_a)
        except _CanvasForbiddenError:
            skipped_courses.append({"course_id": cid, "name": c_info["name"], "reason": "restricted"})
            continue

        for a in raw_asns:
            due_dt = parse_iso_datetime(a.get("due_at"))
            if due_dt is None:
                continue
            item = _parse_assignment_entry(
                a,
                course_id=cid,
                course_name=c_info["name"],
                now_kst=now_kst,
                include_description=False,
                replay=replay,
            )
            if item["submitted"] and not include_submitted:
                continue
            if due_dt > horizon:
                continue
            if due_dt < now_kst and (item["submitted"] or due_dt < recent_overdue_floor):
                continue
            upcoming_items.append((due_dt, item))

    upcoming_items.sort(key=lambda pair: pair[0])
    results = [it for _, it in upcoming_items[:clamped_limit]]
    is_truncated = bool(
        courses_truncated
        or unchecked_courses
        or assignments_truncated
        or len(upcoming_items) > clamped_limit
    )
    is_partial = bool(skipped_courses or is_truncated)
    return {
        "ok": True,
        "checked_at_kst": real_now_kst.strftime("%Y-%m-%d %H:%M"),
        "as_of_kst": now_kst.strftime("%Y-%m-%d %H:%M"),
        "replay": replay,
        "replay_note": REPLAY_NOTE if replay else "",
        "window_days": window_days,
        "include_submitted": bool(include_submitted),
        "total_eligible_courses": total_eligible_courses,
        "checked_courses_count": checked_courses_count,
        "skipped_courses": skipped_courses,
        "unchecked_courses": unchecked_courses,
        "truncated": is_truncated,
        "partial": is_partial,
        "count": len(results),
        "items": results,
    }


# ---------------------------------------------------------------------------
# 5. Course Announcements (`etl_notices`)
# ---------------------------------------------------------------------------
def etl_notices(*, course: str = "", days: int = 120, limit: int = 15) -> dict[str, Any]:
    """Fetch course announcements across active courses or a specific course (`days` default 120)."""
    clamped = max(1, min(int(limit), 50))
    window_days = max(1, min(int(days), 365))
    now_kst = clock.now()
    start_date = (now_kst - dt.timedelta(days=window_days)).strftime("%Y-%m-%d")
    end_date = (now_kst + dt.timedelta(days=1)).strftime("%Y-%m-%d")

    unchecked_courses: list[dict[str, Any]] = []
    courses_truncated = False
    if course.strip():
        target_courses = [_resolve_course_target(course)]
    else:
        fetched_active, courses_truncated = _fetch_enrolled_courses_with_meta(state="active")
        eligible = [c for c in fetched_active if not c.get("access_restricted")]
        target_courses = eligible[:MAX_NOTICE_COURSES]
        for extra in eligible[MAX_NOTICE_COURSES:]:
            unchecked_courses.append(
                {"course_id": extra["course_id"], "name": extra["name"], "reason": "course_cap"}
            )

    if not target_courses:
        return {
            "ok": True,
            "window_days": window_days,
            "unchecked_courses": unchecked_courses,
            "truncated": bool(courses_truncated or unchecked_courses),
            "count": 0,
            "notices": [],
        }

    course_name_map = {str(c["course_id"]): c["name"] for c in target_courses}
    ctx_params = "&".join(
        f"context_codes[]={urllib.parse.quote('course_' + str(c['course_id']))}"
        for c in target_courses
    )
    raw_ann, ann_truncated = _myetl_paginated_list_with_meta(
        f"api/v1/announcements?{ctx_params}&start_date={start_date}&end_date={end_date}&per_page={clamped}",
        max_items=clamped,
    )

    notices_out: list[dict[str, Any]] = []
    for n in raw_ann:
        ctx_code = str(n.get("context_code") or "")
        cid_str = ctx_code.removeprefix("course_") if ctx_code.startswith("course_") else ""
        cid_val: int | str = int(cid_str) if cid_str.isdigit() else cid_str
        nid = n.get("id")
        msg_html = n.get("message") or ""

        atts: list[dict[str, Any]] = []
        seen_fids: set[int] = set()
        for att in n.get("attachments") or []:
            if isinstance(att, dict) and att.get("id"):
                fid = int(att["id"])
                seen_fids.add(fid)
                atts.append(
                    {
                        "file_id": fid,
                        "filename": security.sanitize_urls_in_text(
                            str(att.get("display_name") or att.get("filename") or f"file_{fid}")
                        ),
                        "size": int(att.get("size") or 0),
                    }
                )
        for emb in _extract_embedded_canvas_files(msg_html):
            if emb["file_id"] not in seen_fids:
                atts.append(emb)

        author_obj = n.get("author") if isinstance(n.get("author"), dict) else {}
        notices_out.append(
            {
                "id": nid,
                "course_id": cid_val,
                "course_name": course_name_map.get(cid_str, f"과목 #{cid_str}" if cid_str else ""),
                "title": str(n.get("title") or "").strip(),
                "author": str(author_obj.get("display_name") or n.get("user_name") or "").strip(),
                "posted_at": format_kst(n.get("posted_at") or n.get("created_at")),
                "message_text": strip_html(msg_html, max_chars=3000),
                "attachments": atts,
                "url": (
                    f"{MYETL_HOST}/courses/{cid_str}/discussion_topics/{nid}"
                    if (cid_str and nid)
                    else MYETL_HOST
                ),
            }
        )

    return {
        "ok": True,
        "course": target_courses[0] if course.strip() else None,
        "window_days": window_days,
        "unchecked_courses": unchecked_courses,
        "truncated": bool(courses_truncated or unchecked_courses or ann_truncated),
        "count": len(notices_out),
        "notices": notices_out,
    }


# ---------------------------------------------------------------------------
# 6. Weekly Modules & Course Lecture Materials (`etl_materials`)
# ---------------------------------------------------------------------------
def etl_materials(
    course: str,
    *,
    query: str = "",
    include_files: bool = True,
    limit: int = 60,
) -> dict[str, Any]:
    """List weekly modules, lecture items, and downloadable course files for a course."""
    clamped = max(1, min(int(limit), 150))
    raw_kw = (query or "").strip()
    kw = raw_kw.lower()
    c_info = _resolve_course_target(course)
    cid = c_info["course_id"]

    modules_out: list[dict[str, Any]] = []
    downloadable_files: list[dict[str, Any]] = []
    seen_file_ids: set[int] = set()
    modules_restricted = False
    restricted_modules: list[dict[str, Any]] = []
    modules_truncated = False

    try:
        raw_mods, modules_truncated = _myetl_paginated_list_with_meta(
            f"api/v1/courses/{cid}/modules?include[]=items&include[]=content_details&per_page=50",
            max_items=80,
        )
    except _CanvasForbiddenError:
        raw_mods = []
        modules_restricted = True

    for mod in raw_mods:
        m_name = str(mod.get("name") or "").strip()
        raw_items = mod.get("items")
        if not isinstance(raw_items, list) and mod.get("id"):
            try:
                raw_items, item_trunc = _myetl_paginated_list_with_meta(
                    f"api/v1/courses/{cid}/modules/{mod['id']}/items?include[]=content_details&per_page=50",
                    max_items=120,
                )
                modules_truncated = modules_truncated or item_trunc
            except _CanvasForbiddenError:
                raw_items = []
                restricted_modules.append({"module_id": mod.get("id"), "name": m_name})

        parsed_items: list[dict[str, Any]] = []
        for it in raw_items or []:
            if not isinstance(it, dict):
                continue
            title = security.sanitize_urls_in_text(str(it.get("title") or "").strip())
            itype = str(it.get("type") or "").strip()
            if kw and (kw not in title.lower() and kw not in m_name.lower()):
                continue
            details = it.get("content_details") if isinstance(it.get("content_details"), dict) else {}
            content_id = it.get("content_id")
            file_id: int | None = None
            if itype == "File" and (isinstance(content_id, int) or str(content_id or "").isdigit()):
                file_id = int(content_id)
            elif isinstance(it.get("url"), str):
                m_fid = re.search(r"/files/(\d+)", it["url"])
                if m_fid:
                    file_id = int(m_fid.group(1))

            entry = {
                "item_id": it.get("id"),
                "title": title,
                "type": itype,
                "file_id": file_id,
                "size": details.get("size"),
                "due_at": format_kst(details.get("due_at")),
                "url": f"{MYETL_HOST}/courses/{cid}/modules/items/{it.get('id')}" if it.get("id") else MYETL_HOST,
            }
            parsed_items.append(entry)
            if file_id is not None and file_id not in seen_file_ids:
                seen_file_ids.add(file_id)
                downloadable_files.append(
                    {
                        "file_id": file_id,
                        "filename": title,
                        "module": m_name,
                        "size": details.get("size"),
                        "updated_at": format_kst(details.get("updated_at"), date_only=True),
                    }
                )
        if parsed_items or not kw:
            modules_out.append(
                {
                    "module_id": mod.get("id"),
                    "name": m_name,
                    "state": str(mod.get("state") or ""),
                    "unlock_at": format_kst(mod.get("unlock_at")),
                    "items_count": len(parsed_items),
                    "items": parsed_items,
                }
            )

    files_tab_restricted = False
    files_api_truncated = False
    if include_files:
        try:
            files_qs = "sort=updated_at&order=desc&per_page=50"
            if raw_kw:
                files_qs += f"&search_term={urllib.parse.quote(raw_kw)}"
            fetch_cap = max(clamped, 200) if kw else clamped
            raw_files, files_api_truncated = _myetl_paginated_list_with_meta(
                f"api/v1/courses/{cid}/files?{files_qs}",
                max_items=fetch_cap,
            )
            for fobj in raw_files:
                fid_raw = fobj.get("id")
                if not (isinstance(fid_raw, int) or str(fid_raw or "").isdigit()):
                    continue
                fid = int(fid_raw)
                fname = security.sanitize_urls_in_text(
                    str(fobj.get("display_name") or fobj.get("filename") or f"file_{fid}").strip()
                )
                if kw and kw not in fname.lower():
                    continue
                if fid in seen_file_ids:
                    continue
                seen_file_ids.add(fid)
                downloadable_files.append(
                    {
                        "file_id": fid,
                        "filename": fname,
                        "module": "",
                        "size": fobj.get("size"),
                        "content_type": str(fobj.get("content-type") or fobj.get("mime_class") or ""),
                        "updated_at": format_kst(fobj.get("updated_at"), date_only=True),
                    }
                )
        except _CanvasForbiddenError:
            files_tab_restricted = True

    files_truncated = bool(files_api_truncated or len(downloadable_files) > clamped)
    return {
        "ok": True,
        "course": c_info,
        "query": raw_kw,
        "modules_restricted": modules_restricted,
        "restricted_modules": restricted_modules,
        "files_tab_restricted": files_tab_restricted,
        "files_truncated": files_truncated,
        "partial": bool(
            modules_restricted
            or restricted_modules
            or files_tab_restricted
            or modules_truncated
            or files_truncated
        ),
        "modules_count": len(modules_out),
        "modules": modules_out,
        "files_count": len(downloadable_files[:clamped]),
        "files": downloadable_files[:clamped],
    }


# ---------------------------------------------------------------------------
# 7. Secure Lecture Material Download (`etl_download`)
# ---------------------------------------------------------------------------
def _resolve_etl_file_id(target: str, *, course: str = "") -> tuple[int, int | None]:
    """Resolve `target` (`12345`, `etl:12345`, `https://myetl.snu.ac.kr/.../files/12345`, or query) to `(file_id, course_id)`."""
    t = (target or "").strip()
    if not t:
        raise security.InputValidationError("내려받을 강의자료 file_id, myetl URL, 또는 파일 검색어를 입력해 줘.")

    if t.lower().startswith("etl:"):
        rest = t[4:].strip()
        if not _ASCII_ID_RE.fullmatch(rest):
            raise security.InputValidationError("유효하지 않은 `etl:<file_id>` 형식이야.")
        cid = int(_resolve_course_target(course)["course_id"]) if course.strip() else None
        return int(rest), cid

    if _ASCII_ID_RE.fullmatch(t):
        fid = int(t)
        cid = int(_resolve_course_target(course)["course_id"]) if course.strip() else None
        return fid, cid

    if t.startswith(("http://", "https://")):
        _assert_myetl_https_url(t)
        m_url = re.search(r"(?:/courses/(\d+))?/files/(\d+)", urllib.parse.urlparse(t).path)
        if not m_url:
            raise security.InputValidationError(
                "myetl.snu.ac.kr URL에서 파일 번호(`/files/<id>`)를 찾지 못했어."
            )
        url_cid = int(m_url.group(1)) if m_url.group(1) else None
        return int(m_url.group(2)), url_cid

    # Reject local filesystem / Windows UNC / device path probes before searching course files
    if (
        ".." in t
        or "\\" in t
        or "/" in t
        or ":" in t
        or security._has_windows_reserved_segment(t)
    ):
        raise security.SecurityPolicyError(
            "강의자료 다운로드 대상에는 로컬 파일 경로나 특수 경로 문자를 사용할 수 없어."
        )

    if not course.strip():
        raise security.InputValidationError(
            "파일 이름으로 검색해 내려받으려면 `course`(과목명 또는 과목 ID)를 함께 지정해 줘."
        )

    mats = etl_materials(course, query=t, include_files=True)
    cid_resolved = int(mats["course"]["course_id"])
    candidates = mats.get("files") or []
    if not candidates:
        raise RuntimeError(f"'{mats['course']['name']}' 과목에서 '{t}'에 해당하는 강의자료 파일을 찾지 못했어.")
    exact = [f for f in candidates if f["filename"].lower() == t.lower()]
    if len(exact) == 1:
        return int(exact[0]["file_id"]), cid_resolved
    if len(candidates) > 1:
        listing = ", ".join(f"{c['filename']} (file_id: {c['file_id']})" for c in candidates[:6])
        raise security.InputValidationError(
            f"'{t}' 검색어에 일치하는 파일이 여러 개야. 정확한 `file_id`를 지정해 줘: {listing}"
        )
    return int(candidates[0]["file_id"]), cid_resolved


def _determine_safe_extension(display_name: str, content_type: str) -> str:
    raw_ext = Path(display_name).suffix.lower().strip()
    if raw_ext in _FORBIDDEN_DOWNLOAD_EXTS:
        raise security.SecurityPolicyError(
            f"보안을 위해 실행 파일이나 활성 웹 문서('{raw_ext}')는 내려받을 수 없어."
        )
    if raw_ext in paths.SAFE_SERVABLE_DOWNLOAD_EXTS:
        return raw_ext
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    mapped = _MIME_TO_SAFE_EXT.get(mime)
    if mapped:
        return mapped
    raise security.SecurityPolicyError(
        f"지원하지 않는 강의자료 파일 형식('{raw_ext or mime or 'unknown'}')이야."
    )


_OLE2_MAGIC_8 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _validate_attachment_magic_bytes(ext: str, head: bytes) -> None:
    if not head:
        raise RuntimeError("빈 파일 응답(0 bytes)이라 저장을 중단했어.")
    if ext == ".png" and (len(head) < 16 or not head.startswith(b"\x89PNG\r\n\x1a\n")):
        raise RuntimeError("내려받은 파일이 유효한 PNG 이미지 시그니처가 아니야.")
    if ext in (".jpg", ".jpeg") and (len(head) < 12 or not head.startswith(b"\xff\xd8\xff")):
        raise RuntimeError("내려받은 파일이 유효한 JPEG 이미지 시그니처가 아니야.")
    if ext in (".zip", ".pptx", ".docx", ".xlsx", ".hwpx") and (
        len(head) < 22 or not head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
    ):
        raise RuntimeError(f"내려받은 파일이 유효한 {ext} (ZIP 컨테이너) 형식이 아니야.")
    if ext in (".ppt", ".doc", ".xls") and (len(head) < 16 or not head.startswith(_OLE2_MAGIC_8)):
        raise RuntimeError(f"내려받은 파일이 유효한 {ext} (OLE2 8바이트 문서) 형식이 아니야.")
    if ext == ".hwp" and (
        len(head) < 16 or not head.startswith((_OLE2_MAGIC_8, b"HWP Document File"))
    ):
        raise RuntimeError("내려받은 파일이 유효한 HWP 문서 형식이 아니야.")


def _write_etl_bytes_atomic(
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
                if total > MAX_ETL_DOWNLOAD_BYTES:
                    raise ValueError("강의자료 파일 크기가 허용 상한(80 MB)을 초과했어.")
                f.write(chunk)
        if total <= 0:
            raise RuntimeError("빈 강의자료 응답(0 bytes)이라 저장을 중단했어.")
        if expected_length is not None and total != expected_length:
            raise RuntimeError(
                f"강의자료 다운로드가 중간에 끊겼어 ({total}/{expected_length} bytes). 기존 파일을 보존하고 중단했어."
            )
        os.replace(tmp_path, dest)
        return total
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def etl_download(
    target: str,
    *,
    course: str = "",
    out_path: str = "",
    discord_channel: str = "",
    message: str = "",
    allow_auto_webhook: bool = False,
) -> dict[str, Any]:
    """Download an authenticated SNU eTL lecture material / attachment into `downloads_dir()` (`0600`)."""
    file_id, course_id = _resolve_etl_file_id(target, course=course)

    meta: dict[str, Any] | None = None
    for api_path in (
        ([f"api/v1/courses/{course_id}/files/{file_id}", f"api/v1/files/{file_id}"])
        if course_id
        else [f"api/v1/files/{file_id}"]
    ):
        try:
            res = _myetl_get_json(api_path)
            if isinstance(res, dict) and res.get("id"):
                meta = res
                break
        except _CanvasForbiddenError:
            continue
    if meta is None:
        raise RuntimeError(f"eTL 파일(file_id: {file_id}) 정보를 조회할 수 없거나 접근 권한이 없어.")

    display_name = str(meta.get("display_name") or meta.get("filename") or f"etl_{file_id}.pdf").strip()
    display_name = security.sanitize_urls_in_text(urllib.parse.unquote(display_name))
    content_type = str(meta.get("content-type") or "")
    ext = _determine_safe_extension(display_name, content_type)

    raw_stem = display_name[: -len(Path(display_name).suffix)] if Path(display_name).suffix else display_name
    safe_stem = library.sanitize_filename(raw_stem, fallback=f"etl_{file_id}")

    if out_path:
        dest = security.validate_cli_attachment_output_path(
            out_path, allowed_exts=paths.SAFE_SERVABLE_DOWNLOAD_EXTS
        )
        if dest.suffix.lower() != ext:
            raise security.InputValidationError(
                f"원본 강의자료 확장자('{ext}')와 저장 경로 확장자('{dest.suffix.lower()}')가 일치해야 해."
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        dest = paths.downloads_dir() / f"{safe_stem}_etl{file_id}{ext}"

    raw_dl_url = str(meta.get("url") or f"{MYETL_HOST}/files/{file_id}/download?download_frd=1").strip()
    _assert_myetl_https_url(raw_dl_url)

    tok, _ = auth.get_configured_etl_token()
    # the file is fetched with what its details were read with (the same token, or the same login)
    bound = sso.current()
    bound.hold_value("etl_credential", auth.etl_credential_id(tok))
    hdrs = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "*/*",
    }
    if tok:
        opener = _SAFE_OPENER
        hdrs["Authorization"] = f"Bearer {tok}"
    else:
        opener, _fp = auth.etl_cookie_opener(bound.hold())

    req = urllib.request.Request(raw_dl_url, headers=hdrs)
    with opener.open(req, timeout=30) as resp:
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
                raise RuntimeError("원격 파일 크기가 0 바이트야.")
            if declared_len > MAX_ETL_DOWNLOAD_BYTES:
                raise ValueError("원격 강의자료 크기가 80 MB 상한을 초과해 다운로드를 중단했어.")
        resp_ctype = (resp.headers.get("Content-Type") or "").lower()
        first_chunk = resp.read(8192)
        head_lower = first_chunk[:512].lstrip().lower()
        if "text/html" in resp_ctype or head_lower.startswith((b"<!doctype html", b"<html")):
            if tok:
                raise auth.AuthRequiredError(
                    "eTL(Canvas) 액세스 토큰으로 이 강의자료를 받지 못했어(파일 대신 웹 화면이 왔어). "
                    "토큰이 만료됐는지 확인하고 다시 발급해 줘."
                )
            sso.lost("eTL", "강의자료 파일 대신 웹 화면을 받았어")
        expected_body_len = declared_len
        if ext == ".pdf":
            pdf_pos = first_chunk.find(b"%PDF-")
            if pdf_pos == -1:
                raise RuntimeError("내려받은 파일이 유효한 PDF 문서 형식(`%PDF-`)이 아니야.")
            first_slice = first_chunk[pdf_pos:]
            if expected_body_len is not None and expected_body_len >= pdf_pos:
                expected_body_len -= pdf_pos
        else:
            first_slice = first_chunk
            _validate_attachment_magic_bytes(ext, first_slice)

        def _chunks():
            yield first_slice
            while True:
                buf = resp.read(65536)
                if not buf:
                    break
                yield buf

        written_bytes = _write_etl_bytes_atomic(dest, _chunks(), expected_length=expected_body_len)

    size_mb = round(written_bytes / (1024 * 1024), 3)
    out: dict[str, Any] = {
        "ok": True,
        "file_id": file_id,
        "course_id": course_id,
        "title": display_name,
        "extension": ext,
        "is_pdf": ext == ".pdf",
        "filename": dest.name,
        "file_path": str(dest),
        "size_bytes": written_bytes,
        "size_mb": size_mb,
        "source_url": f"{MYETL_HOST}/files/{file_id}",
    }
    if ext == ".pdf":
        pdf_meta = pdf.get_pdf_info(dest)
        out["pdf_path"] = str(dest)
        out["pdf_filename"] = dest.name
        out["pages"] = pdf_meta.get("pages")

    if library._should_deliver_discord(discord_channel, allow_auto_webhook=allow_auto_webhook):
        pages_note = f"{out.get('pages') or '?'}쪽, " if ext == ".pdf" else ""
        msg = message or f"📎 **{display_name}** ({pages_note}{size_mb} MB)"
        out["discord_delivery"] = delivery.send_to_discord_if_requested(
            channel_id=discord_channel, message=msg, files=[dest]
        )

    return out
