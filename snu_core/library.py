"""
Universal SNU Central Library Engine (`snu_core.library`).

Hardened through Round 4:
- Separates read-only Primo query validation (`_is_primo_query_ok`) from explicit mutation
  confirmation (`_is_primo_mutation_ok` requiring `status == "ok"` or `reply-code == "0000"`).
- Strict per-item renewal verification: checks explicit error fields (`error`, `errorMessage`,
  `failReason`) first, requires affirmative renewal confirmation (`renewed == "Y"` / positive
  renewal status), and returns `pending_verification` (`ok: False`) on ambiguous responses.
- Collapses consecutive dots (`..`) in `sanitize_filename` (`서울...도시` -> `서울.도시`).
- Uses `cookie.domain_specified` in `_StrictHostCookiePolicy` for RFC 6265 compliance across both
  saved browser cookies and live `Set-Cookie` responses.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import html as html_lib
import http.cookiejar
import json
import os
import re
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from . import auth, clock, paths, security, sso
from .adapters import delivery, pdf
from .adapters.browser import get_browser_adapter

PRIMO_HOST = auth.PRIMO_HOST
PRIMO_REST = auth.PRIMO_REST
PROXY_PREFIX = "https://libproxy.snu.ac.kr/link.n2s?url="
_PROXY_BASE_SAFE_CHARS = ":/?&=%+@~-._!$'()*,;"
_PROXY_FRAG_SAFE_CHARS = ":@/-._~!$&'()*+,;="
KST = clock.KST
MAX_PDF_DOWNLOAD_BYTES = 80 * 1024 * 1024  # 80 MB hard ceiling
WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}

SEARCH_MODES: dict[str, tuple[str, str, str, str]] = {
    "books": ("books", "BOOKS", "", "소장도서"),
    "ebooks": ("books", "BOOKS", "facet_tlevel,exact,online_resources", "온라인 전자책"),
    "all": ("all", "ALL", "", "통합검색"),
    "articles": ("articles", "ARTICLES", "", "학술논문"),
    "thesis": ("thesis", "THESIS", "", "학위논문"),
    "course": ("course", "COURSE", "", "수업 지정도서"),
}

COURSE_FIELDS: dict[str, str] = {
    "title": "title",
    "any": "any",
    "course": "lsr03",
    "prof": "lsr04",
    "dept": "lsr05",
}

AVAIL_LABELS: dict[str, str] = {
    "available": "대출 가능",
    "check_holdings": "소장처 확인 필요",
    "check_holdings_in_library": "도서관 소장 확인",
    "unavailable": "대출 중 / 이용 불가",
    "fulltext": "온라인 원문 열람 가능",
    "fulltext_linktorsrc": "온라인 원문 열람 가능",
    "fulltext_multiple": "온라인 원문 열람 가능",
    "fulltext_unknown": "온라인 링크 확인",
    "no_fulltext": "온라인 원문 없음",
    "not_restricted": "온라인 열람 가능",
    "restricted": "열람 제한(서울대 로그인 필요)",
    "no_inventory": "소장 정보 없음",
}

_SAFE_TEXT_OPENER = security.build_safe_opener()


def _should_deliver_discord(discord_channel: str, *, allow_auto_webhook: bool = False) -> bool:
    return bool(discord_channel or (allow_auto_webhook and delivery.is_auto_webhook_enabled()))


def _clean_single_pnx_item(item: Any) -> str:
    s = str(item or "")
    s = re.sub(r"\$\$[A-Za-z0-9].*?(?=\$\$|$)", "", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = html_lib.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def clean_pnx_text(val: Any) -> str:
    if isinstance(val, list):
        cleaned = [_clean_single_pnx_item(x) for x in val]
        return " ; ".join(x for x in cleaned if x)
    return _clean_single_pnx_item(val)


def extract_subfield_urls(entries: Any) -> list[str]:
    if not entries:
        return []
    if isinstance(entries, str):
        entries = [entries]
    urls: list[str] = []
    for raw in entries:
        for m in re.findall(r"\$\$U(https?://[^\s$]+)", str(raw)):
            if m not in urls:
                urls.append(m)
        s = str(raw).strip()
        if s.startswith(("http://", "https://")) and s not in urls:
            urls.append(s)
    return urls


def as_list(container: Any, child_key: str | None = None) -> list[dict[str, Any]]:
    if container is None:
        return []
    if isinstance(container, list):
        return [x for x in container if isinstance(x, dict)]
    if isinstance(container, dict):
        if child_key and child_key in container:
            inner = container[child_key]
            if isinstance(inner, list):
                return [x for x in inner if isinstance(x, dict)]
            if isinstance(inner, dict):
                return [inner]
            return []
        for v in container.values():
            if isinstance(v, list) and all(isinstance(i, dict) for i in v):
                return v
    return []


def parse_due_days(date_str: str) -> tuple[str, int | None]:
    raw = (date_str or "").strip()
    if not raw:
        return ("", None)
    digits = re.sub(r"\D", "", raw)
    parsed: dt.date | None = None

    candidates: list[tuple[str, str]] = [
        ("%Y-%m-%d", raw[:10]),
        ("%Y.%m.%d", raw[:10]),
        ("%Y/%m/%d", raw[:10]),
        ("%d/%m/%Y", raw[:10]),
    ]
    if len(digits) == 8:
        y_first = int(digits[:4])
        m_first = int(digits[4:6])
        if 1990 <= y_first <= 2100 and 1 <= m_first <= 12:
            candidates.append(("%Y%m%d", digits))
        candidates.append(("%d%m%Y", digits))
        candidates.append(("%Y%m%d", digits))

    for fmt, cand in candidates:
        if not cand:
            continue
        try:
            parsed = dt.datetime.strptime(cand, fmt).date()
            break
        except ValueError:
            continue
    if not parsed:
        return (raw, None)
    today = clock.today()
    return (parsed.strftime("%Y-%m-%d"), (parsed - today).days)


def sanitize_filename(name: str, fallback: str = "document") -> str:
    """Normalize filename strictly to `[A-Za-z0-9가-힣._-]` with no consecutive `..`."""
    clean = re.sub(r"[^A-Za-z0-9가-힣._\-]+", "_", (name or "").strip())
    clean = re.sub(r"\.{2,}", ".", clean)
    clean = re.sub(r"_+", "_", clean).strip("._- ")
    if not clean or clean.upper().split(".")[0] in WINDOWS_RESERVED_NAMES:
        clean = fallback
    encoded = clean.encode("utf-8")[:100]
    clean = re.sub(r"\.{2,}", ".", encoded.decode("utf-8", "ignore")).strip("._- ")
    if not clean or clean.upper().split(".")[0] in WINDOWS_RESERVED_NAMES:
        return fallback
    return clean


def _safe_http_get_text(url: str, timeout: int = 12) -> tuple[str, str]:
    security.validate_external_url(url)
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"}
    )
    with _SAFE_TEXT_OPENER.open(req, timeout=timeout) as resp:
        final_u = resp.geturl()
        body = resp.read(2_000_000).decode("utf-8", "ignore")
        return final_u, body


def parse_doc_entry(doc: dict[str, Any], tab: str, scope: str) -> dict[str, Any]:
    pnx = doc.get("pnx", {})
    disp = pnx.get("display", {})
    ctrl = pnx.get("control", {})
    deliv = doc.get("delivery", {})

    rec_id = clean_pnx_text(ctrl.get("recordid"))
    context = doc.get("context", "L")
    title = clean_pnx_text(disp.get("title"))
    creator = clean_pnx_text(disp.get("creator") or disp.get("contributor"))
    publisher = clean_pnx_text(disp.get("publisher") or disp.get("ispartof"))
    year = clean_pnx_text(disp.get("creationdate"))
    mat_type = clean_pnx_text(disp.get("type"))

    holdings_out = []
    for h in deliv.get("holding") or []:
        st_code = h.get("availabilityStatus", "")
        holdings_out.append(
            {
                "library": h.get("mainLocation", ""),
                "collection": h.get("subLocationCode") or h.get("subLocation", ""),
                "call_number": (h.get("callNumber") or "").strip(),
                "status_code": st_code,
                "status": AVAIL_LABELS.get(st_code, st_code or "확인 필요"),
            }
        )
    if not holdings_out and deliv.get("bestlocation"):
        bl = deliv["bestlocation"]
        st_code = bl.get("availabilityStatus", "")
        holdings_out.append(
            {
                "library": bl.get("mainLocation", ""),
                "collection": bl.get("subLocationCode") or bl.get("subLocation", ""),
                "call_number": (bl.get("callNumber") or "").strip(),
                "status_code": st_code,
                "status": AVAIL_LABELS.get(st_code, st_code or "확인 필요"),
            }
        )

    fulltext_links: list[str] = []
    citation_doi_links: list[str] = []
    uresolver_links: list[str] = []
    links_obj = pnx.get("links") or {}
    for lkey in ("linktopdf", "linkunpaywall", "linktorsrc"):
        for u in extract_subfield_urls(links_obj.get(lkey)):
            if u not in fulltext_links:
                fulltext_links.append(u)
    for doi in (pnx.get("addata") or {}).get("doi") or []:
        clean_doi = clean_pnx_text(doi)
        if clean_doi:
            doi_url = clean_doi if clean_doi.startswith("http") else f"https://doi.org/{clean_doi}"
            if doi_url not in fulltext_links and doi_url not in citation_doi_links:
                citation_doi_links.append(doi_url)

    for g in deliv.get("GetIt1") or []:
        for lk in g.get("links") or []:
            href = (lk.get("link") or "").strip()
            if not href:
                continue
            disp_t = (lk.get("displayText") or "").lower()
            if "uresolver" in href:
                if "viewit" in disp_t or lk.get("isLinktoOnline"):
                    if "svc_dat=" not in href:
                        href = href + ("&" if "?" in href else "?") + "svc_dat=viewit"
                    if href not in uresolver_links:
                        uresolver_links.append(href)
                elif href not in uresolver_links:
                    uresolver_links.append(href)
            elif lk.get("isLinktoOnline") and href not in fulltext_links:
                fulltext_links.append(href)

    avail_codes = deliv.get("availability") or []
    avail_summary = ", ".join(AVAIL_LABELS.get(c, c) for c in avail_codes if c)
    explicitly_no_fulltext = "no_fulltext" in avail_codes and not fulltext_links
    is_online = (not explicitly_no_fulltext) and (
        bool(fulltext_links)
        or any(
            c in ("fulltext", "fulltext_linktorsrc", "fulltext_multiple", "not_restricted")
            for c in avail_codes
        )
    )
    online_links = [*fulltext_links, *(citation_doi_links if not explicitly_no_fulltext else [])]
    is_available = (
        any(h["status_code"] == "available" for h in holdings_out)
        or is_online
        or ("available" in avail_codes)
    )
    detail_url = (
        f"{PRIMO_HOST}/primo-explore/fulldisplay?"
        f"docid={urllib.parse.quote(rec_id)}&context={context}"
        f"&vid=82SNU&lang=ko_KR&search_scope={scope}&tab={tab}"
    )
    return {
        "record_id": rec_id,
        "context": context,
        "title": title,
        "creator": creator,
        "publisher": publisher,
        "year": year,
        "type": mat_type,
        "available": is_available,
        "is_online": is_online,
        "availability": avail_summary,
        "holdings": holdings_out,
        "online_links": online_links,
        "uresolver_links": uresolver_links,
        "url": detail_url,
    }


def fetch_record_by_id(record_id: str, *, strict: bool = False) -> dict[str, Any] | None:
    rid = record_id.strip()
    if not rid:
        return None
    is_pc = rid.startswith("TN_")
    ctx = "PC" if is_pc else "L"
    tab = "articles" if is_pc else "all"
    scope = "ARTICLES" if is_pc else "ALL"
    direct_url = (
        f"{PRIMO_REST}/primo-explore/v1/pnxs/{ctx}/{urllib.parse.quote(rid)}"
        f"?inst=82SNU&lang=ko_KR&rtaLinks=true&vid=82SNU"
    )
    try:
        doc = auth.guest_primo_call(direct_url)
        if isinstance(doc, dict) and doc.get("pnx"):
            doc.setdefault("context", ctx)
            parsed = parse_doc_entry(doc, tab, scope)
            if (not strict) or parsed.get("record_id") == rid:
                return parsed
    except Exception:
        pass

    q_param = urllib.parse.quote(f"any,contains,{rid}")
    params = (
        f"blendFacetsSeparately=false&getMore=0&inst=82SNU&lang=ko_KR"
        f"&limit=5&newspapersActive=false&newspapersSearch=false"
        f"&offset=0&pcAvailability=true&q={q_param}"
        f"&qExclude=&qInclude=&refEntryActive=false&rtaLinks=true"
        f"&scope={scope}&skipDelivery=N&sort=rank&tab={tab}&vid=82SNU"
    )
    data = auth.guest_primo_call(f"{PRIMO_REST}/primo-explore/v1/pnxs?{params}")
    for doc in data.get("docs") or []:
        if clean_pnx_text(doc.get("pnx", {}).get("control", {}).get("recordid")) == rid:
            return parse_doc_entry(doc, tab, scope)
    if not strict and data.get("docs"):
        return parse_doc_entry(data["docs"][0], tab, scope)
    return None


def library_search(
    query: str,
    *,
    search_type: str = "books",
    field: str = "any",
    limit: int = 5,
    offset: int = 0,
    sort: str = "rank",
    available_only: bool = False,
) -> dict[str, Any]:
    if search_type not in SEARCH_MODES:
        search_type = "books"
    if sort not in ("rank", "date", "scdate", "title", "author"):
        sort = "rank"
    tab, scope, qi, mode_label = SEARCH_MODES[search_type]
    resolved_field = COURSE_FIELDS.get(field, "any") if search_type == "course" else field
    if resolved_field not in ("any", "title", "creator", "sub", "lsr03", "lsr04", "lsr05"):
        resolved_field = "any"

    if available_only and not qi:
        qi = (
            "facet_tlevel,exact,available"
            if search_type == "books"
            else "facet_tlevel,exact,online_resources"
        )

    clean_q = query.strip().replace(",", " ")
    q_param = urllib.parse.quote(f"{resolved_field},contains,{clean_q}")
    qi_param = urllib.parse.quote(qi)
    clamped_limit = max(1, min(int(limit), 30))
    clamped_offset = max(0, int(offset))
    params = (
        f"blendFacetsSeparately=false&getMore=0&inst=82SNU&lang=ko_KR"
        f"&limit={clamped_limit}&newspapersActive=false&newspapersSearch=false"
        f"&offset={clamped_offset}&pcAvailability=true&q={q_param}"
        f"&qExclude=&qInclude={qi_param}&refEntryActive=false&rtaLinks=true"
        f"&scope={scope}&skipDelivery=N&sort={sort}&tab={tab}&vid=82SNU"
    )
    data = auth.guest_primo_call(f"{PRIMO_REST}/primo-explore/v1/pnxs?{params}")
    total = int(data.get("info", {}).get("total", 0))
    items = [parse_doc_entry(doc, tab, scope) for doc in (data.get("docs") or [])]
    if available_only:
        items = [it for it in items if it["available"]]
    return {
        "ok": True,
        "mode": mode_label,
        "search_type": search_type,
        "query": query,
        "total": total,
        "items": items,
    }


def _to_snu_proxy_url(url: str) -> str:
    """Build SNU N2S off-campus proxy URL (Python 3.10+ compatible)."""
    parsed = urllib.parse.urlsplit(url.strip())
    host = (parsed.hostname or "").lower()
    if (
        host == "libproxy.snu.ac.kr"
        or host == "snu.ac.kr"
        or host.endswith(".snu.ac.kr")
        or host in ("arxiv.org", "www.arxiv.org", "doaj.org", "www.doaj.org")
    ):
        return url.strip()
    no_frag = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
    normalized = urllib.parse.quote(no_frag, safe=_PROXY_BASE_SAFE_CHARS)
    if parsed.fragment:
        quoted_frag = urllib.parse.quote(parsed.fragment, safe=_PROXY_FRAG_SAFE_CHARS)
        return f"{PROXY_PREFIX}{normalized}#{quoted_frag}"
    return f"{PROXY_PREFIX}{normalized}"


def _is_proxy_url(url: str) -> bool:
    return (urllib.parse.urlsplit(url).hostname or "").lower() == "libproxy.snu.ac.kr"


def _library_handoff(host: str, path: str) -> bool:
    """The steps the off-campus proxy passes through before the publisher's page (checked with a real
    login: libproxy → homepage login → Primo PDS → homepage → libproxy → publisher)."""
    return (
        host == "libproxy.snu.ac.kr"
        or (host == "lib.snu.ac.kr" and path.startswith(("/login", "/passni/")))
        or (host == "snu-primo.hosted.exlibrisgroup.com" and path.startswith("/pds"))
        or host == "apac-pds.hosted.exlibrisgroup.com"
    )


def _library_home_session() -> None:
    """Take the SSO login over into the library homepage's own login, over HTTP."""
    bound = sso.current()
    opened_from = bound.require_saved()
    cookies = sso.enter(sso.LIB_HOME, list(bound.cookies or []))
    paths.merge_site_cookies(cookies, sso.LIB_HOME.hosts, opened_from=opened_from)


def _library_cookie(c: Any) -> bool:
    host = str(c.get("domain") or "").lower().lstrip(".") if isinstance(c, dict) else ""
    return host in ("lib.snu.ac.kr", "libproxy.snu.ac.kr") or host.endswith(".libproxy.snu.ac.kr")


def _load_login_into(browser: Any) -> str:
    """Put the saved login into the browser; returns that login's fingerprint for
    `_keep_library_cookies`. A browser that refuses it is a browser problem, not a lost login."""
    bound = sso.current()
    state = bound.saved_state()  # read once: checked as this action's login, then handed to the browser
    if not state.get("cookies"):
        # nothing saved: a guest, with whatever an earlier login left in the browser cleared first
        with paths.private_temp_json({"cookies": [], "origins": []}) as empty:
            if not browser.load_state(empty):
                raise auth.BrowserUnavailableError("브라우저에 남은 쿠키를 지우지 못했어. 잠시 뒤 다시 해 줘.")
        return ""
    with paths.private_temp_json({"cookies": state.get("cookies") or [], "origins": state.get("origins") or []}) as checked:
        if not browser.load_state(checked):
            raise auth.BrowserUnavailableError("브라우저가 저장된 로그인을 받지 못했어. 로그인은 그대로니 잠시 뒤 다시 해 줘.")
    return bound.hold()


def _keep_library_cookies(browser: Any, opened_from: str) -> None:
    """Keep the browser's library homepage and off-campus proxy sessions for next time (and for the
    HTTP download right after). Nothing else of the browser is written back, and only into the
    login they were opened with."""
    # the proxied page's own cookies are the ones the HTTP download right after needs; read without a
    # full state dump (the server browser stops answering for ~30 s after one)
    got = browser.page_cookies() if hasattr(browser, "page_cookies") else None
    if not got:
        return
    cookies = [
        {k: c.get(k) for k in ("name", "value", "domain", "path", "expires", "secure", "httpOnly", "sameSite") if k in c}
        for c in got if isinstance(c, dict)
    ]
    cookies = [c for c in cookies if _library_cookie(c)]
    hosts = {str(c.get("domain") or "").lower().lstrip(".") for c in cookies} | {"lib.snu.ac.kr", "libproxy.snu.ac.kr"}
    try:
        paths.merge_site_cookies(cookies, hosts, opened_from=opened_from)
    except sso.LoginChanged:
        pass  # another login was saved meanwhile: these sessions belong to the old one


def _reader_record() -> Path:
    return paths.get_data_dir() / "reader_session.json"


def _homepage_signed_out(browser: Any, host: str, path: str) -> bool:
    """The homepage login page without its hand-off script: its own login has ended and it waits for
    a click on "통합 로그인", which no page does by itself."""
    if host != "lib.snu.ac.kr" or not path.startswith("/login"):
        return False
    try:
        return browser.eval_js(
            "typeof gourl === 'undefined' && !!document.querySelector('a[href*=\"spLogin.php\"]')"
        ) is True
    except security.SecurityPolicyError:
        raise
    except Exception:  # noqa: BLE001 - unreadable: keep waiting, the SSO judges at the end
        return False


def _open_library_page(browser: Any, url: str, site_name: str) -> str:
    """Open a library page (through the off-campus proxy, too) with the saved login.

    The proxy asks the library homepage, whose own login can end while the SSO lives on; only then
    is the homepage signed in again over HTTP and the page reopened."""
    browser.open_url(url, wait_sec=3.5)
    if not _is_proxy_url(url):
        return sso.settle_browser(browser, site_name, wait=browser.wait, handoff=_library_handoff)
    got = sso.settle_browser(
        browser, site_name, wait=browser.wait, handoff=_library_handoff, stuck=_homepage_signed_out, stuck_ok=True
    )
    if got:
        return got
    _library_home_session()
    _load_login_into(browser)
    browser.open_url(url, wait_sec=3.5)
    return sso.settle_browser(browser, site_name, wait=browser.wait, handoff=_library_handoff)


def _library_resolve_raw(target: str) -> dict[str, Any]:
    """Internal resolver preserving live download/verifier URLs for `library_download` & `library_web_view`."""
    t = target.strip()
    if "docid=" in t and "primo-explore/fulldisplay" in t:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(t).query)
        if qs.get("docid"):
            t = qs["docid"][0]

    direct_urls: list[str] = []
    title = ""
    rec_info: dict[str, Any] | None = None

    if re.match(r"^https?://", t, re.I):
        security.validate_external_url(t)
        direct_urls.append(t)
    else:
        rec_info = fetch_record_by_id(t)
        if not rec_info:
            raise RuntimeError(f"자료 '{t}'를 중앙도서관 목록에서 찾지 못했어.")
        title = rec_info["title"]
        for u in rec_info["online_links"]:
            try:
                security.validate_external_url(u)
                direct_urls.append(u)
            except Exception:
                continue
        for ures in rec_info["uresolver_links"]:
            try:
                final_u, body = _safe_http_get_text(ures, timeout=10)
                if final_u and "uresolver" not in final_u and final_u not in direct_urls:
                    direct_urls.append(final_u)
                for m in re.findall(
                    r'https?://libproxy\.snu\.ac\.kr/link\.n2s\?url=[^\s"\'<>]+', body
                ):
                    cm = html_lib.unescape(m)
                    if cm not in direct_urls:
                        direct_urls.append(cm)
            except Exception:
                continue
        if not direct_urls:
            direct_urls.append(rec_info["url"])

    proxied_urls = [_to_snu_proxy_url(u) for u in direct_urls]
    return {
        "ok": True,
        "input": target,
        "title": title,
        "record": rec_info,
        "direct_urls": direct_urls,
        "access_urls": proxied_urls,
    }


def library_resolve(target: str) -> dict[str, Any]:
    """Public/tool resolver returning recursively redacted URLs across `input`, `record`, and links."""
    out = security.deep_sanitize_output(_library_resolve_raw(target))
    assert isinstance(out, dict)
    return out


def library_proxy(url: str) -> dict[str, Any]:
    target = url.strip()
    if not re.match(r"^https?://", target, re.I):
        target = "https://" + target
    security.validate_external_url(target)
    return {
        "ok": True,
        "original": security.sanitize_url_for_remote(target),
        "proxied": security.sanitize_url_for_remote(_to_snu_proxy_url(target)),
    }


def library_domestic(
    query: str, *, platform: str = "all", limit: int = 5
) -> dict[str, Any]:
    kw = query.strip()
    enc = urllib.parse.quote(kw)
    clamped_limit = max(1, min(int(limit), 20))
    results: dict[str, Any] = {}

    if platform in ("all", "bookcube"):
        u = f"https://snu.bookcube.biz/FxLibrary/product/list/?searchType=search&keyword={enc}"
        try:
            _, html = _safe_http_get_text(u, timeout=10)
            titles = []
            for m in re.findall(
                r'<a[^>]+href=["\']([^"\']*product/view[^"\']*|\s*javascript:goView\([^)]*)["\'][^>]*>(.*?)</a>',
                html,
                re.S,
            ):
                t = clean_pnx_text(m[1])
                if t and len(t) > 1:
                    full = (
                        u
                        if m[0].strip().startswith("javascript:")
                        else (m[0] if m[0].startswith("http") else "https://snu.bookcube.biz" + m[0])
                    )
                    entry = {"title": t, "url": full}
                    if entry not in titles:
                        titles.append(entry)
            results["bookcube"] = {"search_url": u, "items": titles[:clamped_limit]}
        except Exception as e:
            results["bookcube"] = {"search_url": u, "error": security.sanitize_error_text(str(e)), "items": []}

    if platform in ("all", "yes24"):
        u = f"https://snu.yes24library.com/search/?srch_order=total&src_key={enc}"
        try:
            _, html = _safe_http_get_text(u, timeout=10)
            titles = []
            for m in re.findall(
                r'<a[^>]+href=["\'](/ebook/detail/\?goods_id=\d+[^"\']*)["\'][^>]*>(.*?)</a>',
                html,
                re.S,
            ):
                t = clean_pnx_text(m[1])
                if t and len(t) > 1 and t not in ("상세보기", "미리보기"):
                    entry = {"title": t, "url": "https://snu.yes24library.com" + m[0]}
                    if entry not in titles:
                        titles.append(entry)
            results["yes24"] = {"search_url": u, "items": titles[:clamped_limit]}
        except Exception as e:
            results["yes24"] = {"search_url": u, "error": security.sanitize_error_text(str(e)), "items": []}

    if platform in ("all", "kyobo"):
        search_u = f"https://snu.dkyobobook.co.kr/search/searchList.ink?schTxt={enc}"
        try:
            kyobo_primo = library_search(f"{kw} 교보문고", search_type="ebooks", limit=clamped_limit)
            k_items = [
                {
                    "title": it["title"],
                    "url": (it["online_links"][0] if it["online_links"] else it["url"]),
                }
                for it in kyobo_primo.get("items", [])
                if "dkyobobook" in " ".join(it.get("online_links", [])) or "교보" in it.get("publisher", "")
            ]
            results["kyobo"] = {"search_url": search_u, "items": k_items[:clamped_limit]}
        except Exception as e:
            results["kyobo"] = {"search_url": search_u, "error": security.sanitize_error_text(str(e)), "items": []}

    return {"ok": True, "query": kw, "platforms": results}


def _check_room_open_status(
    open_t: str,
    close_t: str,
    cur_hhmm: int,
    *,
    prev_open_t: str | None = None,
    prev_close_t: str | None = None,
) -> str:
    p_open = open_t if prev_open_t is None else prev_open_t
    p_close = close_t if prev_close_t is None else prev_close_t
    if p_open and p_close and p_open != "-" and p_close != "-":
        try:
            pst = int(p_open.replace(":", ""))
            pen = int(p_close.replace(":", ""))
            if pst > pen and cur_hhmm <= pen:
                return "운영 중"
        except ValueError:
            pass

    if not open_t or not close_t or open_t == "-" or close_t == "-":
        return "휴실/안내확인"
    if open_t == "00:00" and close_t in ("00:00", "24:00"):
        return "24시간 운영 중"
    try:
        st = int(open_t.replace(":", ""))
        en = int(close_t.replace(":", ""))
        if cur_hhmm < st:
            return "운영 전"  # today's opening is still ahead; last night's late hours were checked above
        if st <= en:
            return "운영 중" if cur_hhmm <= en else "운영 종료"
        return "운영 중"
    except ValueError:
        return "안내확인"


def library_hours(*, branch: str = "") -> dict[str, Any]:
    _, day_raw = _safe_http_get_text("https://lib.snu.ac.kr/restapi/getdaytype/", timeout=10)
    m_json = re.search(r"\{.*\}", day_raw)
    day_info = json.loads(m_json.group(0)) if m_json else {"daytype": "0", "dayname": "평일"}
    day_type = int(day_info.get("daytype") or 0)

    _, front_html = _safe_http_get_text("https://lib.snu.ac.kr/", timeout=12)
    branches_out: list[dict[str, Any]] = []
    now_kst = clock.now()
    cur_hhmm = now_kst.hour * 100 + now_kst.minute
    prev_weekday = (now_kst.date() - dt.timedelta(days=1)).weekday()
    prev_day_type = 1 if prev_weekday == 5 else (2 if prev_weekday == 6 else 0)
    parse_ok = False

    marker = "var libParams ="
    pos = front_html.find(marker)
    if pos != -1:
        script_chunk = front_html[pos + len(marker) : pos + len(marker) + 40000].lstrip()
        try:
            params_obj, _ = json.JSONDecoder().raw_decode(script_chunk)
            libs = json.loads(params_obj.get("lib_info", "[]"))
            parse_ok = bool(libs)
            sel_pos = front_html.find("library-select")
            sel_chunk = front_html[sel_pos : sel_pos + 3000] if sel_pos != -1 else ""
            opt_names = {
                int(val): clean_pnx_text(label)
                for val, label in re.findall(
                    r'<option[^>]+value=["\'](\d+)["\'][^>]*>(.*?)</option>',
                    sel_chunk,
                    re.S,
                )
            }
            for idx, lib in enumerate(libs):
                bname = opt_names.get(idx) or lib.get("name") or f"도서관 {idx + 1}"
                if branch and branch.strip().lower() not in bname.lower():
                    continue
                arch_arr = lib.get("archiving_room") or [{}]
                read_arr = lib.get("reading_room") or [{}]
                arch = arch_arr[min(day_type, len(arch_arr) - 1)]
                read = read_arr[min(day_type, len(read_arr) - 1)]
                prev_arch = arch_arr[min(prev_day_type, len(arch_arr) - 1)]
                prev_read = read_arr[min(prev_day_type, len(read_arr) - 1)]
                a_open, a_close = arch.get("open", ""), arch.get("close", "")
                r_open, r_close = read.get("open", ""), read.get("close", "")
                branches_out.append(
                    {
                        "name": bname,
                        "archive_hours": f"{a_open} - {a_close}".strip(" -"),
                        "archive_status": _check_room_open_status(
                            a_open,
                            a_close,
                            cur_hhmm,
                            prev_open_t=prev_arch.get("open", ""),
                            prev_close_t=prev_arch.get("close", ""),
                        ),
                        "reading_hours": f"{r_open} - {r_close}".strip(" -"),
                        "reading_status": _check_room_open_status(
                            r_open,
                            r_close,
                            cur_hhmm,
                            prev_open_t=prev_read.get("open", ""),
                            prev_close_t=prev_read.get("close", ""),
                        ),
                        "tel": lib.get("tel", ""),
                        "address": lib.get("address", ""),
                        "url": lib.get("link", ""),
                    }
                )
        except Exception:
            parse_ok = False

    today_raw = str(day_info.get("today") or "").strip()
    # The library API answers `YYYYMMDD`; show it as `YYYY-MM-DD` like every other date in this tool.
    today_s = (
        f"{today_raw[:4]}-{today_raw[4:6]}-{today_raw[6:]}"
        if re.fullmatch(r"20\d{6}", today_raw)
        else (today_raw or now_kst.strftime("%Y-%m-%d"))
    )

    return {
        "ok": parse_ok,
        "today": today_s,
        "day_name": day_info.get("dayname"),
        "is_holiday": day_info.get("holiday_yn") == "1",
        "checked_at_kst": now_kst.strftime("%Y-%m-%d %H:%M"),
        "branches": branches_out,
    }


def library_facilities() -> dict[str, Any]:
    url = "https://lib.snu.ac.kr/using/places-carrel/places/"
    _, html = _safe_http_get_text(url, timeout=10)
    items: list[dict[str, str]] = []
    for href, label in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S):
        t = clean_pnx_text(label)
        if any(
            k in t
            for k in ("스터디룸", "미디어플렉스", "열람실", "캐럴", "세미나", "시설", "예약", "관정")
        ) and not href.startswith("#"):
            # WordPress writes `&` in hrefs as `&#038;`; decode it so the link opens as-is.
            full = urllib.parse.urljoin(url, html_lib.unescape(href))
            entry = {"name": t, "url": full}
            if entry not in items:
                items.append(entry)
    return {"ok": True, "portal_url": url, "facilities": items[:25]}


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _has_primo_error_fields(res: dict[str, Any]) -> bool:
    for key in ("error", "errorMessage", "errormessage", "failReason", "failreason"):
        val = res.get(key)
        if val is True or (val not in (None, False, 0) and str(val).strip()):
            return True
    return False


def _extract_primo_error_message(res: Any, default_msg: str) -> str:
    if not isinstance(res, dict):
        return default_msg
    for key in ("error", "errorMessage", "errormessage", "failReason", "failreason", "message", "reply-text"):
        val = res.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return default_msg


def _is_primo_query_ok(res: Any) -> bool:
    """Validate read-only Primo `myaccount` query responses."""
    if not isinstance(res, dict) or _has_primo_error_fields(res):
        return False
    st = str(res.get("status") or "").strip().lower()
    rc = str(res.get("reply-code") or "").strip()
    if st in ("error", "fail", "failed", "nok"):
        return False
    if rc and rc != "0000":
        return False
    if st == "ok" or rc == "0000":
        return True
    return (not st) and (not rc) and isinstance(res.get("data"), dict)


def _is_primo_mutation_ok(res: Any) -> bool:
    """Require EXPLICIT positive confirmation (`status == 'ok'` or `reply-code == '0000'`) and zero error fields."""
    if not isinstance(res, dict) or _has_primo_error_fields(res):
        return False
    st = str(res.get("status") or "").strip().lower()
    rc = str(res.get("reply-code") or "").strip()
    if st in ("error", "fail", "failed", "nok"):
        return False
    if rc and rc != "0000":
        return False
    return st == "ok" or rc == "0000"


def _assert_primo_account_ok(res: Any, default_msg: str) -> dict[str, Any]:
    if not _is_primo_query_ok(res):
        raise RuntimeError(_extract_primo_error_message(res, default_msg))
    assert isinstance(res, dict)
    return res


def _extract_primo_loan_items(res: dict[str, Any]) -> list[dict[str, Any]]:
    data = res.get("data")
    if not isinstance(data, dict):
        return []
    loans_node = data.get("loans")
    if isinstance(loans_node, list):
        return [x for x in loans_node if isinstance(x, dict)]
    if isinstance(loans_node, dict):
        if "loan" in loans_node:
            return as_list(loans_node, "loan")
        if any(k in loans_node for k in ("loanid", "renewed", "title", "duedate")):
            return [loans_node]
    return []


def fetch_loans(loan_type: str = "active", limit: int = 50) -> list[dict[str, Any]]:
    clamped = max(1, min(int(limit), 100))
    res = _assert_primo_account_ok(
        auth.authed_primo_call(
            f"myaccount/loans?bulk={clamped}&lang=ko_KR&offset=1&type={loan_type}"
        ),
        "대출 목록을 조회하지 못했어.",
    )
    raw_loans = _extract_primo_loan_items(res)
    parsed: list[dict[str, Any]] = []
    for item in raw_loans:
        due_fmt, d_day = parse_due_days(str(item.get("duedate", "")))
        ret_fmt, _ = parse_due_days(str(item.get("returndate", "")))
        renew_flag = str(item.get("renew", "")).upper()
        statuses = item.get("renewstatuses", {})
        reasons = statuses.get("renewstatus") if isinstance(statuses, dict) else []
        if isinstance(reasons, str):
            reasons = [reasons]
        parsed.append(
            {
                "loan_id": str(item.get("loanid", "")),
                "title": clean_pnx_text(item.get("title")),
                "author": clean_pnx_text(item.get("author")),
                "due_date": due_fmt or str(item.get("duedate", "")),
                "due_hour": str(item.get("duehour", "")),
                "days_left": d_day,
                "return_date": ret_fmt or str(item.get("returndate", "")),
                "renewable": renew_flag == "Y",
                "renew_reason": ", ".join(str(r) for r in (reasons or []) if r),
                "location": " ".join(
                    x
                    for x in (
                        str(item.get("mainlocationname") or item.get("mainlocation") or "").strip(),
                        str(item.get("sublocationname") or item.get("sublocation") or "").strip(),
                    )
                    if x
                ),
                "call_number": str(item.get("callnumber", "")).strip(),
                "status": str(item.get("loanstatus", "")).strip(),
            }
        )
    return parsed


def library_status() -> dict[str, Any]:
    loans = fetch_loans("active")
    counters_res = _assert_primo_account_ok(
        auth.authed_primo_call("myaccount/counters?lang=ko_KR"),
        "도서관 계정 요약 정보를 조회하지 못했어.",
    )
    actions = as_list((counters_res.get("data") or {}).get("listofactions"), "action")
    counts = {str(a.get("type", "")): _safe_int(a.get("value"), 0) for a in actions}
    fines_res = _assert_primo_account_ok(
        auth.authed_primo_call("myaccount/fines?lang=ko_KR&vid=82SNU"),
        "연체·요금 정보를 조회하지 못했어.",
    )
    fines = as_list((fines_res.get("data") or {}).get("fines"), "fine")
    blocks_res = _assert_primo_account_ok(
        auth.authed_primo_call("myaccount/blocks_messages?lang=ko_KR"),
        "제재·알림 정보를 조회하지 못했어.",
    )
    blocks = as_list((blocks_res.get("data") or {}).get("blocksmessages"), "blockmessage")

    cached = paths.read_private_json(paths.auth_file()) or {}
    payload = auth.decode_jwt_payload(cached.get("jwt", ""))
    # the name must be the student whose counts were read just above (an unsaved pass has no name to give)
    if payload.get("user"):
        sso.current().hold_value("library_user", str(payload["user"]))
    user_name = payload.get("userName", "로그인 사용자")
    return {
        "ok": True,
        "user_name": user_name,
        "active_loans_count": len(loans),
        "history_loans_count": counts.get("HistoryLoans", 0),
        "requests_count": counts.get("Requests", 0),
        "fines_count": counts.get("Fines", len(fines)),
        "blocks_count": len(blocks),
        "active_loans": loans,
        "fines": fines,
        "blocks": blocks,
    }


def library_loans(*, history: bool = False, limit: int = 50) -> dict[str, Any]:
    kind = "history" if history else "active"
    loans = fetch_loans(kind, limit=limit)
    return {"ok": True, "type": kind, "count": len(loans), "loans": loans}


def _classify_primo_item_renewal(item: dict[str, Any]) -> str:
    """Return `'succeeded'`, `'failed'`, or `'unknown'` for an individual loan item."""
    if not isinstance(item, dict):
        return "failed"
    if _has_primo_error_fields(item):
        return "failed"

    raw_renewed = item.get("renewed")
    if raw_renewed is False or (isinstance(raw_renewed, (int, float)) and raw_renewed == 0):
        return "failed"
    if isinstance(raw_renewed, str) and raw_renewed.strip().upper() in (
        "N",
        "NO",
        "FALSE",
        "0",
        "F",
        "FAIL",
        "FAILED",
    ):
        return "failed"

    statuses_obj = item.get("renewstatuses")
    nested_reasons = ""
    if isinstance(statuses_obj, dict):
        rs = statuses_obj.get("renewstatus")
        nested_reasons = " ".join(rs) if isinstance(rs, list) else str(rs or "")

    status_txt = " ".join(
        [
            str(item.get("loanstatus") or ""),
            str(item.get("renewstatus") or ""),
            str(item.get("message") or ""),
            nested_reasons,
        ]
    ).lower()
    if re.search(
        r"\b(?:unsuccessful|not\b|cannot|can't|couldn't|unable|denied|reject(?:ed)?|fail(?:ed|ure)?|error|invalid)\b",
        status_txt,
        re.I,
    ) or any(
        neg in status_txt
        for neg in (
            "연장불가",
            "연장 불가",
            "연장실패",
            "연장 실패",
            "갱신불가",
            "갱신 불가",
            "갱신실패",
            "갱신 실패",
            "되지 않",
            "않았",
            "할 수 없",
            "수 없습",
            "없습니다",
            "못했",
            "못함",
            "불가",
            "실패",
            "초과",
            "거부",
            "만료",
            "안됨",
            "안 됨",
        )
    ):
        return "failed"

    if (
        raw_renewed is True
        or (isinstance(raw_renewed, int) and raw_renewed == 1)
        or (isinstance(raw_renewed, str) and raw_renewed.strip().upper() in ("Y", "YES", "P", "TRUE", "1"))
    ):
        return "succeeded"

    if re.search(r"\b(?:renewed|succeeded|successful)\b", status_txt, re.I) or any(
        pos in status_txt
        for pos in ("연장 완료", "연장완료", "연장됨", "연장성공", "연장 성공", "갱신 완료", "갱신완료", "갱신됨")
    ):
        return "succeeded"

    return "unknown"


def library_renew(*, renew_all: bool = False, target: str = "") -> dict[str, Any]:
    active_loans = fetch_loans("active")
    if not active_loans:
        return {
            "ok": True,
            "status": "no_active_loans",
            "message": "현재 대출 중인 도서가 없어.",
            "results": [],
        }

    requested_loan_id = ""
    if renew_all:
        res = auth.authed_primo_call(
            "myaccount/renew_all_loans?lang=ko_KR",
            method="POST",
            body={"lang": "ko_KR"},
        )
    else:
        if not target:
            raise security.InputValidationError(
                "연장할 도서 번호(1, 2...), 대출 ID, 또는 전체 연장 옵션을 지정해 줘."
            )
        target_id = target.strip()
        if target_id.isdigit() and 1 <= int(target_id) <= len(active_loans):
            target_id = active_loans[int(target_id) - 1]["loan_id"]
        requested_loan_id = str(target_id).strip()
        res = auth.authed_primo_call(
            "myaccount/renew_loans?lang=ko_KR",
            method="POST",
            body={"id": requested_loan_id},
        )

    api_ok = _is_primo_mutation_ok(res)
    renewed_items = _extract_primo_loan_items(res) if isinstance(res, dict) else []

    if not api_ok or not renewed_items:
        err = _extract_primo_error_message(
            res, "반납 기한 연장에 실패했어(연장 불가 도서이거나 서버가 요청을 거부했어)."
        )
        return {
            "ok": False,
            "status": "failed",
            "renewed_count": 0,
            "failed_count": len(renewed_items),
            "error": err,
            "message": err,
            "results": renewed_items,
        }

    target_items = renewed_items
    if not renew_all and requested_loan_id:
        items_with_id = [it for it in renewed_items if str(it.get("loanid") or "").strip()]
        if items_with_id:
            target_items = [
                it for it in items_with_id if str(it.get("loanid") or "").strip() == requested_loan_id
            ]
            if not target_items:
                err = f"요청한 대출 ID({requested_loan_id})와 일치하는 연장 결과를 응답에서 찾지 못했어. `snu library loans`로 확인해 줘."
                return {
                    "ok": False,
                    "status": "pending_verification",
                    "renewed_count": 0,
                    "failed_count": 0,
                    "unconfirmed_count": 1,
                    "error": err,
                    "message": err,
                    "results": renewed_items,
                }
        elif len(renewed_items) != 1:
            err = "단건 연장 응답에서 대상 도서 ID를 식별할 수 없어. `snu library loans`로 확인해 줘."
            return {
                "ok": False,
                "status": "pending_verification",
                "renewed_count": 0,
                "failed_count": 0,
                "unconfirmed_count": len(renewed_items),
                "error": err,
                "message": err,
                "results": renewed_items,
            }

    outcomes = [_classify_primo_item_renewal(it) for it in target_items]
    succeeded_count = sum(1 for o in outcomes if o == "succeeded")
    failed_count = sum(1 for o in outcomes if o == "failed")
    unknown_count = sum(1 for o in outcomes if o == "unknown")

    if succeeded_count == 0:
        if failed_count > 0:
            err = "요청한 도서가 연장되지 않았어(연장 횟수 초과, 예약 도서, 또는 거부 상태 확인 필요)."
            st_label = "failed"
        else:
            err = "도서관 응답에서 연장 성공 여부를 확정할 수 없어. `snu library loans`로 반납 기한을 확인해 줘."
            st_label = "pending_verification"
        return {
            "ok": False,
            "status": st_label,
            "renewed_count": 0,
            "failed_count": failed_count,
            "unconfirmed_count": unknown_count,
            "error": err,
            "message": err,
            "results": renewed_items,
        }

    return {
        "ok": True,
        "status": "confirmed" if (failed_count == 0 and unknown_count == 0) else "partial",
        "renewed_count": succeeded_count,
        "failed_count": failed_count,
        "unconfirmed_count": unknown_count,
        "results": renewed_items,
    }


def library_requests(*, cancel_id: str = "", cancel_type: str = "hold") -> dict[str, Any]:
    if cancel_id:
        res = auth.authed_primo_call(
            "myaccount/cancel_requests?lang=ko_KR",
            method="POST",
            body={"id": cancel_id, "type": cancel_type},
        )
        if not _is_primo_mutation_ok(res):
            err = _extract_primo_error_message(res, f"신청({cancel_id}) 취소 성공 여부를 확인하지 못했어.")
            return {
                "ok": False,
                "status": "failed",
                "cancelled_id": cancel_id,
                "error": err,
                "response": res,
            }
        return {
            "ok": True,
            "status": "confirmed",
            "cancelled_id": cancel_id,
            "response": res,
        }

    res = _assert_primo_account_ok(
        auth.authed_primo_call("myaccount/requests?lang=ko_KR&vid=82SNU"),
        "예약·신청 내역을 조회하지 못했어.",
    )
    data = res.get("data") or {}
    categories = [
        ("holds", "hold"),
        ("acqs", "acq"),
        ("ills", "ill"),
        ("photocopies", "photocopy"),
        ("bookings", "booking"),
    ]
    collected: dict[str, list[dict[str, Any]]] = {}
    total = 0
    for outer, inner in categories:
        arr = as_list(data.get(outer), inner)
        collected[outer] = arr
        total += len(arr)
    return {"ok": True, "total": total, "requests": collected}


def _hold_key(h: dict[str, Any]) -> str:
    for k in ("requestid", "holdid", "id", "mmsid", "recordid"):
        v = str(h.get(k) or "").strip()
        if v:
            return f"{k}:{v}"
    return f"title:{clean_pnx_text(h.get('title'))}:{h.get('requestdate', '')}"


def _normalize_snu_record_id(raw_id: str) -> str:
    s = raw_id.strip().lower()
    if s.startswith("82snu_inst"):
        return s[len("82snu_inst") :].lstrip("_:")
    return s


def _hold_matches_record(h: dict[str, Any], rec: dict[str, Any]) -> bool:
    rid = rec["record_id"].strip().lower()
    norm_rid = _normalize_snu_record_id(rid)
    id_candidates = [
        str(h.get(k) or "").strip().lower()
        for k in ("recordid", "docid", "mmsid", "ilsid")
        if str(h.get(k) or "").strip()
    ]
    if id_candidates:
        return any(
            cid == rid or _normalize_snu_record_id(cid) == norm_rid
            for cid in id_candidates
        )
    rec_title = re.sub(r"\W+", "", rec.get("title") or "").lower()
    hold_title = re.sub(r"\W+", "", clean_pnx_text(h.get("title"))).lower()
    return bool(rec_title and hold_title and rec_title == hold_title)


def _assert_on_expected_record_page(browser: Any, expected_record_id: str) -> None:
    cur_u = browser.get_url()
    parsed = urllib.parse.urlparse(cur_u)
    host = (parsed.hostname or "").lower()
    if host not in ("snu-primo.hosted.exlibrisgroup.com", "lib.snu.ac.kr", "library.snu.ac.kr"):
        raise RuntimeError(f"예약 화면 도메인이 예상과 달라 작업을 중단했어: {host}")
    expected_lower = expected_record_id.strip().lower()
    qs = urllib.parse.parse_qs(parsed.query)
    if qs.get("docid"):
        if not any(v.strip().lower() == expected_lower for v in qs["docid"]):
            raise RuntimeError("현재 브라우저 탭의 docid가 요청한 도서 ID와 정확히 일치하지 않아 제출을 중단했어.")
        return
    path_segments = [urllib.parse.unquote(seg).strip().lower() for seg in parsed.path.split("/") if seg]
    if expected_lower not in path_segments:
        raise RuntimeError("현재 브라우저 탭의 도서 ID가 요청한 도서와 일치하지 않아 제출을 중단했어.")


def library_hold(record_id: str, *, submit: bool = False) -> dict[str, Any]:
    """Strict hold inspection & request on an exact library record_id."""
    auth.get_user_jwt(force_refresh=False)
    rec = fetch_record_by_id(record_id, strict=True)
    if not rec:
        raise RuntimeError(f"정확히 일치하는 도서 ID '{record_id}'를 찾지 못했어.")

    before_holds = (library_requests().get("requests") or {}).get("holds") or []
    before_keys = {_hold_key(h) for h in before_holds}

    with paths.browser_operation_lock():
        browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
        try:
            opened_from = _load_login_into(browser)
            browser.open_url(rec["url"], wait_sec=4.0)
            _assert_on_expected_record_page(browser, rec["record_id"])
            js_probe = r"""
            (() => {
              const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
              const found = [];
              for (const d of docs) {
                for (const el of d.querySelectorAll('button, a, input[type="submit"]')) {
                  const t = (el.innerText || el.value || '').trim();
                  if (/^(도서\s*)?예약(하기|\s*신청)?$|^Hold$|^Request$/i.test(t) && el.offsetParent !== null) {
                    found.push(t);
                  }
                }
              }
              return JSON.stringify(found.slice(0, 10));
            })()
            """
            btns_raw = browser.eval_js(js_probe.strip())
            buttons = (
                json.loads(btns_raw)
                if isinstance(btns_raw, str) and btns_raw.startswith("[")
                else []
            )
            if not submit:
                return {
                    "ok": True,
                    "status": "inspected",
                    "submitted": False,
                    "holdable": bool(buttons),
                    "record_id": rec["record_id"],
                    "title": rec["title"],
                    "holdings": rec["holdings"],
                    "detected_hold_buttons": buttons,
                }
            if not buttons:
                err = "예약 가능한 버튼이 표시되지 않아(현재 서가에 대출 가능한 권수가 있거나 예약 대상 도서가 아님)."
                return {
                    "ok": False,
                    "status": "failed",
                    "submitted": False,
                    "record_id": rec["record_id"],
                    "title": rec["title"],
                    "error": err,
                    "message": err,
                }

            _assert_on_expected_record_page(browser, rec["record_id"])
            js_open_form = r"""
            (() => {
              const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
              for (const d of docs) {
                const btn = Array.from(d.querySelectorAll('button, a, input[type="submit"]')).find(
                  e => /^(도서\s*)?예약(하기|\s*신청)?$|^Hold$|^Request$/i.test((e.innerText || e.value || '').trim()) && e.offsetParent !== null
                );
                if (btn) { btn.click(); return (btn.innerText || btn.value || '').trim(); }
              }
              return '';
            })()
            """
            step1 = str(browser.eval_js(js_open_form.strip(), mutating=True) or "")
            if not step1:
                err = "예약 신청 양식 열기 버튼을 누르지 못했어."
                return {
                    "ok": False,
                    "status": "failed",
                    "submitted": False,
                    "record_id": rec["record_id"],
                    "title": rec["title"],
                    "error": err,
                }
            browser.wait(2.5)

            _assert_on_expected_record_page(browser, rec["record_id"])
            js_confirm = r"""
            (() => {
              const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
              for (const d of docs) {
                const btn = Array.from(d.querySelectorAll('button[type="submit"], input[type="submit"], button.md-primary')).find(
                  e => /예약|신청|제출|Send|Submit|Request/i.test((e.innerText || e.value || '').trim()) && e.offsetParent !== null
                );
                if (btn) { btn.click(); return (btn.innerText || btn.value || '').trim(); }
              }
              return '';
            })()
            """
            step2 = str(browser.eval_js(js_confirm.strip(), mutating=True) or "")
            if not step2:
                err = "예약 양식의 최종 제출 버튼을 찾지 못해 신청이 완료되지 않았어."
                return {
                    "ok": False,
                    "status": "failed",
                    "submitted": False,
                    "record_id": rec["record_id"],
                    "title": rec["title"],
                    "step1_clicked": step1,
                    "error": err,
                }
            browser.wait(2.0)
            _keep_library_cookies(browser, opened_from)
        finally:
            browser.close()

    verified = False
    for attempt in range(3):
        after_holds = (library_requests().get("requests") or {}).get("holds") or []
        new_holds = [h for h in after_holds if _hold_key(h) not in before_keys]
        if any(_hold_matches_record(h, rec) for h in new_holds):
            verified = True
            break
        if attempt < 2:
            time.sleep(1.5)

    if verified:
        return {
            "ok": True,
            "submitted": True,
            "status": "confirmed",
            "record_id": rec["record_id"],
            "title": rec["title"],
            "step1_clicked": step1,
            "step2_clicked": step2,
        }
    err = "예약 제출 버튼은 눌렀으나 신청 내역에서 해당 도서의 신규 예약이 아직 확인되지 않았어. `snu library requests`로 확인해 줘."
    return {
        "ok": False,
        "submitted": True,
        "status": "pending_verification",
        "error": err,
        "record_id": rec["record_id"],
        "title": rec["title"],
        "step1_clicked": step1,
        "step2_clicked": step2,
    }


# ---------------------------------------------------------------------------
# 원문 PDF 다운로드 · 목차 탐색 · 페이지 열람 · 웹 열람기
# ---------------------------------------------------------------------------
_StrictHostCookiePolicy = auth.StrictHostCookiePolicy


def _build_cookie_opener() -> urllib.request.OpenerDirector:
    state = sso.current().saved_state()  # read once: checked as this action's login, then used
    return auth.build_cookie_opener_from_cookies(list(state.get("cookies") or []))


def _normalize_known_pdf_url(url: str) -> str:
    m = re.match(r"^https?://arxiv\.org/abs/([^\s?#]+)", url, re.I)
    if m:
        return f"https://arxiv.org/pdf/{m.group(1).removesuffix('.pdf')}.pdf"
    m2 = re.match(r"^https?://openreview\.net/forum\?id=([A-Za-z0-9_-]+)", url, re.I)
    if m2:
        return f"https://openreview.net/pdf?id={m2.group(1)}"
    return url


def _extract_pdf_candidates_from_html(
    html: str, base_url: str, *, max_candidates: int = 6
) -> list[str]:
    candidates: list[str] = []
    seen_raw: set[str] = set()
    for pat in (
        r'<meta[^>]+name=["\']citation_pdf_url["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']citation_pdf_url["\']',
        r'(/public_resource/pdf/[^\s"\'+<>]+\.pdf)',
        r'href=["\']([^"\']*bitstreams/[^"\']+/download[^"\']*)["\']',
        r'href=["\']([^"\']*bitstream/handle/[^"\']+\.pdf[^"\']*)["\']',
        r'(?:href|src)=["\']([^"\']+\.pdf(?:\?[^"\']*)?)["\']',
        r'href=["\']([^"\']*(?:/pdf/|downloadPdf|pdfDownload)[^"\']*)["\']',
    ):
        for m in re.findall(pat, html, re.I):
            if len(candidates) >= max_candidates:
                return candidates
            raw_m = m.strip()
            if not raw_m or raw_m.startswith("javascript:") or raw_m in seen_raw:
                continue
            seen_raw.add(raw_m)
            u = urllib.parse.urljoin(base_url, raw_m)
            if u in candidates:
                continue
            try:
                security.validate_external_url(u)
            except Exception:
                continue
            candidates.append(u)
    return candidates


def _write_private_bytes_atomic(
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
                if total > MAX_PDF_DOWNLOAD_BYTES:
                    raise ValueError("PDF 파일 크기가 허용 상한(80 MB)을 초과했어.")
                f.write(chunk)
        if total <= 0:
            raise RuntimeError("빈 PDF 응답이라 저장을 중단했어.")
        if expected_length is not None and total != expected_length:
            raise RuntimeError(f"PDF 다운로드가 중간에 끊겼어 ({total}/{expected_length} bytes).")
        os.replace(tmp_path, dest)
        return total
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _try_http_pdf_download(
    opener: urllib.request.OpenerDirector,
    url: str,
    dest: Path,
    referer: str = "",
) -> tuple[bool, str, str]:
    norm_url = _normalize_known_pdf_url(url)
    security.validate_external_url(norm_url)
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "application/pdf,text/html,application/xhtml+xml,*/*;q=0.8",
    }
    safe_ref = security.safe_same_origin_referer(referer, norm_url)
    if safe_ref:
        headers["Referer"] = safe_ref
    req = urllib.request.Request(norm_url, headers=headers)
    with opener.open(req, timeout=25) as resp:
        status_code = getattr(resp, "status", None) or getattr(resp, "code", 200)
        if status_code == 206:
            raise RuntimeError("부분 응답(HTTP 206)은 전체 PDF로 저장할 수 없어.")
        final_u = resp.geturl()
        cl_hdr = resp.headers.get("Content-Length")
        declared_len: int | None = None
        if cl_hdr is not None:
            cl_s = cl_hdr.strip()
            if not (cl_s.isascii() and cl_s.isdigit()):
                raise RuntimeError(f"유효하지 않은 Content-Length 헤더야: {cl_s!r}")
            declared_len = int(cl_s)
            if declared_len <= 0:
                raise RuntimeError("원격 파일 크기가 0 바이트야.")
            if declared_len > MAX_PDF_DOWNLOAD_BYTES:
                raise ValueError("원격 파일 크기가 80 MB 상한을 초과해 다운로드를 중단했어.")
        first_chunk = resp.read(8192)
        if first_chunk.startswith(b"%PDF-") or b"%PDF-" in first_chunk[:1024]:
            idx = first_chunk.find(b"%PDF-")
            exp_pdf_len = (declared_len - idx) if (declared_len is not None and declared_len >= idx) else None

            def _stream_gen():
                yield first_chunk[idx:]
                while True:
                    buf = resp.read(65536)
                    if not buf:
                        break
                    yield buf

            _write_private_bytes_atomic(dest, _stream_gen(), expected_length=exp_pdf_len)
            return (True, final_u, "")
        rest = resp.read(512_000)
        return (False, final_u, (first_chunk + rest).decode("utf-8", "ignore"))


def library_download(
    target: str,
    *,
    out_path: str = "",
    discord_channel: str = "",
    message: str = "",
    allow_auto_webhook: bool = False,
) -> dict[str, Any]:
    resolved = _library_resolve_raw(target)
    title = resolved["title"]
    short_hash = hashlib.sha1(target.encode("utf-8")).hexdigest()[:8]
    if out_path:
        dest = security.validate_cli_pdf_output_path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        stem = sanitize_filename(title, fallback=f"snu_{short_hash}")
        dest = paths.downloads_dir() / f"{stem}_{short_hash}.pdf"
        if dest.exists() and paths.is_safe_media_file(dest):
            try:
                meta = pdf.get_pdf_info(dest)
                cached_info: dict[str, Any] = {
                    "ok": True,
                    "method": "cache",
                    "source_url": security.sanitize_url_for_remote(
                        (resolved["direct_urls"] or [""])[0]
                    ),
                    "pdf_path": str(dest),
                    "pdf_filename": dest.name,
                    **meta,
                    "title": title or meta.get("title") or dest.stem,
                }
                if _should_deliver_discord(discord_channel, allow_auto_webhook=allow_auto_webhook):
                    msg = message or f"📄 **{cached_info['title']}** ({cached_info.get('pages') or '?'}쪽, {cached_info['size_mb']} MB)"
                    cached_info["discord_delivery"] = delivery.send_to_discord_if_requested(
                        channel_id=discord_channel, message=msg, files=[dest]
                    )
                return cached_info
            except sso.SESSION_ERRORS:
                raise
            except Exception:
                pass

    opener = _build_cookie_opener()
    try_queue: list[str] = []
    for u in [*resolved["direct_urls"], *resolved["access_urls"]]:
        if u not in try_queue:
            try_queue.append(u)

    found_info: dict[str, Any] | None = None
    visited: set[str] = set()
    for u in list(try_queue):
        if u in visited:
            continue
        visited.add(u)
        try:
            ok, final_u, html = _try_http_pdf_download(opener, u, dest)
            if ok:
                meta = pdf.get_pdf_info(dest)
                found_info = {
                    "ok": True,
                    "method": "direct_http",
                    "source_url": security.sanitize_url_for_remote(final_u),
                    "pdf_path": str(dest),
                    "pdf_filename": dest.name,
                    **meta,
                    "title": title or meta.get("title") or dest.stem,
                }
                break
            for cand in _extract_pdf_candidates_from_html(html, final_u, max_candidates=6):
                if cand in visited:
                    continue
                visited.add(cand)
                try:
                    ok2, final_u2, _ = _try_http_pdf_download(opener, cand, dest, referer=final_u)
                    if ok2:
                        meta = pdf.get_pdf_info(dest)
                        found_info = {
                            "ok": True,
                            "method": "html_meta_http",
                            "source_url": security.sanitize_url_for_remote(final_u2),
                            "pdf_path": str(dest),
                            "pdf_filename": dest.name,
                            **meta,
                            "title": title or meta.get("title") or dest.stem,
                        }
                        break
                except sso.SESSION_ERRORS:
                    raise
                except Exception:
                    continue
            if found_info:
                break
        except sso.SESSION_ERRORS:
            raise
        except Exception:
            continue

    if not found_info:
        browse = (resolved["access_urls"] or resolved["direct_urls"])[:3]
        with paths.browser_operation_lock():
            browser = get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")
            try:
                opened_from = _load_login_into(browser)
                for bu in browse:
                    norm_bu = _normalize_known_pdf_url(bu)
                    security.validate_external_url(norm_bu)
                    cur_url = _open_library_page(browser, norm_bu, "도서관 교외접속")
                    find_js = r"""
                    (() => {
                      const urls = [];
                      const push = (u) => { if (u && !urls.includes(u)) urls.push(u); };
                      document.querySelectorAll('meta[name="citation_pdf_url"]').forEach(m => push(m.content));
                      document.querySelectorAll('a[href], iframe[src], embed[src]').forEach(el => {
                        const raw = el.href || el.src || '';
                        const txt = (el.innerText || el.title || el.getAttribute('aria-label') || '').toLowerCase();
                        if (/\.pdf(\?|$)/i.test(raw) || /bitstreams\/.*\/download/i.test(raw) || (raw && /\bpdf\b|원문|다운로드|download full/i.test(txt))) push(raw);
                      });
                      return JSON.stringify({ pageTitle: document.title, curUrl: location.href, candidates: urls.slice(0, 6) });
                    })()
                    """
                    probe_raw = browser.eval_js(find_js.strip())
                    _keep_library_cookies(browser, opened_from)
                    opener = _build_cookie_opener()
                    candidates = [cur_url]
                    if isinstance(probe_raw, str) and probe_raw.startswith("{"):
                        parsed = json.loads(probe_raw)
                        if not title and parsed.get("pageTitle"):
                            title = parsed["pageTitle"]
                        for c in parsed.get("candidates") or []:
                            if c not in candidates:
                                candidates.append(c)

                    for cand in candidates[:6]:
                        try:
                            security.validate_external_url(cand)
                        except sso.SESSION_ERRORS:
                            raise
                        except Exception:
                            continue
                        try:
                            ok3, final_u3, _ = _try_http_pdf_download(
                                opener, cand, dest, referer=cur_url
                            )
                            if ok3:
                                meta = pdf.get_pdf_info(dest)
                                found_info = {
                                    "ok": True,
                                    "method": "browser_session_http",
                                    "source_url": security.sanitize_url_for_remote(final_u3),
                                    "pdf_path": str(dest),
                                    "pdf_filename": dest.name,
                                    **meta,
                                    "title": title or meta.get("title") or dest.stem,
                                }
                                break
                        except sso.SESSION_ERRORS:
                            raise
                        except Exception:
                            pass

                        fetch_stream_js = f"""
                        (async () => {{
                          const MAX_B = 20 * 1024 * 1024;
                          try {{
                            const r = await fetch({json.dumps(cand)}, {{ credentials: 'include' }});
                            if (!r.ok || r.status !== 200) return '';
                            const clRaw = r.headers.get('content-length');
                            const cl = clRaw && /^[0-9]+$/.test(clRaw.trim()) ? parseInt(clRaw.trim(), 10) : 0;
                            if (cl > MAX_B || !r.body) return '';
                            const reader = r.body.getReader();
                            const chunks = [];
                            let total = 0;
                            while (true) {{
                              const {{ done, value }} = await reader.read();
                              if (done) break;
                              total += value.byteLength;
                              if (total > MAX_B) {{
                                try {{ await reader.cancel(); }} catch {{}}
                                return '';
                              }}
                              chunks.push(value);
                            }}
                            if (total < 16 || (cl > 0 && total !== cl)) return '';
                            const merged = new Uint8Array(total);
                            let off = 0;
                            for (const c of chunks) {{ merged.set(c, off); off += c.byteLength; }}
                            if (String.fromCharCode(...merged.slice(0, 5)) !== '%PDF-') return '';
                            let bin = '';
                            const step = 0x8000;
                            for (let i = 0; i < merged.length; i += step) {{
                              bin += String.fromCharCode.apply(null, merged.subarray(i, i + step));
                            }}
                            return JSON.stringify({{ finalUrl: r.url || '', b64: btoa(bin) }});
                          }} catch {{ return ''; }}
                        }})()
                        """
                        raw_fetch = browser.eval_js(fetch_stream_js.strip())
                        if isinstance(raw_fetch, str) and raw_fetch.startswith("{"):
                            fobj = json.loads(raw_fetch)
                            final_fetch_url = str(fobj.get("finalUrl") or cand)
                            security.validate_external_url(final_fetch_url)
                            b64_str = str(fobj.get("b64") or "")
                            if len(b64_str) > 20:
                                raw_bytes = base64.b64decode(b64_str)
                                if raw_bytes.startswith(b"%PDF-"):
                                    _write_private_bytes_atomic(dest, [raw_bytes])
                                    meta = pdf.get_pdf_info(dest)
                                    found_info = {
                                        "ok": True,
                                        "method": "browser_inpage_fetch",
                                        "source_url": security.sanitize_url_for_remote(final_fetch_url),
                                        "pdf_path": str(dest),
                                        "pdf_filename": dest.name,
                                        **meta,
                                        "title": title or meta.get("title") or dest.stem,
                                    }
                                    break
                    if found_info:
                        break
            finally:
                browser.close()

    if not found_info:
        raise RuntimeError(
            "직접 내려받을 수 있는 PDF 원문 파일을 찾지 못했어. "
            "웹 전용 열람기 자료라면 \ue000library_web_view\ue001\ue002(`snu library web-view`)\ue003를 사용해 봐!"
        )

    if _should_deliver_discord(discord_channel, allow_auto_webhook=allow_auto_webhook):
        msg = message or f"📄 **{found_info['title']}** ({found_info.get('pages') or '?'}쪽, {found_info['size_mb']} MB)"
        found_info["discord_delivery"] = delivery.send_to_discord_if_requested(
            channel_id=discord_channel, message=msg, files=[dest]
        )

    return found_info


def _resolve_local_or_download_pdf(
    target: str, *, allow_arbitrary_local: bool = False
) -> tuple[Path, str, dict[str, Any]]:
    local_p = security.resolve_pdf_input_target(
        target, allow_arbitrary_local=allow_arbitrary_local
    )
    if local_p is not None:
        meta = pdf.get_pdf_info(local_p)
        return local_p, (meta.get("title") or local_p.stem), meta
    t_strip = (target or "").strip()
    is_myetl_file_url = (
        t_strip.lower().startswith("https://myetl.snu.ac.kr/") and "/files/" in t_strip.lower()
    )
    if t_strip.lower().startswith("etl:") or is_myetl_file_url:
        from . import etl

        dl_etl = etl.etl_download(t_strip)
        if not dl_etl.get("is_pdf") or not dl_etl.get("pdf_path"):
            raise security.InputValidationError(
                f"해당 강의자료('{dl_etl.get('title')}')는 PDF 문서가 아니야({dl_etl.get('extension')}). "
                "\ue000etl_download\ue001로 내려받아 확인해 줘."
            )
        p_etl = Path(dl_etl["pdf_path"])
        return p_etl, str(dl_etl["title"]), pdf.get_pdf_info(p_etl)
    dl = library_download(target)
    p = Path(dl["pdf_path"])
    return p, dl["title"], pdf.get_pdf_info(p)


def parse_page_spec(spec: str, max_pages: int | None, max_items: int = 10) -> list[int]:
    pages: list[int] = []
    for part in (spec or "").split(","):
        if len(pages) >= max_items:
            break
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start = max(1, int(a))
            end = int(b)
            if max_pages:
                end = min(end, max_pages)
            if end < start:
                continue
            for p in range(start, end + 1):
                if p not in pages:
                    pages.append(p)
                    if len(pages) >= max_items:
                        break
        else:
            p = max(1, int(part))
            if (not max_pages or p <= max_pages) and p not in pages:
                pages.append(p)
    return pages[:max_items]


def library_pdf_toc(
    target: str,
    *,
    keyword: str = "",
    scan_pages: int = 25,
    allow_arbitrary_local: bool = False,
) -> dict[str, Any]:
    pdf_path, title, _ = _resolve_local_or_download_pdf(
        target, allow_arbitrary_local=allow_arbitrary_local
    )
    toc_data = pdf.extract_toc_and_search(
        pdf_path, keyword=keyword, scan_pages=scan_pages
    )
    return {
        "ok": True,
        "title": title,
        "pdf_filename": pdf_path.name,
        "pdf_path": str(pdf_path),
        **toc_data,
    }


def library_pdf_view(
    target: str,
    *,
    pages: str = "1-3",
    dpi: int = 150,
    include_images: bool = True,
    include_text: bool = True,
    max_chars: int = 8000,
    out_dir: str = "",
    discord_channel: str = "",
    message: str = "",
    allow_arbitrary_local: bool = False,
) -> dict[str, Any]:
    pdf_path, title, meta = _resolve_local_or_download_pdf(
        target, allow_arbitrary_local=allow_arbitrary_local
    )
    total_pages = meta.get("pages")
    page_list = parse_page_spec(pages, total_pages)
    if not page_list:
        raise security.InputValidationError(
            f"요청한 페이지({pages})가 총 페이지({total_pages}) 범위를 벗어났어."
        )

    short_hash = hashlib.sha1(str(pdf_path).encode("utf-8")).hexdigest()[:8]
    unique_tag = f"pdf_{short_hash}_{int(dpi)}_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"
    dest_dir = (
        security.validate_cli_output_dir(out_dir)
        if (out_dir and allow_arbitrary_local)
        else (paths.views_dir() / unique_tag)
    )
    image_paths: list[Path] = []
    if include_images:
        image_paths = pdf.render_pdf_pages(pdf_path, page_list, dest_dir, dpi=dpi)

    extracted = ""
    if include_text:
        extracted = pdf.extract_pdf_pages_text(pdf_path, page_list)

    clamped_chars = max(200, min(int(max_chars), 50000))
    out: dict[str, Any] = {
        "ok": True,
        "title": title,
        "pdf_filename": pdf_path.name,
        "pdf_path": str(pdf_path),
        "total_pages": total_pages,
        "rendered_pages": page_list,
        "capabilities": meta.get("capabilities"),
        "images": [str(p) for p in image_paths],
        "text": extracted[:clamped_chars],
        "text_truncated": len(extracted) > clamped_chars,
    }

    if _should_deliver_discord(discord_channel, allow_auto_webhook=allow_arbitrary_local) and image_paths:
        page_label = f"{page_list[0]}~{page_list[-1]}쪽" if len(page_list) > 1 else f"{page_list[0]}쪽"
        msg = message or f"📖 **{title}** ({page_label} / 전체 {total_pages or '?'}쪽)"
        out["discord_delivery"] = delivery.send_to_discord_if_requested(
            channel_id=discord_channel, message=msg, files=image_paths
        )
    return out


def library_web_view(
    target: str = "current",
    *,
    action: str = "open",
    count: int = 5,
    advance: str = "auto",
    wait_ms: int = 900,
    max_chars: int = 8000,
    out_dir: str = "",
    user_id: str = "",
    discord_channel: str = "",
    message: str = "",
    allow_arbitrary_local: bool = False,
) -> dict[str, Any]:
    title = ""
    target_url = ""
    is_current = (not target) or target == "current"
    if not is_current and action in ("open", "card", "text", "capture"):
        resolved = _library_resolve_raw(target)
        title = resolved["title"]
        urls = resolved["access_urls"] or resolved["direct_urls"]
        target_url = urls[0]

    if action in ("next", "prev") and not is_current:
        raise security.InputValidationError("다음·이전 쪽은 열려 있는 화면에서만 넘길 수 있어. target은 current로 해 줘.")
    need_existing_tab = is_current and action in ("next", "prev", "capture", "text")

    with paths.browser_operation_lock():
        browser = get_browser_adapter(
            headless=(action != "card"),
            keep_alive=True,
            tab_role="reader",
            require_existing_tab=need_existing_tab,
        )
        try:
            if need_existing_tab or (is_current and action not in ("card",)):
                # a tab opened earlier shows what the login of that moment could see: only that login reads it
                rec = paths.read_private_json(_reader_record()) or {}
                if "login" not in rec or rec.get("login") != sso.current().require_saved():
                    raise security.InputValidationError(
                        "열린 열람 화면이 없거나 그 뒤 로그인이 바뀌었어. 자료 ID나 주소로 다시 열어 줘."
                    )
            opened_from = _load_login_into(browser)
            if action == "card":
                return browser.interactive_login(
                    target_url or "about:blank",
                    user_id=user_id,
                    minutes=20,
                    wait_for_completion=False,
                )

            if target_url and action in ("open", "text", "capture"):
                paths.write_private_json(_reader_record(), {})  # nothing readable until this open succeeds
                _open_library_page(browser, target_url, "도서관 웹 열람기")
                paths.write_private_json(_reader_record(), {"login": opened_from, "opened_at": int(time.time())})
            elif browser.get_url() not in ("", "about:blank"):
                # a tab opened earlier: its session may have ended since
                sso.settle_browser(browser, "도서관 웹 열람기", wait=browser.wait, handoff=_library_handoff)

            cur_url = browser.get_url()
            if not cur_url or cur_url == "about:blank":
                raise security.InputValidationError(
                    "현재 열려 있는 웹 열람기 탭이 없어. 먼저 `action='open'`과 자료 ID/URL을 지정해 열어 줘."
                )
            if not title:
                title = str(browser.eval_js("document.title") or "웹 전자자료")

            js_txt = r"""
            (() => {
              const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
              return docs.map(d => (d.body ? d.body.innerText : '')).filter(Boolean).join('\n\n').trim();
            })()
            """
            clamped_chars = max(200, min(int(max_chars), 50000))
            if action == "text":
                txt = str(browser.eval_js(js_txt.strip()) or "")[:clamped_chars]
                _keep_library_cookies(browser, opened_from)
                return {
                    "ok": True,
                    "title": title,
                    "url": security.sanitize_url_for_remote(cur_url),
                    "text": txt,
                }

            n_shots = max(1, min(int(count), 10))
            clamped_wait = max(100, min(int(wait_ms), 10000))
            dest_dir = (
                security.validate_cli_output_dir(out_dir)
                if (out_dir and allow_arbitrary_local)
                else (paths.views_dir() / f"web_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}")
            )
            dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

            def _advance() -> None:
                mode = "prev" if action == "prev" else advance
                adv_js = r"""
                (() => {
                  const mode = MODE_ARG;
                  const tryClick = (re) => {
                    const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
                    for (const d of docs) {
                      const hit = Array.from(d.querySelectorAll('button, a, [role="button"]')).find(el => {
                        const label = [el.innerText, el.title, el.getAttribute('aria-label'), el.className, el.id].filter(Boolean).join(' ');
                        return re.test(label) && el.offsetParent !== null;
                      });
                      if (hit) { hit.click(); return 'clicked'; }
                    }
                    return '';
                  };
                  if (mode === 'prev') {
                    if (tryClick(/이전\s*페이지|이전\s*쪽|prev(ious)?\s*page|\bprev\b/i)) return 'clicked';
                    window.scrollBy(0, -Math.floor(window.innerHeight * 0.85));
                    return 'scrolled';
                  }
                  if (mode === 'click-next' || mode === 'auto') {
                    if (tryClick(/다음\s*페이지|다음\s*쪽|next\s*page|\bnext\b|page-next|btn-next/i)) return 'clicked';
                  }
                  if (mode === 'scroll' || (mode === 'auto' && document.documentElement.scrollHeight > window.innerHeight * 1.4)) {
                    const b = window.scrollY;
                    window.scrollBy(0, Math.floor(window.innerHeight * 0.85));
                    if (window.scrollY > b + 20) return 'scrolled';
                  }
                  return 'key';
                })()
                """.replace("MODE_ARG", json.dumps(mode))
                r = str(browser.eval_js(adv_js.strip(), mutating=True) or "")
                if "key" in r or mode in ("right", "pagedown"):
                    browser.press_key(
                        "ArrowLeft" if mode == "prev" else ("PageDown" if mode == "pagedown" else "ArrowRight")
                    )

            shots: list[Path] = []
            for idx in range(1, n_shots + 1):
                if (idx == 1 and action in ("next", "prev")) or idx > 1:
                    _advance()
                    browser.wait(clamped_wait / 1000.0)
                    # turning a page can land on a login screen when the session ends
                    sso.settle_browser(browser, "도서관 웹 열람기", wait=browser.wait, handoff=_library_handoff)
                sp = dest_dir / f"shot_{idx:02d}.png"
                if browser.screenshot(sp):
                    shots.append(sp)

            txt_preview = str(browser.eval_js(js_txt.strip()) or "")[: min(clamped_chars, 2500)]
            _keep_library_cookies(browser, opened_from)

            out: dict[str, Any] = {
                "ok": True,
                "title": title,
                "url": security.sanitize_url_for_remote(cur_url),
                "captured_count": len(shots),
                "images": [str(p) for p in shots],
                "text_preview": txt_preview,
            }
            if _should_deliver_discord(discord_channel, allow_auto_webhook=allow_arbitrary_local) and shots:
                msg = message or f"🖥️ **{title}** (연속 {len(shots)}화면 묶음)"
                out["discord_delivery"] = delivery.send_to_discord_if_requested(
                    channel_id=discord_channel, message=msg, files=shots
                )
            return out
        finally:
            browser.close()
