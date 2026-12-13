"""
Universal SNU Central Library Engine (`snu_core.library`).

Pure structured functions returning JSON-serializable dicts so the exact same engine
powers:
1. CLI & Agent Skills (`SKILL.md` + `snu library ...`)
2. MCP Server (`stdio` and Streamable HTTP `/mcp` with inline base64 page images)
3. OpenAPI 3.1 Website AI Connector (`/openapi.json`, `/api/tools/...`, signed `/files/...`)
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import html as html_lib
import http.cookiejar
import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import auth, paths
from .adapters import delivery, pdf
from .adapters.browser import get_browser_adapter

PRIMO_HOST = auth.PRIMO_HOST
PRIMO_REST = auth.PRIMO_REST
PROXY_PREFIX = "https://libproxy.snu.ac.kr/link.n2s?url="
KST = dt.timezone(dt.timedelta(hours=9))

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


def clean_pnx_text(val: Any) -> str:
    if isinstance(val, list):
        val = " ; ".join(str(x) for x in val if x)
    s = str(val or "")
    s = re.sub(r"\$\$[A-Za-z0-9].*?(?=\$\$|$)", "", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = html_lib.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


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
        if str(raw).startswith(("http://", "https://")) and str(raw) not in urls:
            urls.append(str(raw))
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
    for fmt, candidate in (
        ("%Y%m%d", digits if len(digits) == 8 and digits.startswith("20") else ""),
        ("%d%m%Y", digits if len(digits) == 8 and not digits.startswith("20") else ""),
        ("%Y-%m-%d", raw[:10]),
        ("%Y.%m.%d", raw[:10]),
        ("%Y/%m/%d", raw[:10]),
        ("%d/%m/%Y", raw[:10]),
    ):
        if not candidate:
            continue
        try:
            parsed = dt.datetime.strptime(candidate, fmt).date()
            break
        except ValueError:
            continue
    if not parsed:
        return (raw, None)
    today = dt.datetime.now(KST).date()
    return (parsed.strftime("%Y-%m-%d"), (parsed - today).days)


def sanitize_filename(name: str, fallback: str = "document") -> str:
    clean = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", (name or "").strip())
    clean = re.sub(r"\s+", "_", clean).strip("._")
    return clean[:80] if clean else fallback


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

    online_links: list[str] = []
    uresolver_links: list[str] = []
    links_obj = pnx.get("links") or {}
    for lkey in ("linktopdf", "linkunpaywall", "linktorsrc"):
        for u in extract_subfield_urls(links_obj.get(lkey)):
            if u not in online_links:
                online_links.append(u)
    for doi in (pnx.get("addata") or {}).get("doi") or []:
        clean_doi = clean_pnx_text(doi)
        if clean_doi:
            doi_url = clean_doi if clean_doi.startswith("http") else f"https://doi.org/{clean_doi}"
            if doi_url not in online_links:
                online_links.append(doi_url)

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
            elif lk.get("isLinktoOnline") and href not in online_links:
                online_links.append(href)

    avail_codes = deliv.get("availability") or []
    avail_summary = ", ".join(AVAIL_LABELS.get(c, c) for c in avail_codes if c)
    is_online = bool(online_links) or any(
        c in ("fulltext", "fulltext_linktorsrc", "fulltext_multiple", "not_restricted")
        for c in avail_codes
    )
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


def fetch_record_by_id(record_id: str) -> dict[str, Any] | None:
    rid = record_id.strip()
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
            return parse_doc_entry(doc, tab, scope)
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
    if data.get("docs"):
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
    tab, scope, qi, mode_label = SEARCH_MODES[search_type]
    resolved_field = COURSE_FIELDS.get(field, "any") if search_type == "course" else field
    if resolved_field not in ("any", "title", "creator", "sub", "lsr03", "lsr04", "lsr05"):
        resolved_field = "any"

    clean_q = query.strip().replace(",", " ")
    q_param = urllib.parse.quote(f"{resolved_field},contains,{clean_q}")
    qi_param = urllib.parse.quote(qi)
    params = (
        f"blendFacetsSeparately=false&getMore=0&inst=82SNU&lang=ko_KR"
        f"&limit={max(1, min(limit, 30))}&newspapersActive=false&newspapersSearch=false"
        f"&offset={max(0, offset)}&pcAvailability=true&q={q_param}"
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


def library_resolve(target: str) -> dict[str, Any]:
    t = target.strip()
    if "docid=" in t and "primo-explore/fulldisplay" in t:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(t).query)
        if qs.get("docid"):
            t = qs["docid"][0]

    direct_urls: list[str] = []
    title = ""
    rec_info: dict[str, Any] | None = None

    if re.match(r"^https?://", t, re.I):
        direct_urls.append(t)
    else:
        rec_info = fetch_record_by_id(t)
        if not rec_info:
            raise RuntimeError(f"자료 '{t}'를 중앙도서관 목록에서 찾지 못했어.")
        title = rec_info["title"]
        direct_urls.extend(rec_info["online_links"])
        for ures in rec_info["uresolver_links"]:
            try:
                req = urllib.request.Request(ures, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    final_u = resp.geturl()
                    body = resp.read().decode("utf-8", "ignore")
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

    proxied_urls: list[str] = []
    for u in direct_urls:
        host = urllib.parse.urlparse(u).netloc.lower()
        if (
            "libproxy.snu.ac.kr" in host
            or host.endswith(".snu.ac.kr")
            or "arxiv.org" in host
            or "doaj.org" in host
        ):
            proxied_urls.append(u)
        else:
            proxied_urls.append(f"{PROXY_PREFIX}{u}")

    return {
        "ok": True,
        "input": target,
        "title": title,
        "record": rec_info,
        "direct_urls": direct_urls,
        "access_urls": proxied_urls,
    }


def library_proxy(url: str) -> dict[str, Any]:
    target = url.strip()
    if not re.match(r"^https?://", target, re.I):
        target = "https://" + target
    proxied = target if "libproxy.snu.ac.kr" in target else f"{PROXY_PREFIX}{target}"
    return {"ok": True, "original": target, "proxied": proxied}


def library_domestic(
    query: str, *, platform: str = "all", limit: int = 5
) -> dict[str, Any]:
    kw = query.strip()
    enc = urllib.parse.quote(kw)
    results: dict[str, Any] = {}

    if platform in ("all", "bookcube"):
        u = f"https://snu.bookcube.biz/FxLibrary/product/list/?searchType=search&keyword={enc}"
        try:
            html = (
                urllib.request.urlopen(
                    urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"}),
                    timeout=10,
                )
                .read()
                .decode("utf-8", "ignore")
            )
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
            results["bookcube"] = {"search_url": u, "items": titles[:limit]}
        except Exception as e:
            results["bookcube"] = {"search_url": u, "error": str(e), "items": []}

    if platform in ("all", "yes24"):
        u = f"https://snu.yes24library.com/search/?srch_order=total&src_key={enc}"
        try:
            html = (
                urllib.request.urlopen(
                    urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"}),
                    timeout=10,
                )
                .read()
                .decode("utf-8", "ignore")
            )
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
            results["yes24"] = {"search_url": u, "items": titles[:limit]}
        except Exception as e:
            results["yes24"] = {"search_url": u, "error": str(e), "items": []}

    if platform in ("all", "kyobo"):
        # 교보 전자책은 Primo 온라인 전자책 카탈로그에도 연동되어 있어 Primo에서 함께 조회
        kyobo_primo = library_search(f"{kw} 교보문고", search_type="ebooks", limit=limit)
        k_items = [
            {
                "title": it["title"],
                "url": (it["online_links"][0] if it["online_links"] else it["url"]),
            }
            for it in kyobo_primo.get("items", [])
            if "dkyobobook" in " ".join(it.get("online_links", [])) or "교보" in it.get("publisher", "")
        ]
        results["kyobo"] = {
            "search_url": f"https://snu.dkyobobook.co.kr/search/searchList.ink?schTxt={enc}",
            "items": k_items[:limit],
        }

    return {"ok": True, "query": kw, "platforms": results}


def library_hours(*, branch: str = "") -> dict[str, Any]:
    """중앙도서관 본관·관정관 및 각 분관의 오늘 실시간 운영시간과 열림/닫힘 상태 조회."""
    day_raw = (
        urllib.request.urlopen(
            urllib.request.Request(
                "https://lib.snu.ac.kr/restapi/getdaytype/",
                headers={"User-Agent": "Mozilla/5.0"},
            ),
            timeout=10,
        )
        .read()
        .decode("utf-8", "ignore")
        .strip()
    )
    # jsonp 호환 제거
    m_json = re.search(r"\{.*\}", day_raw)
    day_info = json.loads(m_json.group(0)) if m_json else {"daytype": "0", "dayname": "평일"}
    day_type = int(day_info.get("daytype", 0))

    front_html = (
        urllib.request.urlopen(
            urllib.request.Request("https://lib.snu.ac.kr/", headers={"User-Agent": "Mozilla/5.0"}),
            timeout=12,
        )
        .read()
        .decode("utf-8", "ignore")
    )
    m_lib = re.search(r"var\s+libParams\s*=\s*(\{.*?\});", front_html, re.S)
    branches_out: list[dict[str, Any]] = []
    now_kst = dt.datetime.now(KST)
    cur_hhmm = now_kst.hour * 100 + now_kst.minute

    def _is_open(open_t: str, close_t: str) -> str:
        if not open_t or not close_t or open_t == "-" or close_t == "-":
            return "휴실/안내확인"
        if open_t == "00:00" and close_t in ("00:00", "24:00"):
            return "24시간 운영 중"
        try:
            st = int(open_t.replace(":", ""))
            en = int(close_t.replace(":", ""))
            if st > en:
                en += 2400
            return "운영 중" if st <= cur_hhmm <= en else "운영 종료"
        except ValueError:
            return "안내확인"

    if m_lib:
        params_obj = json.loads(m_lib.group(1))
        libs = json.loads(params_obj.get("lib_info", "[]"))
        # 도서관 이름 매핑 추출
        opt_names = {
            int(val): clean_pnx_text(label)
            for val, label in re.findall(
                r'<option[^>]+value=["\'](\d+)["\'][^>]*>(.*?)</option>',
                front_html[front_html.find("library-select") : front_html.find("library-select") + 3000],
                re.S,
            )
        }
        for idx, lib in enumerate(libs):
            bname = opt_names.get(idx) or lib.get("name") or f"도서관 {idx + 1}"
            if branch and branch.strip().lower() not in bname.lower():
                continue
            arch = (lib.get("archiving_room") or [{}])[min(day_type, len(lib.get("archiving_room") or [{}]) - 1)]
            read = (lib.get("reading_room") or [{}])[min(day_type, len(lib.get("reading_room") or [{}]) - 1)]
            a_open, a_close = arch.get("open", ""), arch.get("close", "")
            r_open, r_close = read.get("open", ""), read.get("close", "")
            branches_out.append(
                {
                    "name": bname,
                    "archive_hours": f"{a_open} - {a_close}".strip(" -"),
                    "archive_status": _is_open(a_open, a_close),
                    "reading_hours": f"{r_open} - {r_close}".strip(" -"),
                    "reading_status": _is_open(r_open, r_close),
                    "tel": lib.get("tel", ""),
                    "address": lib.get("address", ""),
                    "url": lib.get("link", ""),
                }
            )

    return {
        "ok": True,
        "today": day_info.get("today"),
        "day_name": day_info.get("dayname"),
        "is_holiday": day_info.get("holiday_yn") == "1",
        "checked_at_kst": now_kst.strftime("%Y-%m-%d %H:%M"),
        "branches": branches_out,
    }


def library_facilities() -> dict[str, Any]:
    """중앙도서관 본관·관정관 시설·스터디룸·미디어플렉스 예약 안내 및 진입 링크 조회."""
    url = "https://lib.snu.ac.kr/using/places-carrel/places/"
    html = (
        urllib.request.urlopen(
            urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}),
            timeout=10,
        )
        .read()
        .decode("utf-8", "ignore")
    )
    items: list[dict[str, str]] = []
    for href, label in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S):
        t = clean_pnx_text(label)
        if any(
            k in t
            for k in ("스터디룸", "미디어플렉스", "열람실", "캐럴", "세미나", "시설", "예약", "관정")
        ) and not href.startswith("#"):
            full = urllib.parse.urljoin(url, href)
            entry = {"name": t, "url": full}
            if entry not in items:
                items.append(entry)
    return {
        "ok": True,
        "portal_url": url,
        "facilities": items[:25],
    }


def fetch_loans(loan_type: str = "active", limit: int = 50) -> list[dict[str, Any]]:
    res = auth.authed_primo_call(
        f"myaccount/loans?bulk={limit}&lang=ko_KR&offset=1&type={loan_type}"
    )
    raw_loans = as_list(res.get("data", {}).get("loans"), "loan")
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
    counters_res = auth.authed_primo_call("myaccount/counters?lang=ko_KR")
    actions = as_list(counters_res.get("data", {}).get("listofactions"), "action")
    counts = {a.get("type", ""): int(a.get("value", 0)) for a in actions}
    fines_res = auth.authed_primo_call("myaccount/fines?lang=ko_KR&vid=82SNU")
    fines = as_list(fines_res.get("data", {}).get("fines"), "fine")
    blocks_res = auth.authed_primo_call("myaccount/blocks_messages?lang=ko_KR")
    blocks = as_list(blocks_res.get("data", {}).get("blocksmessages"), "blockmessage")

    cached = paths.read_private_json(paths.auth_file()) or {}
    user_name = auth.decode_jwt_payload(cached.get("jwt", "")).get("userName", "로그인 사용자")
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


def library_renew(*, renew_all: bool = False, target: str = "") -> dict[str, Any]:
    active_loans = fetch_loans("active")
    if not active_loans:
        return {"ok": True, "message": "현재 대출 중인 도서가 없어.", "results": []}

    if renew_all:
        res = auth.authed_primo_call(
            "myaccount/renew_all_loans?lang=ko_KR",
            method="POST",
            body={"lang": "ko_KR"},
        )
    else:
        if not target:
            raise RuntimeError("연장할 도서 번호(1, 2...), 대출 ID, 또는 전체 연장 옵션을 지정해 줘.")
        target_id = target
        if target_id.isdigit() and 1 <= int(target_id) <= len(active_loans):
            target_id = active_loans[int(target_id) - 1]["loan_id"]
        res = auth.authed_primo_call(
            "myaccount/renew_loans?lang=ko_KR",
            method="POST",
            body={"id": target_id},
        )
    renewed_items = as_list(res.get("data", {}).get("loans"), "loan")
    return {"ok": True, "results": renewed_items}


def library_requests(*, cancel_id: str = "", cancel_type: str = "hold") -> dict[str, Any]:
    if cancel_id:
        res = auth.authed_primo_call(
            "myaccount/cancel_requests?lang=ko_KR",
            method="POST",
            body={"id": cancel_id, "type": cancel_type},
        )
        return {"ok": True, "cancelled_id": cancel_id, "response": res}

    res = auth.authed_primo_call("myaccount/requests?lang=ko_KR&vid=82SNU")
    data = res.get("data", {}) or {}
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


def library_hold(record_id: str, *, submit: bool = False) -> dict[str, Any]:
    auth.get_user_jwt(force_refresh=False)
    rec = fetch_record_by_id(record_id)
    if not rec:
        raise RuntimeError(f"도서 '{record_id}'를 찾지 못했어.")
    browser = get_browser_adapter(headless=True)
    try:
        browser.load_state(paths.browser_state_file())
        browser.open_url(rec["url"], wait_sec=4.0)
        js_probe = r"""
        (() => {
          const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
          const found = [];
          for (const d of docs) {
            for (const el of d.querySelectorAll('button, a, input[type="submit"]')) {
              const t = (el.innerText || el.value || '').trim();
              if (/예약|신청|Request|Hold/i.test(t)) found.push(t);
            }
          }
          return JSON.stringify(found.slice(0, 20));
        })()
        """
        btns_raw = browser.eval_js(js_probe.strip())
        buttons = json.loads(btns_raw) if isinstance(btns_raw, str) and btns_raw.startswith("[") else []
        if not submit:
            return {
                "ok": True,
                "submitted": False,
                "record_id": rec["record_id"],
                "title": rec["title"],
                "holdings": rec["holdings"],
                "detected_buttons": buttons,
            }
        js_click = r"""
        (() => {
          const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
          for (const d of docs) {
            const btn = Array.from(d.querySelectorAll('button, a, input[type="submit"]')).find(e => /예약|Request|Hold/i.test((e.innerText || e.value || '').trim()));
            if (btn) { btn.click(); return 'clicked:' + (btn.innerText || btn.value || '').trim(); }
          }
          return 'not_found';
        })()
        """
        step1 = browser.eval_js(js_click.strip())
        time.sleep(2.5)
        step2 = browser.eval_js(js_click.strip())
        browser.save_state(paths.browser_state_file())
        return {
            "ok": True,
            "submitted": True,
            "record_id": rec["record_id"],
            "title": rec["title"],
            "step1": step1,
            "step2": step2,
        }
    finally:
        browser.close()


# ---------------------------------------------------------------------------
# 원문 PDF 다운로드 · 목차 탐색 · 페이지 열람 · 웹 열람기
# ---------------------------------------------------------------------------
def _build_cookie_opener() -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    sf = paths.browser_state_file()
    if sf.exists():
        try:
            st = json.loads(sf.read_text(encoding="utf-8"))
            for c in st.get("cookies") or []:
                domain = c.get("domain") or ""
                name = c.get("name") or ""
                value = c.get("value") or ""
                if not domain or not name:
                    continue
                exp = c.get("expires")
                expires = int(exp) if isinstance(exp, (int, float)) and exp > 0 else None
                jar.set_cookie(
                    http.cookiejar.Cookie(
                        version=0,
                        name=name,
                        value=value,
                        port=None,
                        port_specified=False,
                        domain=domain,
                        domain_specified=True,
                        domain_initial_dot=domain.startswith("."),
                        path=c.get("path") or "/",
                        path_specified=True,
                        secure=bool(c.get("secure")),
                        expires=expires,
                        discard=expires is None,
                        comment=None,
                        comment_url=None,
                        rest={},
                        rfc2109=False,
                    )
                )
        except Exception:
            pass
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def _normalize_known_pdf_url(url: str) -> str:
    m = re.match(r"^https?://arxiv\.org/abs/([^\s?#]+)", url, re.I)
    if m:
        return f"https://arxiv.org/pdf/{m.group(1).removesuffix('.pdf')}.pdf"
    m2 = re.match(r"^https?://openreview\.net/forum\?id=([A-Za-z0-9_-]+)", url, re.I)
    if m2:
        return f"https://openreview.net/pdf?id={m2.group(1)}"
    return url


def _extract_pdf_candidates_from_html(html: str, base_url: str) -> list[str]:
    candidates: list[str] = []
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
            if m.startswith("javascript:"):
                continue
            u = urllib.parse.urljoin(base_url, m.strip())
            if u not in candidates:
                candidates.append(u)
    return candidates


def _try_http_pdf_download(
    opener: urllib.request.OpenerDirector,
    url: str,
    dest: Path,
    referer: str = "",
) -> tuple[bool, str, str]:
    norm_url = _normalize_known_pdf_url(url)
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Accept": "application/pdf,text/html,application/xhtml+xml,*/*;q=0.8",
    }
    if referer:
        headers["Referer"] = referer
    req = urllib.request.Request(norm_url, headers=headers)
    with opener.open(req, timeout=25) as resp:
        final_u = resp.geturl()
        first_chunk = resp.read(8192)
        if first_chunk.startswith(b"%PDF-") or b"%PDF-" in first_chunk[:1024]:
            idx = first_chunk.find(b"%PDF-")
            with open(dest, "wb") as f:
                f.write(first_chunk[idx:])
                while True:
                    buf = resp.read(65536)
                    if not buf:
                        break
                    f.write(buf)
            return (True, final_u, "")
        rest = resp.read(512_000)
        return (False, final_u, (first_chunk + rest).decode("utf-8", "ignore"))


def library_download(
    target: str,
    *,
    out_path: str = "",
    discord_channel: str = "",
    message: str = "",
) -> dict[str, Any]:
    resolved = library_resolve(target)
    title = resolved["title"]
    short_hash = hashlib.sha1(target.encode("utf-8")).hexdigest()[:8]
    if out_path:
        dest = Path(out_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        stem = sanitize_filename(title, fallback=f"snu_{short_hash}")
        dest = paths.downloads_dir() / f"{stem}_{short_hash}.pdf"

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
                    "source_url": final_u,
                    "pdf_path": str(dest),
                    **meta,
                    "title": title or meta.get("title") or dest.stem,
                }
                break
            for cand in _extract_pdf_candidates_from_html(html, final_u)[:6]:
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
                            "source_url": final_u2,
                            "pdf_path": str(dest),
                            **meta,
                            "title": title or meta.get("title") or dest.stem,
                        }
                        break
                except Exception:
                    continue
            if found_info:
                break
        except Exception:
            continue

    if not found_info:
        browser = get_browser_adapter(headless=True)
        try:
            browser.load_state(paths.browser_state_file())
            for bu in (resolved["access_urls"] or resolved["direct_urls"])[:3]:
                browser.open_url(_normalize_known_pdf_url(bu), wait_sec=3.5)
                cur_url = browser.get_url()
                if "nsso.snu.ac.kr" in cur_url or "lib.snu.ac.kr/login" in cur_url:
                    raise auth.AuthRequiredError(
                        "교외접속/원문 접근을 위해 서울대 통합 로그인이 필요해. `snu auth login`을 먼저 진행해 줘."
                    )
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
                  return JSON.stringify({ pageTitle: document.title, curUrl: location.href, candidates: urls.slice(0, 8) });
                })()
                """
                probe_raw = browser.eval_js(find_js.strip())
                browser.save_state(paths.browser_state_file())
                opener = _build_cookie_opener()
                candidates = [cur_url]
                if isinstance(probe_raw, str) and probe_raw.startswith("{"):
                    parsed = json.loads(probe_raw)
                    if not title and parsed.get("pageTitle"):
                        title = parsed["pageTitle"]
                    for c in parsed.get("candidates") or []:
                        if c not in candidates:
                            candidates.append(c)

                for cand in candidates:
                    try:
                        ok3, final_u3, _ = _try_http_pdf_download(opener, cand, dest, referer=cur_url)
                        if ok3:
                            meta = pdf.get_pdf_info(dest)
                            found_info = {
                                "ok": True,
                                "method": "browser_session_http",
                                "source_url": final_u3,
                                "pdf_path": str(dest),
                                **meta,
                                "title": title or meta.get("title") or dest.stem,
                            }
                            break
                    except Exception:
                        pass

                    fetch_b64_js = f"""
                    (async () => {{
                      try {{
                        const r = await fetch({json.dumps(cand)}, {{ credentials: 'include' }});
                        const buf = await r.arrayBuffer();
                        if (buf.byteLength < 8 || buf.byteLength > 20 * 1024 * 1024) return '';
                        const bytes = new Uint8Array(buf);
                        if (String.fromCharCode(...bytes.slice(0, 5)) !== '%PDF-') return '';
                        let bin = '';
                        const chunk = 0x8000;
                        for (let i = 0; i < bytes.length; i += chunk) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
                        return btoa(bin);
                      }} catch {{ return ''; }}
                    }})()
                    """
                    b64_str = browser.eval_js(fetch_b64_js.strip())
                    if isinstance(b64_str, str) and len(b64_str) > 20:
                        raw_bytes = base64.b64decode(b64_str)
                        if raw_bytes.startswith(b"%PDF-"):
                            dest.write_bytes(raw_bytes)
                            meta = pdf.get_pdf_info(dest)
                            found_info = {
                                "ok": True,
                                "method": "browser_inpage_fetch",
                                "source_url": cand,
                                "pdf_path": str(dest),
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
            "웹 전용 열람기 자료라면 `library_web_view`(`snu library web-view`)를 사용해 봐!"
        )

    if discord_channel and found_info["size_bytes"] <= 10 * 1024 * 1024:
        msg = message or f"📄 **{found_info['title']}** ({found_info.get('pages') or '?'}쪽, {found_info['size_mb']} MB)"
        deliv = delivery.send_to_discord_if_requested(
            channel_id=discord_channel, message=msg, files=[dest]
        )
        found_info["discord_delivery"] = deliv

    return found_info


def _resolve_local_or_download_pdf(target: str) -> tuple[Path, str, dict[str, Any]]:
    cand = Path(target).expanduser()
    if cand.exists() and cand.is_file():
        p = cand.resolve()
        meta = pdf.get_pdf_info(p)
        return p, (meta.get("title") or p.stem), meta
    dl = library_download(target)
    p = Path(dl["pdf_path"])
    return p, dl["title"], pdf.get_pdf_info(p)


def parse_page_spec(spec: str, max_pages: int | None) -> list[int]:
    pages: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start = max(1, int(a))
            end = int(b)
            if max_pages:
                end = min(end, max_pages)
            for p in range(start, end + 1):
                if p not in pages:
                    pages.append(p)
        else:
            p = max(1, int(part))
            if (not max_pages or p <= max_pages) and p not in pages:
                pages.append(p)
    return pages[:10]


def library_pdf_toc(
    target: str, *, keyword: str = "", scan_pages: int = 25
) -> dict[str, Any]:
    """긴 논문·학위논문·전자책 PDF의 목차(장·절) 추출 및 본문 키워드 등장 쪽수 검색."""
    pdf_path, title, _ = _resolve_local_or_download_pdf(target)
    toc_data = pdf.extract_toc_and_search(
        pdf_path, keyword=keyword, scan_pages=scan_pages
    )
    return {
        "ok": True,
        "title": title,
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
) -> dict[str, Any]:
    pdf_path, title, meta = _resolve_local_or_download_pdf(target)
    total_pages = meta.get("pages")
    page_list = parse_page_spec(pages, total_pages)
    if not page_list:
        raise RuntimeError(f"요청한 페이지({pages})가 총 페이지({total_pages}) 범위를 벗어났어.")

    short_hash = hashlib.sha1(str(pdf_path).encode("utf-8")).hexdigest()[:8]
    dest_dir = Path(out_dir).expanduser().resolve() if out_dir else (paths.views_dir() / f"pdf_{short_hash}")
    image_paths: list[Path] = []
    if include_images:
        image_paths = pdf.render_pdf_pages(pdf_path, page_list, dest_dir, dpi=dpi)

    extracted = ""
    if include_text:
        extracted = pdf.extract_pdf_text(pdf_path, min(page_list), max(page_list))

    out: dict[str, Any] = {
        "ok": True,
        "title": title,
        "pdf_path": str(pdf_path),
        "total_pages": total_pages,
        "rendered_pages": page_list,
        "images": [str(p) for p in image_paths],
        "text": extracted[:max_chars],
    }

    if discord_channel and image_paths:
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
) -> dict[str, Any]:
    title = ""
    target_url = ""
    if target and target != "current" and action in ("open", "card", "text", "capture"):
        resolved = library_resolve(target)
        title = resolved["title"]
        urls = resolved["access_urls"] or resolved["direct_urls"]
        target_url = urls[0]

    browser = get_browser_adapter(headless=(action != "card"))
    try:
        browser.load_state(paths.browser_state_file())
        if action == "card":
            return browser.interactive_login(
                target_url or "about:blank",
                user_id=user_id,
                minutes=20,
                wait_for_completion=False,
            )

        if target_url and action in ("open", "text", "capture"):
            browser.open_url(target_url, wait_sec=3.5)

        cur_url = browser.get_url()
        if "nsso.snu.ac.kr" in cur_url or "lib.snu.ac.kr/login" in cur_url:
            raise auth.AuthRequiredError(
                "웹 열람기 접근을 위해 서울대 통합 로그인이 필요해. `snu auth login`을 먼저 진행해 줘."
            )
        if not title:
            title = str(browser.eval_js("document.title") or "웹 전자자료")

        js_txt = r"""
        (() => {
          const docs = [document, ...Array.from(document.querySelectorAll('iframe')).map(f => { try { return f.contentDocument; } catch { return null; } }).filter(Boolean)];
          return docs.map(d => (d.body ? d.body.innerText : '')).filter(Boolean).join('\n\n').trim();
        })()
        """
        if action == "text":
            txt = str(browser.eval_js(js_txt.strip()) or "")[:max_chars]
            browser.save_state(paths.browser_state_file())
            return {"ok": True, "title": title, "url": cur_url, "text": txt}

        n_shots = max(1, min(count, 10))
        dest_dir = (
            Path(out_dir).expanduser().resolve()
            if out_dir
            else (paths.views_dir() / f"web_{int(time.time())}")
        )
        dest_dir.mkdir(parents=True, exist_ok=True)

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
            r = str(browser.eval_js(adv_js.strip()) or "")
            if "key" in r or mode in ("right", "pagedown"):
                browser.press_key(
                    "ArrowLeft" if mode == "prev" else ("PageDown" if mode == "pagedown" else "ArrowRight")
                )

        shots: list[Path] = []
        for idx in range(1, n_shots + 1):
            if (idx == 1 and action in ("next", "prev")) or idx > 1:
                _advance()
                time.sleep(wait_ms / 1000.0)
            sp = dest_dir / f"shot_{idx:02d}.png"
            if browser.screenshot(sp):
                shots.append(sp)

        txt_preview = str(browser.eval_js(js_txt.strip()) or "")[: min(max_chars, 2500)]
        browser.save_state(paths.browser_state_file())

        out: dict[str, Any] = {
            "ok": True,
            "title": title,
            "url": cur_url,
            "captured_count": len(shots),
            "images": [str(p) for p in shots],
            "text_preview": txt_preview,
        }
        if discord_channel and shots:
            msg = message or f"🖥️ **{title}** (연속 {len(shots)}화면 묶음)"
            out["discord_delivery"] = delivery.send_to_discord_if_requested(
                channel_id=discord_channel, message=msg, files=shots
            )
        return out
    finally:
        browser.close()
