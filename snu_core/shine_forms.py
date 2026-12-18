"""
Shared plumbing for mySNU (SHINE) application forms (`snu_core.shine_forms`).

Used by the student-status (학적변동) and scholarship (장학) acts. Nothing here decides anything for the
student: it reads code tables, schedules, the open-application and history lists, the personal-information
consent text, and it uploads attachments only when an act runs with `execute=True`.

Security boundaries:
- The student number and other identifiers SHINE needs in request bodies are read from the live session
  (`findWebUserInfo`) and are never put into results.
- Consent and pledge items are never answered by this code: an act lists them as `needs_confirmation`
  and only sends when the caller passes each item's id in `confirmations` (the same hand-off as the
  sugang security number).
"""

from __future__ import annotations

import re
import urllib.parse
import uuid
from typing import Any

from . import clock, etl_acts, mysnu, security, sso

_s, _rows, _first, _int, _date, _strip_html = mysnu._s, mysnu._rows, mysnu._first, mysnu._int, mysnu._date, mysnu._strip_html

UNI = "/uni/uni/"
COM = "/com/com/"
CODES_URL = "/com/noflt/findWebNofltComMultiCd.action"
UPLOAD_URL = "/com/file/common/upload/fs/upload.action?fileSavLocFg=C022200002"
MAX_ATTACH_FILES = 5

ACCEPT_STATUS = {
    "U001600001": "처리 중",
    "U001600002": "처리 완료",
    "U001600003": "진행 중",
    "U001600004": "신청",
    "U001600005": "신청 취소",
}


def client(c: Any = None) -> Any:
    return c if c is not None else mysnu.ShineClient()


def today() -> str:
    return clock.now().strftime("%Y%m%d")


def first_list(data: dict[str, Any] | None) -> list[dict[str, Any]]:
    """SHINE pages read 'the default list' of a response; take the first list-valued key."""
    for v in (data or {}).values():
        if isinstance(v, list):
            return [r for r in v if isinstance(r, dict)]
        if isinstance(v, dict) and v and not any(isinstance(x, (list, dict)) for x in v.values()):
            return [v]
    return []


def first_row(data: dict[str, Any] | None, key: str = "") -> dict[str, Any]:
    rows = _rows(data, key) if key else []
    if not rows:
        rows = first_list(data)
    return rows[0] if rows else {}


# ---------------------------------------------------------------------------
# Session user, codes, schedule
# ---------------------------------------------------------------------------


def user(c: Any, pgm: str) -> dict[str, str]:
    """Internal-only identity used inside request bodies (never returned)."""
    info = _first(c.call("/com/dev/user/findWebUserInfo.action", {}, pgm), "USER_INFO")
    out = {
        "user_no": _s(info.get("loginUserNo")),
        "user_id": _s(info.get("loginUserId")),
        "user_fg": _s(info.get("userFg")),
        "name": _s(info.get("userNm")),
        "posi_dept": "",
        "posi_breu": "",
        "gen_fg": "",
        "hoof_st": "",
    }
    if not out["user_no"]:
        raise RuntimeError("마이스누에서 로그인한 학생 정보를 읽지 못했어.")
    try:
        for a in first_list(c.call("/com/dev/user/findWebUserAuthInfo.action", {}, pgm)):
            if _s(a.get("userNo")) == out["user_no"]:
                out["posi_dept"] = _s(a.get("posiDeptCd"))
                out["posi_breu"] = _s(a.get("posiBreuCd"))
                out["gen_fg"] = _s(a.get("genFg"))
                out["hoof_st"] = _s(a.get("hoofStFg"))
                break
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        pass
    return out


def role_cd(c: Any, pgm: str) -> str:
    roles = _rows(c.call("/com/com/bsns/user/findUserRepRoleList.action", {}, pgm), "USER_REP_ROLE_LIST")
    return _s(roles[0].get("roleCd")) if roles else ""


def codes(c: Any, groups: str, pgm: str) -> dict[str, list[dict[str, str]]]:
    """Common code tables, e.g. codes(c, "U0303|U0304", pgm) -> {"U0303": [{code, name, ...}]}."""
    data = c.call(CODES_URL, {"SNU": {"grpCdList": groups}}, pgm)
    out: dict[str, list[dict[str, str]]] = {g: [] for g in groups.split("|") if g}
    for r in _rows(data, "WebCommCd") or first_list(data):
        g = _s(r.get("grpCd"))
        if g not in out:
            continue
        out[g].append(
            {
                "code": _s(r.get("cmmnCd")),
                "name": _s(r.get("korNm")),
                "up": _s(r.get("upCd")),
                "use": _s(r.get("useYn")) or "Y",
                "def1": _s(r.get("usrDef1")),
                "def2": _s(r.get("usrDef2")),
            }
        )
    return out


def code_name(table: list[dict[str, str]], code: str) -> str:
    for r in table:
        if r["code"] == code:
            return r["name"]
    return ""


def pick_code(table: list[dict[str, str]], value: str, *, what: str, aliases: dict[str, str] | None = None) -> str:
    """Match a caller value (code, exact name, alias or unique substring) to a code in `table`."""
    v = _s(value)
    if not v:
        return ""
    if aliases and v.lower() in aliases:
        return aliases[v.lower()]
    for r in table:
        if v == r["code"] or v == r["name"]:
            return r["code"]
    hits = [r for r in table if v.replace(" ", "") in r["name"].replace(" ", "")]
    if len(hits) == 1:
        return hits[0]["code"]
    names = ", ".join(r["name"] for r in table if r["name"]) or "없음"
    if len(hits) > 1:
        raise security.InputValidationError(f"{what} '{v}'에 맞는 게 여러 개야: {', '.join(h['name'] for h in hits)}")
    raise security.InputValidationError(f"{what} '{v}'를 찾지 못했어. 고를 수 있는 값: {names}")


def default_term(c: Any, deta_buss_cd: str, pgm: str, **extra: Any) -> dict[str, Any]:
    body = {"strDetaBussCd": deta_buss_cd, "strBdegrSystemFg": "", "strDeptCd": "", "strFg": False}
    body.update(extra)
    return first_row(c.call(UNI + "common/base/findUniCommonDefaultSchaffSche.action", {"SNU": body}, pgm), "GRD_COMM000")


def schedule(c: Any, pgm: str, **params: Any) -> dict[str, Any]:
    """One academic-calendar window (findUniCommonSchaffScheList): {open, name, from, to}."""
    body = {
        "strSchyy": "", "strShtmFg": "", "strDetaShtmFg": "", "strDetaBussCd": "", "strUnitBussId": "",
        "strCorsFg": "", "strDeptCd": "", "strSchaffScheSeq": "", "strPosiDeptCd": "", "strFnssFg": "",
        "strGrdtSchyy": "", "strUseYn": "",
    }
    body.update({k: v for k, v in params.items() if v is not None})
    rows = first_list(c.call(UNI + "common/base/findUniCommonSchaffScheList.action", {"SNU": body}, pgm))
    if not rows:
        return {"open": False, "name": "", "from": "", "to": "", "found": False}
    r = rows[0]
    return {
        "open": _s(r.get("schaffScheYn")) == "Y",
        "name": _s(r.get("schaffScheKorNm")),
        "from": _date(r.get("frDt")),
        "to": _date(r.get("toDt")),
        "to_raw": re.sub(r"[^0-9]", "", _s(r.get("toDt"))),
        "found": True,
    }


# ---------------------------------------------------------------------------
# Generic application lists (종합신청)
# ---------------------------------------------------------------------------


def open_windows(c: Any, func: str, role: str, pgm: str) -> list[dict[str, Any]]:
    body = {"SNU": {"funcName": f"{func}PosbList", "roleCd": role}}
    return _rows(c.call(UNI + "comm/comm/findGnrAplyPsbl.action", body, pgm), "GRD_COMM450")


def history(c: Any, func: str, role: str, pgm: str) -> list[dict[str, Any]]:
    body = {"SNU": {"funcName": func, "roleCd": role}}
    return _rows(c.call(UNI + "comm/comm/findGnrAplyMngt.action", body, pgm), "GRD_COMM330")


def split_period(text: str) -> tuple[str, str, str]:
    """'2027-1 복학 신청 (2026.12.15 ~ 2027.03.25)' -> (title, from, to) as far as it can."""
    t = _strip_html(text, 300)
    dates = re.findall(r"(\d{4})[.\-/년 ]\s*(\d{1,2})[.\-/월 ]\s*(\d{1,2})", t)
    fr = to = ""
    if dates:
        y, m, d = dates[0]
        fr = f"{y}-{int(m):02d}-{int(d):02d}"
        if len(dates) > 1:
            y, m, d = dates[-1]
            to = f"{y}-{int(m):02d}-{int(d):02d}"
    title = re.sub(r"\(?\s*\d{4}[.\-/년 ].*$", "", t).strip(" (-~:") or t
    return title, fr, to


# ---------------------------------------------------------------------------
# Personal-information consent (PopPersInfoAgree)
# ---------------------------------------------------------------------------

_CONSENT_TYPES = [
    ("uniq", "C017900003", "UNIQ", "uniqChk", "고유식별번호 수집 및 이용에 동의"),
    ("utilz", "C017900001", "UTILZ", "utilzChk", "개인정보 수집 및 이용에 동의"),
    ("offer1", "C017900002", "OFFER1", "offerChk1", "개인정보의 제3자 제공에 동의"),
    ("offer2", "C017900004", "OFFER2", "offerChk2", "개인정보의 제3자 제공에 동의"),
    ("offer3", "C017900005", "OFFER3", "offerChk3", "개인정보의 제3자 제공에 동의"),
    ("offer4", "C017900006", "OFFER4", "offerChk4", "개인정보의 제3자 제공에 동의"),
    ("offer5", "C017900007", "OFFER5", "offerChk5", "개인정보의 제3자 제공에 동의"),
]
_COUNT_KEY = {"uniq": "uniq", "utilz": "utilz", "offer1": "offer1", "offer2": "offer2", "offer3": "offer3", "offer4": "offer4", "offer5": "offer5"}
_NEED_KEY = {
    "uniq": "consntNeceUniqYn", "utilz": "consntNeceUtilzYn", "offer1": "consntNeceOfferYn1", "offer2": "consntNeceOfferYn2",
    "offer3": "consntNeceOfferYn3", "offer4": "consntNeceOfferYn4", "offer5": "consntNeceOfferYn5",
}


def consent_given(c: Any, consent_pgm: str, user_no: str, pgm: str) -> bool:
    """True when the student already consented for this program (or it needs no consent)."""
    rows = first_list(c.call(COM + "bsns/piam/finConsntMngtFgChk.action", {"SNU": {"strPgmCd": consent_pgm, "strPersNo": user_no}}, pgm))
    if not rows:
        return True
    r = rows[0]
    return _s(r.get("consntYn")) == "Y" and _s(r.get("persInfoConsntMngtFg")) == "C018300001"


def _html_cell(v: Any) -> Any:
    if isinstance(v, str):
        return v.replace("\n", "<br>").replace(" ", "&nbsp;")
    return v


def consent_form(c: Any, consent_pgm: str, pgm: str) -> dict[str, Any]:
    """The consent popup's content: purpose, terms and one item per section with its id and text."""
    head = first_row(c.call(COM + "bsns/piam/findPrgmPersInfoAgreeCtntList.action", {"SNU": {"strPgmCd": consent_pgm, "cscLocale": "ko_KR"}}, pgm))
    struct = first_row(c.call(COM + "bsns/piam/findUtilzOffer.action", {"SNU": {"strPgmCd": consent_pgm}}, pgm))
    items: list[dict[str, Any]] = []
    raw_rows: dict[str, list[dict[str, Any]]] = {}
    for key, type_fg, ds, chk, question in _CONSENT_TYPES:
        if (_int(struct.get(_COUNT_KEY[key])) or 0) <= 0:
            continue
        rows = first_list(
            c.call(COM + "bsns/piam/findPersInfoApplyOrginlCtnt.action", {"SNU": {"strPgmCd": consent_pgm, "strPersInfoConsntTypeFg": type_fg, "cscLocale": "ko_KR"}}, pgm)
        )
        raw_rows[key] = rows
        details = []
        for r in rows[:10]:
            if key.startswith("offer"):
                details.append(
                    {
                        "to": _strip_html(r.get("offerBreuNm"), 120),
                        "purpose": _strip_html(r.get("offerPurp"), 200),
                        "items": _strip_html(r.get("offerItemList"), 300),
                        "keep": _strip_html(r.get("possUtilizTermNm"), 80),
                    }
                )
            else:
                details.append(
                    {
                        "kind": _strip_html(r.get("persInfoFgNm"), 60),
                        "items": _strip_html(r.get("colectItemList"), 300),
                        "use": _strip_html(r.get("concBussList"), 200),
                        "basis": _strip_html(r.get("lawordAndBasiCtnt"), 200),
                    }
                )
        items.append(
            {
                "id": f"consent_{key}",
                "text": f"※ 위 사항을 충분히 이해하였으며, {question}하십니까?",
                "required": _s(struct.get(_NEED_KEY[key])) == "Y",
                "details": details,
            }
        )
    return {
        "purpose": _strip_html(head.get("colectAndUtilizPurp"), 400),
        "keep_period": _s(head.get("possTermFgNm")),
        "use_period": _s(head.get("utilizTermFgNm")),
        "notice": "개인정보 수집·이용 및 제공 동의를 거부할 수 있지만, 거부하면 이 신청 서비스 이용이 제한돼.",
        "items": items,
        "_orig_no": head.get("persInfoConsntOrginlNo"),
        "_rows": raw_rows,
        "_found": bool(struct),
    }


def consent_public(form: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in form.items() if not k.startswith("_")}


# Which text columns PopPersInfoAgree turns into HTML (newline -> <br>, space -> &nbsp;) before it shows the
# rows, per section; it does this only when the FIRST row's column is non-empty, and the converted rows are
# what it sends back in the save.
_HTML_COLS = {
    "uniq": ("colectItemList", "concBussList", "lawordAndBasiCtnt"),
    "utilz": ("colectItemList", "concBussList", "lawordAndBasiCtnt"),
    "offer1": ("offerItemList",), "offer2": ("offerItemList",), "offer3": ("offerItemList",),
    "offer4": ("offerItemList",), "offer5": ("offerItemList",),
}


def consent_save_request(consent_pgm: str, form: dict[str, Any], agreed: set[str]) -> tuple[str, dict[str, Any]]:
    """(url, body) exactly as PopPersInfoAgree's 전송 button builds them (screen code, not a live send)."""
    body: dict[str, Any] = {}
    snu: dict[str, Any] = {"persInfoConsntOrginlNo": form.get("_orig_no"), "pgmCd": consent_pgm}
    for key, _type, ds, chk, _q in _CONSENT_TYPES:
        rows = form["_rows"].get(key)
        if rows is None:
            body[f"MSV_BSNS111_{ds}"] = []  # unshown section: empty grid, and no radio -> key left out
            continue
        cols = [f for f in _HTML_COLS[key] if rows and _s(rows[0].get(f)).strip()]
        conv = []
        for r in rows:
            r2 = dict(r)
            for f in cols:
                r2[f] = _html_cell(r2.get(f))
            conv.append(r2)
        body[f"MSV_BSNS111_{ds}"] = conv
        snu[chk] = "Y" if f"consent_{key}" in agreed else "N"
    body["SNU"] = snu
    url = COM + ("bsns/piam/insertPersInfoAgreeCtntListMsg.action" if consent_pgm == "S050202" else "bsns/piam/insertPersInfoAgreeCtntList.action")
    return url, body


def save_consent(c: Any, consent_pgm: str, form: dict[str, Any], agreed: set[str], pgm: str = "") -> None:
    """Send the consent save. The popup runs on the screen that opened it, so the request carries that
    screen's program code (`consent_pgm`; the scholarship hub opens it as S050202). `pgm` is kept for callers."""
    url, body = consent_save_request(consent_pgm, form, agreed)
    c.call(url, body, consent_pgm or pgm)


# ---------------------------------------------------------------------------
# Confirmations (pledges / consents the caller must answer)
# ---------------------------------------------------------------------------


def norm_confirmations(given: Any) -> set[str]:
    if given is None:
        return set()
    if isinstance(given, str):
        given = [x for x in re.split(r"[,\s]+", given) if x]
    if isinstance(given, dict):
        return {_s(k) for k, v in given.items() if v is True or _s(v).lower() in ("y", "yes", "true", "1", "동의")}
    if not isinstance(given, (list, tuple, set)):
        raise security.InputValidationError("confirmations는 확인한 항목 id 목록으로 줘.")
    return {_s(x) for x in given if _s(x)}


def missing_confirmations(required: list[dict[str, Any]], given: set[str]) -> list[dict[str, Any]]:
    return [r for r in required if r.get("required", True) and r["id"] not in given]


# ---------------------------------------------------------------------------
# Attachments (common file popup)
# ---------------------------------------------------------------------------


def load_attachments(files: Any, *, allow_arbitrary_local: bool) -> list[dict[str, Any]]:
    if not files:
        return []
    if isinstance(files, (str, dict)):
        files = [files]
    loaded = etl_acts._load_files(list(files), allow_arbitrary_local=allow_arbitrary_local)
    if len(loaded) > MAX_ATTACH_FILES:
        raise security.InputValidationError(f"첨부파일은 {MAX_ATTACH_FILES}개까지만 올릴게.")
    return loaded


def attached_files(c: Any, attc_no: str, pgm: str) -> list[str]:
    if not attc_no:
        return []
    # PopFileMngt's search row is an addRow() row (rowStatus "insert") with attcFileNo/masterId set on it.
    search = {"rowStatus": "insert", "attcFileNo": attc_no, "masterId": attc_no}
    rows = first_list(c.call(COM + "sstm/attc/findFileMngt.action", {"SNU": search}, pgm))
    names = [_s(r.get("orginlFileNm") or r.get("fileNm") or r.get("logicFileNm") or r.get("fileCtnt")) for r in rows]
    names = [n for n in names if n]
    if not names:
        r = first_row(c.call(COM + "sstm/attc/findFileCtnt.action", {"SNU": {"attcFileNo": attc_no}}, pgm,
                          query={"attcFileNo": attc_no}), "GRD_SSTM040")
        if _s(r.get("fileCtnt")):
            names = [_s(r.get("fileCtnt"))]
    return names


FILE_TOKEN_URL = "/com/file/common/issueFileToken.action"


def file_token(c: Any, pgm: str) -> str:
    """PopFileMngt (since 2026-11-16) asks for a one-use upload token right before each upload:
    {"SNU": {"pgmCd": <screen program>}} -> FILE_TOKEN [{fileToken, errMsg}]. errMsg stops the upload;
    any other failure uploads with an empty token, as the screen does."""
    try:
        data = c.call(FILE_TOKEN_URL, {"SNU": {"pgmCd": pgm}}, pgm)
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        return ""
    rows = _rows(data, "FILE_TOKEN")
    if not rows:
        return ""
    if _s(rows[0].get("errMsg")):
        raise RuntimeError(f"마이스누가 첨부 업로드를 받지 않았어: {_strip_html(rows[0].get('errMsg'), 200)} 신청은 보내지 않았어.")
    return _s(rows[0].get("fileToken"))


def upload_path(token: str) -> str:
    # encodeURIComponent keeps A-Z a-z 0-9 - _ . ! ~ * ' ( )
    return UPLOAD_URL + "&fileToken=" + urllib.parse.quote(token, safe="-_.!~*'()")


def upload_attachments(c: Any, loaded: list[dict[str, Any]], pgm: str, *, attc_no: str = "") -> tuple[str, list[str]]:
    """Upload files into one attachment group (new group unless `attc_no`); returns (attc_no, names on server).

    Same steps as the common file popup (PopFileMngt): group id = existing or a new lower-case UUID used as
    attcFileNo and masterId, a fresh token per file, multipart form attcFileNo/masterId/attcFile/pgtFlag=2nd/
    outSidDvs="" posted to the upload URL with &fileToken=..., then the list is read back."""
    group = attc_no or str(uuid.uuid4())
    for f in loaded:
        token = file_token(c, pgm)
        c.upload(upload_path(token), {"attcFileNo": group, "masterId": group, "pgtFlag": "2nd", "outSidDvs": ""}, [f])
    names = attached_files(c, group, pgm)
    if len(names) < len(loaded):
        raise RuntimeError(
            "첨부파일을 올렸는데 마이스누 첨부 목록에서 확인되지 않았어. 신청은 보내지 않았어. 화면에서 직접 첨부해 줘."
        )
    return group, names


def mask_phone(p: str) -> str:
    d = re.sub(r"[^0-9]", "", _s(p))
    if len(d) < 8:
        return "등록 안 됨" if not d else "****"
    return f"{d[:3]}-****-{d[-4:]}"


def valid_phone(p: str) -> bool:
    return bool(re.fullmatch(r"(01[016789]|02|0[3-9][0-9])-?[0-9]{3,4}-?[0-9]{4}", _s(p)))
