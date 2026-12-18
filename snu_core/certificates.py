"""
Electronic certificates (전자증명서) from mySNU (`snu_core.certificates`).

- `mysnu_cert_list`: which certificates the signed-in student can issue now (kinds, Korean/English, fee,
  issuing office, print options) and whether issuing is blocked (library books, loan arrears, status).
- `mysnu_cert_history`: own application/issue history (electronic, internet print, postal), with validity.
- `mysnu_cert_download`: saves an issued, still-valid electronic certificate PDF into `downloads_dir()`.
- `mysnu_cert_issue`: applies for electronic certificates. Preview by default; sent only with `execute=True`
  (`access_tier="full"`). Electronic certificates cost nothing at SNU, so no payment is involved; if the
  site ever lists a fee, the request is refused and the student pays on the site.

Reads are `access_tier="personal-read"`. Output is a whitelist: resident registration number, birth date,
address, phone, e-mail and student number from SHINE are never copied into results.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from . import clock, library, paths, security, sso
from . import shine_forms as sf
from .mysnu import _client, _date, _first, _int, _rows, _s

PGM_ISSUE = "S160109"
PGM_HISTORY = "S160103"
_SSFC = "/cer/icis/ssfc/"
_ICAI = "/cer/icis/icai/"
ELECTRONIC = "U120300008"  # 증명발급방법: 전자증명
STUDENT = "C020100008"
OUTSIDER = "C020100009"
ISSUED = "U120500001"

# 영문 증명서 사용처 (A0178, the choices the SNU page offers)
PURPOSES = {
    "A017800001": "학교제출용",
    "A017800020": "기관제출용",
    "A017800007": "은행제출용(대출보증은제외)",
    "A017800018": "병원제출용",
    "A017800029": "기타",
}
# Year choice a certificate needs (optVal key, SHINE endpoint that lists the choices)
_YEAR_OPTIONS = {
    "22": ("optVal4", "/cer/ctis/ctis/findCerteStuInfo.action"),
    "65": ("optVal16", "/cer/ctis/ctis/findCerteStuInfo6.action"),
}
# 교육비납입증명서 (연말정산용): issued only in the NTS year-end tax window the school sets, and the
# school screen makes the student acknowledge a notice first (PaidCfmDocPop.html).
TAX_CERT = "65"
_TAX_PERIOD_PATH = "/cer/ctis/ctis/findCerteStuInfo7.action"
TAX_NOTICE = {
    "id": "paid_doc_notice",
    "text": (
        "[안내문] 소득세법 개정으로 연말정산 교육비 공제 시 직계비속 등(학생)이 한국장학재단에서 학자금대출하여 "
        "납부한 교육비는 부모의 교육비 공제 대상에서 제외됩니다. 과다세액공제를 받은 경우 향후 가산세가 추징될 수 "
        "있으니 유의하시기 바랍니다. 위 사항을 숙지하였습니다."
    ),
    "required": True,
}
# Certificates whose SHINE flow this tool does not drive
_NOT_DRIVEN = {
    "64": "교원자격증 증명서는 학교 화면에서 SNU 비밀번호를 한 번 더 입력해야 해서 이 도구로 신청하지 않아 (비밀번호는 다루지 않아). 마이스누 > 증명서 > 전자증명서 발급에서 신청해.",
}
_OPT_KEY = re.compile(r"^optVal(1[0-6]|[1-9]|68)$")
_OPT_VAL = re.compile(r"^[A-Za-z0-9,]{0,80}$")
UNVERIFIED_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."


# ---------------------------------------------------------------------------
# Printed marks the certificate pages compute in the browser (석차, 포상, 학년수료, 휴학 표시)
# ---------------------------------------------------------------------------
# Both certificate pages work these out in JavaScript before they fill the basket, from the student's
# record and three read calls, and send them with the basket and with the application. The rules below
# are the pages' own (TsaStdStaffFgChoice.html for electronic, StdStaffFgChoicePst.js for postal),
# including JavaScript's loose comparison: two strings compare as text, anything else as numbers.

_UNDEF = object()  # a JavaScript `undefined` (the key is left out of the JSON body)


def _js_str(v: Any) -> str:
    if v is _UNDEF:
        return "undefined"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        if v != v:
            return "NaN"
        return str(int(v)) if v.is_integer() and abs(v) < 1e21 else repr(v)
    return str(v)


def _js_num(v: Any) -> float:
    if v is None:
        return 0.0
    if v is _UNDEF:
        return float("nan")
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    t = str(v).strip()
    if not t:
        return 0.0
    try:
        return float(t)
    except ValueError:
        return float("nan")


def _js_cmp(a: Any, op: str, b: Any) -> bool:
    """JavaScript `a < b` etc.: text order when both are strings, numeric otherwise (NaN is never true)."""
    if isinstance(a, str) and isinstance(b, str):
        x, y = a.encode("utf-16-be"), b.encode("utf-16-be")
    else:
        x, y = _js_num(a), _js_num(b)
        if x != x or y != y:
            return False
    return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


def _hidden(v: Any) -> Any:
    """A value after the page's setValue on a hidden input: text, except null/undefined stay as they are."""
    return v if v is None or v is _UNDEF else _js_str(v)


_GRADUATED = ("U030300037", "U030300038", "U030300039")
_COMPLETED = ("U030300041", "U030300042")
_ON_LEAVE = ("U030300004", "U030300005", "U030300008", "U030300009", "U030300014", "U030300045", "U030300046", "U030300047")
# (from, to, [(below, name), ...], top name) by graduation date; the 1990-1994 names differ per page.
_PRIZE_TABLES = {
    "electronic": (
        ("1972.12.29", "1989.02.01", (("3.4", "없 음"), ("3.6", "우 등"), ("3.9", "준 최 우 등")), "최 우 등"),
        ("1989.02.01", "1990.02.01", (("3.4", "없 음"), ("3.6", "준 우 등"), ("3.9", "우 등")), "최 우 등"),
        ("1990.02.01", "1994.04.07", (("3.4", "없 음"), ("3.6", "우 등"), ("3.9", "준 최 우 등")), "최 우 등"),
        ("1994.04.07", None, (("3.6", "없 음"), ("3.9", "우 등")), "최 우 등"),
    ),
    "postal": (
        ("1972.12.29", "1989.02.01", (("3.4", "없 음"), ("3.6", "우 등"), ("3.9", "준 최 우 등")), "최 우 등"),
        ("1989.02.01", "1990.02.01", (("3.4", "없 음"), ("3.6", "준 우 등"), ("3.9", "우 등")), "최 우 등"),
        ("1990.02.01", "1994.04.07", (("3.4", "없 음"), ("3.6", "준 우 등"), ("3.9", "준 최 우 등")), "최 우 등"),
        ("1994.04.07", None, (("3.6", "없 음"), ("3.9", "우 등")), "최 우 등"),
    ),
}


def _prize(variant: str, grdt_dt: Any, avg: Any, current: Any) -> Any:
    for lo, hi, steps, top in _PRIZE_TABLES[variant]:
        if _js_cmp(grdt_dt, ">=", lo) and (hi is None or _js_cmp(grdt_dt, "<", hi)):
            prev = None
            for below, name in steps:
                if (prev is None or _js_cmp(avg, ">=", prev)) and _js_cmp(avg, "<", below):
                    return name
                prev = below
            return top if _js_cmp(avg, ">=", prev) else current
    return current


def _year_done(variant: str, v: dict[str, Any]) -> Any:
    """학년수료 표시 (shyrCeteNm), the page's branches in its own order."""
    schyy, tt, mod, cors, mj = v["schyy"], v["ttPnt"], v["schregModFg"], v["corsFg"], v["mjCd"]
    grad = mod in _GRADUATED

    def by(points: tuple[int, ...]) -> str | None:
        names = ("(수료내용없음)", "(1학년 수료)", "(2학년 수료)", "(3학년 수료)")
        for limit, name in zip(points, names):
            if _js_cmp(tt, "<", limit):
                return name
        return None

    if variant == "electronic":
        if _js_cmp(schyy, "<=", 19952):
            return "(졸업)" if grad else (by((36, 72, 108, 140)) or "(4학년 수료)")
        if cors == "C013300001":
            if grad:
                return "(졸업)"
            hit = by((33, 65, 98, 130))
            if hit:
                return hit
            if _js_cmp(tt, "<", 160) or (_js_cmp(tt, ">=", 160) and mj != "4012"):
                return "(4학년 수료)"
            return "(5학년 수료)"
        if grad:
            return "(졸업)"
        if mod in _COMPLETED:
            return "(수료)"
        return by((33, 65, 98, 130)) or "(4학년 수료)"
    # postal page
    if _js_cmp(schyy, "<=", 19952):
        return by((36, 72, 108, 140)) or ("(졸업)" if grad else "(4학년 수료)")
    if cors == "C013300001":
        hit = by((33, 65, 98, 130))
        if hit:
            return hit
        if _js_cmp(tt, "<", 160) or (_js_cmp(tt, ">=", 160) and mj != "4012"):
            return "(졸업)" if grad else "(4학년 수료)"
        return "(졸업)" if grad else "(5학년 수료)"
    hit = by((33, 65, 98, 130))
    if hit:
        return hit
    return "(졸업)" if grad else ("(수료)" if mod in _COMPLETED else "(4학년 수료)")


def _first_of(data: Any) -> dict[str, Any] | None:
    rows = next((x for x in (data or {}).values() if isinstance(x, list)), None) if isinstance(data, dict) else None
    return rows[0] if rows and isinstance(rows[0], dict) else None


def _printed_marks(c: Any, info: dict[str, Any], ds: dict[str, Any], variant: str) -> dict[str, Any]:
    """The values the page puts in rankNm, prizeNm, shyrCeteNm, dayngtFgNm, shyrCeastNm, shyrCeastReshNm,
    shyrCeastDay (and, on the electronic page, strOutsidSchaffFg/RecvNo, which stay out when absent)."""
    out: dict[str, Any] = {k: "" for k in ("rankNm", "prizeNm", "shyrCeteNm", "shyrCeastNm", "shyrCeastReshNm", "shyrCeastDay", "dayngtFgNm")}
    v: dict[str, Any] = {"avgMrks": "", "ttPnt": "", "stuTot": "", "schyy": ""}
    if _s(info.get("userFg")) == STUDENT:
        body = dict(ds, persNo=ds.get("gubun"))
        cer = _first_of(c.call("/cer/ctis/ctis/findCerteInfo.action", {"SNU": dict(body, prcorsGubun=ds.get("prcorsGubun"))}, PGM_ISSUE))
        if cer:
            for k in ("avgMrks", "ttPnt", "stuTot", "schyy"):
                v[k] = _hidden(cer.get(k, _UNDEF))
        r3 = _first_of(c.call("/cer/ctis/ctis/findCerteStuInfo3.action", {"SNU": body}, PGM_ISSUE))
        if r3:
            out["shyrCeastReshNm"] = _hidden(r3.get("schyyShtmFg", _UNDEF))
        r4 = _first_of(c.call("/cer/ctis/ctis/findCerteStuInfo4.action", {"SNU": body}, PGM_ISSUE))
        if r4:
            out["shyrCeastDay"] = _hidden(r4.get("schregModDt", _UNDEF))
        if variant == "electronic":
            ro = _first_of(c.call("/cer/ctis/ctis/findOutsidSchaffFList.action", {"SNU": body}, PGM_ISSUE))
            if ro:
                out["strOutsidSchaffFg"] = ro.get("outsidSchaffFg", _UNDEF)
                out["strOutsidSchaffRecvNo"] = ro.get("outsidSchaffRecvNo", _UNDEF)
    if info.get("oldGubun") != "N":
        return out
    v.update(
        grdtDt=_hidden(info.get("grdtDt", _UNDEF)), grdtRank=_hidden(info.get("grdtRank", _UNDEF)),
        dayngtFg=_hidden(info.get("dayngtFg", _UNDEF)), mjCd=_hidden(info.get("mjCd", _UNDEF)),
        corsFg=_hidden(ds.get("corsFg", _UNDEF)), schregModFg=info.get("schregModFg"), shyr=info.get("shyr", _UNDEF),
    )
    out["prizeNm"] = _prize(variant, v["grdtDt"], v["avgMrks"], out["prizeNm"])
    out["shyrCeteNm"] = _year_done(variant, v)
    out["rankNm"] = _js_str(v["grdtRank"]) + "/" + _js_str(v["stuTot"])
    out["dayngtFgNm"] = "(야간과정)" if v["dayngtFg"] == "C013200002" else ""
    if v["schregModFg"] in _ON_LEAVE:
        out["shyrCeastNm"] = "(" + _js_str(v["shyr"]) + "학년 휴학)"
    return out


def _json_ready(d: dict[str, Any]) -> dict[str, Any]:
    """Drop JavaScript-undefined values, as JSON.stringify does."""
    return {k: x for k, x in d.items() if x is not _UNDEF}


def _identities(c: Any) -> list[dict[str, Any]]:
    rows = _rows(c.call(_SSFC + "findStuInfoGubun.action", {}, PGM_ISSUE), "GRD_CERT004")
    return [r for r in rows if _s(r.get("stunoDept"))]


def _identity_params(row: dict[str, Any]) -> dict[str, str]:
    parts = (_s(row.get("stunoDept")).split("|") + ["", "", ""])[:3]
    return {"gubun": parts[0], "departmentCd": parts[1], "prcorsGubun": parts[2]}


def _profile(c: Any, params: dict[str, str]) -> dict[str, Any]:
    info = _first(c.call(_SSFC + "findStuInfoGubunDsp.action", {"SNU": params}, PGM_ISSUE), "GRD_CERT004")
    if not info:
        raise RuntimeError("마이스누 증명서 화면에서 신분 정보를 받지 못했어.")
    return info


def _dataset(info: dict[str, Any], params: dict[str, str]) -> dict[str, Any]:
    """The page's search dataset for one identity, limited to what the certificate calls use."""
    user_fg = _s(info.get("userFg"))
    keep = (
        "stuno", "rpstPersNo", "schregFg", "schregFgNm", "cptnCorsFg", "progCorsFg", "progCorsFgNm", "stdFg",
        "entrFg", "schregModFg", "userFg", "univsCd", "departmentCd", "mjCd", "grdtRank", "dayngtFg",
        "dayngtFgNm", "grdtDt", "shyr", "oldGubun", "phdDegrGvup", "posiBreuCd", "posiDeptCd", "staffFg",
        "staffFgNm", "hoofStFg", "prcorsYn", "korName", "engNm", "aplytTelno", "aplytHandpNo", "aplytEmail",
        "eStuno",
    )
    ds: dict[str, Any] = {k: info.get(k) for k in keep if k in info}
    ds.update(params)
    ds.update(
        {
            "strStuno": info.get("stuno"),
            "persNo": info.get("stuno"),
            "corsFg": info.get("staffFg") if user_fg == OUTSIDER else info.get("progCorsFg"),
            "progCorsFgNm": info.get("staffFgNm") if user_fg == OUTSIDER else info.get("progCorsFgNm"),
            "certeIssuMthdFg": ELECTRONIC,
            "cdGuLst": "2",
            "elCertIssuObjYn": "Y",
            "aplytNm": info.get("korName"),
            "streStuno": info.get("eStuno"),
        }
    )
    return ds


def _identity_label(info: dict[str, Any]) -> str:
    bits = [_s(info.get("univsKorNm")), _s(info.get("departmentKorNm")), _s(info.get("progCorsFgNm") or info.get("staffFgNm")), _s(info.get("schregFgNm"))]
    return " ".join(b for b in bits if b) or "신분"


def _pick_identity(c: Any, identity: int) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    ids = _identities(c)
    if not ids:
        raise RuntimeError("증명서를 발급할 수 있는 신분(학적)이 마이스누에 없어.")
    if identity < 0 or identity >= len(ids):
        raise security.InputValidationError(f"identity는 0부터 {len(ids) - 1} 사이로 줘.")
    params = _identity_params(ids[identity])
    info = _profile(c, params)
    return info, _dataset(info, params), ids


def _any_row(data: dict[str, Any] | None) -> dict[str, Any]:
    for v in (data or {}).values():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            return v[0]
        if isinstance(v, dict):
            return v
    return {}


def _blockers(c: Any, ds: dict[str, Any]) -> list[str]:
    out: list[str] = []
    # The page lets a student through only when issuYn is "Y" and both checks answer; anything
    # else (no answer included) blocks here too.
    lmt = _any_row(c.call(_SSFC + "findStuLmtInfo.action", {"SNU": ds}, PGM_ISSUE))
    if _s(lmt.get("issuYn")).upper() != "Y":
        out.append("학교가 지금 이 신분으로는 증명서 발급을 막아 두었어 (학적 상태 확인 필요).")
    checks = (
        ("findStuBookEai.action", "도서관 대출 도서를 오래 반납하지 않아 증명서 발급이 막혀 있어. 반납하면 풀려 (중앙도서관 대출실).", "도서관 연체"),
        ("findStuLendTtAmtInfo.action", "대여장학금 미납이 있어 발급이 막혀 있어 (복지과 문의).", "대여장학금 미납"),
    )
    for path, blocked, what in checks:
        try:
            cnt = _int(_any_row(c.call(_SSFC + path, {"SNU": ds}, PGM_ISSUE)).get("cnt"))
        except sso.SESSION_ERRORS:
            raise
        except Exception:
            cnt = None
        if cnt is None:
            out.append(f"{what} 여부를 학교에서 확인하지 못해서 보내지 않아. 잠시 뒤에 다시 해 줘.")
        elif cnt > 0:
            out.append(blocked)
    return out


def _cert_rows(c: Any, ds: dict[str, Any]) -> list[dict[str, Any]]:
    user_fg = _s(ds.get("userFg"))
    path = {STUDENT: "findCerteCdRegList", OUTSIDER: "findCerteCdRegStuOutList"}.get(user_fg, "findCerteCdRegStaffList")
    data = c.call(_SSFC + path + ".action", {"SNU": ds}, PGM_ISSUE)
    return next((v for v in data.values() if isinstance(v, list)), []) or []


def _conditions(c: Any) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {}
    for r in _rows(c.call("/cer/bsim/ctcr/findCertCondList.action", {}, PGM_ISSUE), "WSD_CERT015"):
        code, nm = _s(r.get("certCondFg")), _s(r.get("certCondFgNm"))
        if code and nm and code != "U120700000":
            out.setdefault(_s(r.get("certCd")), []).append({"code": code, "name": nm})
    return out


def _year_choices(c: Any, ds: dict[str, Any], cert: str) -> list[dict[str, str]]:
    if cert not in _YEAR_OPTIONS:
        return []
    _, path = _YEAR_OPTIONS[cert]
    body = dict(ds, persNo=ds.get("gubun"))
    rows = next((v for v in c.call(path, {"SNU": body}, PGM_ISSUE).values() if isinstance(v, list)), []) or []
    return [{"value": _s(r.get("yearCd")), "name": _s(r.get("yearCdNm") or r.get("korNm"))} for r in rows if _s(r.get("yearCd"))]


def _tax_period(c: Any, ds: dict[str, Any]) -> dict[str, Any]:
    """The 교육비납입증명서 issue window, as the school screen checks it before sending."""
    body = dict(ds, persNo=ds.get("gubun"))
    rows = next((v for v in c.call(_TAX_PERIOD_PATH, {"SNU": body}, PGM_ISSUE).values() if isinstance(v, list)), []) or []
    if not rows or not isinstance(rows[0], dict):
        return {"open": False}
    r = rows[0]
    fr, to, today = _s(r.get("recvFrDt")), _s(r.get("recvToDt")), _s(r.get("sysDt"))
    out: dict[str, Any] = {"open": _s(r.get("recvDtYn")).upper() != "N" and bool(fr and to and today) and fr <= today <= to}
    if fr and to:
        out["from"], out["to"] = _date(fr), _date(to)
    return out


def _cert_public(r: dict[str, Any], conds: dict[str, list[dict[str, str]]]) -> dict[str, Any]:
    code = _s(r.get("certCd"))
    out = {
        "code": code,
        "name": _s(r.get("certKorNm")),
        "korean": True,
        "english": _s(r.get("engCertIssuObjYn")).upper() == "Y",
        "fee_korean": _int(r.get("korIssuAmt")) or 0,
        "fee_english": _int(r.get("engIssuAmt")) or 0,
        "office": _s(r.get("certMngtBreuCdNm")),
        "method": _s(r.get("certeIssuMthdNm")) or "전자증명서",
    }
    if conds.get(code):
        out["print_options"] = conds[code]
    if code in _NOT_DRIVEN:
        out["issue_here"] = False
    return out


def cert_list(*, identity: int = 0, client: Any = None) -> dict[str, Any]:
    """Certificates the student can issue electronically now, with fees, languages and print options."""
    c = _client(client)
    info, ds, ids = _pick_identity(c, int(identity or 0))
    blockers = _blockers(c, ds)
    rows = _cert_rows(c, ds)
    conds = _conditions(c)
    certs = [_cert_public(r, conds) for r in rows if _s(r.get("certCd"))]
    for cert in certs:
        try:
            if cert["code"] in _YEAR_OPTIONS:
                cert["year_choices"] = _year_choices(c, ds, cert["code"])
            if cert["code"] == TAX_CERT:
                cert["issue_window"] = _tax_period(c, ds)
        except sso.SESSION_ERRORS:
            raise
        except Exception:
            pass
    result: dict[str, Any] = {
        "ok": True,
        "source": "마이스누 > 증명서 > 전자증명서 발급",
        "identity": int(identity or 0),
        "identities": [
            {"index": i, "label": _identity_label(info if i == int(identity or 0) else _profile(c, _identity_params(r)))}
            for i, r in enumerate(ids)
        ],
        "can_issue": not blockers,
        "certificates": certs,
        "english_purposes": [{"code": k, "name": v} for k, v in PURPOSES.items()],
        "notes": [
            "전자증명서는 발급 후 30일 동안 유효한 PDF야. 발급 신청은 \ue000mysnu_cert_issue\ue001(기본 미리 보기)로 하고, 받은 PDF는 \ue000mysnu_cert_download\ue001로 저장해.",
            "영문 증명서는 학적에 영문 이름이 있어야 신청돼 (학교 화면도 영문 부수를 막음).",
        ],
    }
    if blockers:
        result["blocked_reasons"] = blockers
    return result


# ---------------------------------------------------------------------------
# History & download
# ---------------------------------------------------------------------------

_KINDS = {"electronic": ("E", "findInetCertAplyIssuElList", "GRD_CERT005"), "internet": ("I", "findInetCertAplyIssuList", "GRD_CERT002"), "postal": ("P", "findInetCertAplyIssuPstList", "GRD_CERT002")}


def _history_rows(c: Any, kind: str, since: str, until: str) -> list[dict[str, Any]]:
    g, path, key = _KINDS[kind]
    body = {"SNU": {"begDt": since, "endDt": until, "isuuGubun": g, "code": "0", "pstGubun": ""}}
    return _rows(c.call(_ICAI + path + ".action", body, PGM_HISTORY), key)


def _norm_day(v: str, default: str) -> str:
    s = re.sub(r"[^0-9]", "", _s(v))
    if not s:
        return default
    if len(s) != 8:
        raise security.InputValidationError("날짜는 YYYY-MM-DD로 줘.")
    return s


def _issue_id(r: dict[str, Any]) -> str:
    return _s(r.get("certIssuSeq")) or _s(r.get("certAplySeq"))


def cert_history(*, kind: str = "electronic", since: str = "", until: str = "", client: Any = None) -> dict[str, Any]:
    """Own certificate applications and issues (electronic by default), newest first."""
    import datetime as _dt

    kind = _s(kind).lower() or "electronic"
    if kind not in _KINDS:
        raise security.InputValidationError("kind는 electronic, internet, postal 중 하나야.")
    today = _today()
    until_d = _norm_day(until, today.strftime("%Y%m%d"))
    since_d = _norm_day(since, (today - _dt.timedelta(days=365 * 3)).strftime("%Y%m%d"))
    c = _client(client)
    rows = _history_rows(c, kind, since_d, until_d)
    items = []
    for r in rows:
        valid_flag = _s(r.get("valdTermChk")).upper()
        item = {
            "id": _issue_id(r),
            "certificate": _s(r.get("certKorNm")),
            "language": _s(r.get("issuLangFgNm")),
            "applied_on": _date(r.get("aplyDt")) if _s(r.get("aplyDt")) else "",
            "issued_on": _date(r.get("issuDt")) if _s(r.get("issuDt")) else "",
            "status": _s(r.get("certeIssuTretStFgNm")),
            "copies": _int(r.get("aplyShts")),
            "fee": _int(r.get("issuAmt")),
        }
        if kind == "electronic":
            item.update(
                valid_from=_date(r.get("valdTermFrDt")) if _s(r.get("valdTermFrDt")) else "",
                valid_until=_date(r.get("valdTermToDt")) if _s(r.get("valdTermToDt")) else "",
                valid=valid_flag == "Y",
                downloadable=valid_flag == "Y" and bool(_s(r.get("elCertFileNo"))),
            )
        items.append({k: v for k, v in item.items() if v not in ("", None)})
    items.sort(key=lambda x: (x.get("applied_on", ""), x.get("id", "")), reverse=True)
    return {
        "ok": True,
        "source": "마이스누 > 증명서 > 증명발급 신청내역 조회",
        "kind": kind,
        "since": f"{since_d[:4]}-{since_d[4:6]}-{since_d[6:]}",
        "until": f"{until_d[:4]}-{until_d[4:6]}-{until_d[6:]}",
        "count": len(items),
        "items": items,
        "notes": ["전자증명서는 유효기간(발급 후 30일) 안에만 내려받을 수 있어. 유효기간이 지났으면 새로 발급 신청해."],
    }


def cert_download(issue_id: str, *, out_path: str = "", client: Any = None) -> dict[str, Any]:
    """Save one issued, still-valid electronic certificate PDF (id from `mysnu_cert_history`)."""
    issue_id = _s(issue_id)
    if not re.fullmatch(r"[0-9A-Za-z]{1,30}", issue_id):
        raise security.InputValidationError("id는 \ue000mysnu_cert_history\ue001가 준 값 그대로 줘.")
    c = _client(client)
    import datetime as _dt

    today = _today()
    rows = _history_rows(c, "electronic", (today - _dt.timedelta(days=400)).strftime("%Y%m%d"), today.strftime("%Y%m%d"))
    row = next((r for r in rows if _issue_id(r) == issue_id), None)
    if row is None:
        raise RuntimeError("그 id의 전자증명서를 최근 발급 내역에서 찾지 못했어. \ue000mysnu_cert_history\ue001로 다시 확인해.")
    if _s(row.get("certeIssuTretStFg")) != ISSUED:
        raise RuntimeError("아직 발급이 끝나지 않은 증명서야.")
    if _s(row.get("valdTermChk")).upper() != "Y":
        raise RuntimeError("유효기간이 지난 전자증명서라 학교가 내려받기를 막아 둬. 새로 발급 신청해.")
    file_no = _s(row.get("elCertFileNo"))
    if not file_no:
        raise RuntimeError("이 증명서에는 내려받을 파일이 없어.")
    files = _rows(c.call("/com/com/sstm/attc/findFileMngt.action", {"search": {"attcFileNo": file_no, "masterId": file_no}}, PGM_HISTORY), "GRD_SSTM040")
    files = [f for f in files if _s(f.get("delYn")).upper() != "Y"]
    if not files:
        raise RuntimeError("학교 파일 서버에서 증명서 파일을 찾지 못했어.")
    f = files[0]
    raw, ctype = c.fetch(
        "/com/download/downloadWebFile.action",
        {"cscLocale": "ko_KR", "pgmCd": PGM_HISTORY, "attcFileNo": _s(f.get("attcFileNo")) or file_no, "attcFileDetaNo": _s(f.get("attcFileDetaNo")) or "0"},
    )
    if not raw.startswith(b"%PDF"):
        raise RuntimeError("PDF 대신 다른 응답이 와서 저장하지 않았어. 마이스누 로그인 상태를 확인해 줘.")
    stem = library.sanitize_filename(f"서울대_{_s(row.get('certKorNm'))}_{_s(row.get('issuLangFgNm'))}_{_s(row.get('aplyDt'))}", fallback="snu_certificate")
    if out_path:
        dest = security.validate_cli_attachment_output_path(out_path, allowed_exts=(".pdf",))
        dest.parent.mkdir(parents=True, exist_ok=True)
    else:
        dest = paths.downloads_dir() / f"{stem}.pdf"
    paths.write_private_bytes(dest, raw)
    return {
        "ok": True,
        "certificate": _s(row.get("certKorNm")),
        "language": _s(row.get("issuLangFgNm")),
        "valid_until": _date(row.get("valdTermToDt")) if _s(row.get("valdTermToDt")) else "",
        "path": str(dest),
        "file_path": str(dest),
        "bytes": len(raw),
        "notes": ["진위 확인용 전자서명이 들어 있는 원본 PDF야. 내용을 고치면 진본 확인이 깨져."],
    }


# ---------------------------------------------------------------------------
# Issue (act)
# ---------------------------------------------------------------------------


def _parse_requests(certs: list[Any], *, max_copies: int = 5) -> list[dict[str, Any]]:
    if not isinstance(certs, list) or not certs:
        raise security.InputValidationError("발급할 증명서를 하나 이상 줘. 예: [{\"code\": \"03\", \"korean\": 1}]")
    if len(certs) > 10:
        raise security.InputValidationError("증명서는 한 번에 10종까지 줘.")
    out = []
    for item in certs:
        if isinstance(item, str):
            item = {"code": item, "korean": 1}
        if not isinstance(item, dict):
            raise security.InputValidationError("증명서는 {code, korean, english} 모양으로 줘.")
        code = _s(item.get("code"))
        if not re.fullmatch(r"[0-9A-Za-z]{1,4}", code):
            raise security.InputValidationError(f"증명서 코드가 이상해: {code!r}")
        kor = (_int(item.get("korean")) or 0) if "korean" in item else (0 if item.get("english") else 1)
        eng = _int(item.get("english")) or 0
        if not (0 <= kor <= max_copies and 0 <= eng <= max_copies) or kor + eng == 0:
            raise security.InputValidationError(f"국문·영문 부수는 0~{max_copies}부, 합쳐서 1부 이상이야.")
        out.append({"code": code, "korean": kor, "english": eng})
    if len({r["code"] for r in out}) != len(out):
        raise security.InputValidationError("같은 증명서는 한 번만 줘 (부수로 조절).")
    return out


# Options the page requires before it sends these certificates (year/term choices).
_REQUIRED_OPTS = {"21": "optVal3", "35": "optVal5"}
# Print flags the page sends as "N" unless the student ticks them.
_PRINT_FLAGS = ("basi40Mrks", "basi45Mrks", "specifyMrks", "originalMarkYn", "juMinMarkYn", "pctScor")


def _option_problems(c: Any, ds: dict[str, Any], code: str, name: str, opts: dict[str, str]) -> list[str]:
    out = []
    if code in _REQUIRED_OPTS and not _s(opts.get(_REQUIRED_OPTS[code])):
        out.append(f"{name}: 학교 화면의 비고(연도/학기)를 골라야 해. options에 `{_REQUIRED_OPTS[code]}` 값을 줘.")
    if code in _YEAR_OPTIONS:
        key = _YEAR_OPTIONS[code][0]
        choices = _year_choices(c, ds, code)
        if code == TAX_CERT and not choices:
            out.append(f"{name}: 출력할 수 있는 교육비납입 내역이 없어 (그해 낸 교육비가 없거나 아직 집계 전).")
        elif choices and not _s(opts.get(key)):
            out.append(f"{name}: 연도를 골라야 해. options에 `{key}`로 " + ", ".join(f"{x['value']}({x['name']})" for x in choices[:12]) + " 중 하나를 줘.")
        elif choices and _s(opts.get(key)) not in {x["value"] for x in choices}:
            out.append(f"{name}: `{key}`는 " + ", ".join(x["value"] for x in choices[:12]) + " 중 하나여야 해.")
    return out


def _basket_matches(basket: list[Any], reqs: list[dict[str, Any]]) -> bool:
    """True when the school's basket holds exactly the requested certificates (and Korean counts)."""
    rows = [b for b in basket if isinstance(b, dict)]
    codes = [_s(b.get("certCdTmp") or b.get("certCd")) for b in rows]
    if not rows or set(codes) != {r["code"] for r in reqs}:
        return False
    if all(b.get("korCntTmp") is not None for b in rows) and not any(r["english"] for r in reqs):
        for r in reqs:
            got = sum(_int(b.get("korCntTmp")) or 0 for b, cd in zip(rows, codes) if cd == r["code"])
            if got != r["korean"]:
                return False
    return True


def _new_matching(new_rows: list[dict[str, Any]], names: list[str]) -> list[dict[str, Any]]:
    """New history rows that are the requested certificates; empty unless every one shows up."""
    hits = [r for r in new_rows if _s(r.get("certKorNm")) in names]
    return hits if set(names) <= {_s(r.get("certKorNm")) for r in hits} else []


def _electronic_bodies(
    ds: dict[str, Any], all_rows: list[dict[str, Any]], reqs: list[dict[str, Any]], opts: dict[str, str], marks: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Basket grid, basket `SNU` and application `SNU` exactly as TsaStdStaffFgChoice.html builds them
    for a student (or open-course outsider).

    - Grid (`dGridCert001.getChangedAllDataList()`): when the list loads, the page sets korCnt/engCnt "0",
      watmRemovYn "N" and the two removal reasons "" on EVERY row, which marks every row changed; so every
      listed certificate goes, the chosen ones with their counts as text (the count drop-downs' values).
    - Options: the page clears optVal1-5, 9, 12-16 and sets optVal13 "U120700004," (학년수료 표시) when the
      list loads; optVal6-8, 10, 11 are staff-only and stay "". issuUseFg/issuUseFgNm are cleared too.
    - Printed marks come from `_printed_marks`.
    """
    want = {r["code"]: r for r in reqs}
    grid = []
    for row in all_rows:
        g = dict(row)
        r = want.get(_s(row.get("certCd")))
        g.update(
            korCnt=str(r["korean"]) if r else "0", engCnt=str(r["english"]) if r else "0",
            watmRemovYn="N", watmRemovResnFg="", watmRemovEtcResnCtnt="",
        )
        if g.get("rowStatus") != "insert":
            g["rowStatus"] = "update"
        grid.append(g)
    opt_block = {f"optVal{i}": "" for i in list(range(1, 12)) + [13, 14, 15, 16]}
    opt_block["optVal13"] = "U120700004,"
    for k in opt_block:
        if k in opts:
            opt_block[k] = _s(opts.get(k))
    flags = {k: "N" for k in _PRINT_FLAGS}
    m = {k: marks.get(k, "") for k in ("rankNm", "prizeNm", "shyrCeteNm", "shyrCeastNm", "shyrCeastReshNm", "shyrCeastDay", "dayngtFgNm")}
    snu_tmp = {
        "strStuno": ds.get("strStuno"), "rpstPersNo": ds.get("rpstPersNo"), "schregFg": ds.get("schregFg"),
        "corsFg": ds.get("corsFg"), "progCorsFgNm": ds.get("progCorsFgNm"), **m,
        **opt_block,
        "issuUseFg": "", "issuUseFgNm": "", "dayngtFgYn": "N",
        "prcorsGubun": ds.get("prcorsGubun"), **flags, "streStuno": ds.get("streStuno"),
    }
    snu_save = {
        "strStuno": ds.get("strStuno"), "rpstPersNo": ds.get("rpstPersNo"), "schregFg": ds.get("schregFg"),
        "corsFg": ds.get("corsFg"), "progCorsFgNm": ds.get("progCorsFgNm"), "stdFg": ds.get("stdFg"),
        "userFg": ds.get("userFg"), "univsCd": ds.get("univsCd"), "departmentCd": ds.get("departmentCd"),
        "certeIssuMthdFg": ELECTRONIC, "aplytTelno": ds.get("aplytTelno"), "aplytHandpNo": ds.get("aplytHandpNo"),
        "aplytEmail": ds.get("aplytEmail"), "aplytNm": ds.get("aplytNm"), "dayngtFgYn": "N",
        "prizeNm": m["prizeNm"], "shyrCeteNm": m["shyrCeteNm"], "rankNm": m["rankNm"], "dayngtFgNm": m["dayngtFgNm"],
        "dayngtFg": ds.get("dayngtFg"), "shyrCeastNm": m["shyrCeastNm"], "shyrCeastReshNm": m["shyrCeastReshNm"],
        "shyrCeastDay": m["shyrCeastDay"],
        # set only when the 대외학사 lookup returned a row; otherwise undefined and left out of the JSON
        "strOutsidSchaffFg": marks.get("strOutsidSchaffFg", _UNDEF), "strOutsidSchaffRecvNo": marks.get("strOutsidSchaffRecvNo", _UNDEF),
        "prcorsGubun": ds.get("prcorsGubun"), "strFileNm": "", "issuUseFg": "", "issuUseFgNm": "",
        "optVal15": opt_block["optVal15"], "STUNO": ds.get("strStuno"), "SCHYY_SHTM_FG": _s(opts.get("optVal68")),
        "strPgmCd": PGM_ISSUE, "streStuno": ds.get("streStuno"),
    }
    if any(r["code"] == TAX_CERT for r in reqs):
        # the notice's own save call (PaidCfmDocPop onClose) doesn't send these
        for k in ("strOutsidSchaffFg", "strOutsidSchaffRecvNo", "strFileNm", "STUNO", "SCHYY_SHTM_FG", "strPgmCd"):
            snu_save.pop(k, None)
    return grid, _json_ready(snu_tmp), _json_ready(snu_save)


def cert_issue(
    certs: list[Any],
    *,
    identity: int = 0,
    purpose: str = "",
    options: dict[str, str] | None = None,
    confirmations: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Apply for electronic certificates. Preview (nothing sent) unless `execute=True`.

    A statement the school screen makes the student acknowledge (the 교육비납입증명서 notice) is listed
    under `needs_confirmation`; it is sent only with that id in `confirmations`.

    `purpose` is accepted for older callers but not sent: the student page never asks for an English
    certificate's use (사용처); only staff and the teacher-certificate flow (not driven here) do.
    """
    given = sf.norm_confirmations(confirmations)
    confirm: list[dict[str, Any]] = []
    reqs = _parse_requests(certs)
    opts = dict(options or {})
    for k, v in opts.items():
        if not _OPT_KEY.match(str(k)) or not _OPT_VAL.match(_s(v)):
            raise security.InputValidationError(f"옵션 {k!r}의 이름이나 값이 이상해 (optVal1~16, 영문·숫자·쉼표).")
    staff_only = sorted(k for k in ("optVal6", "optVal7", "optVal8", "optVal10", "optVal11", "optVal12") if _s(opts.get(k)))
    if staff_only:
        raise security.InputValidationError(", ".join(staff_only) + "은(는) 교직원 화면에만 있는 옵션이라 학생 신청에는 보내지 않아.")
    purpose = _s(purpose)
    if purpose and purpose not in PURPOSES:
        raise security.InputValidationError("purpose는 " + ", ".join(f"{k}({v})" for k, v in PURPOSES.items()) + " 중 하나야.")
    c = _client(client)
    info, ds, _ = _pick_identity(c, int(identity or 0))
    if _s(info.get("userFg")) not in (STUDENT, OUTSIDER):
        raise security.InputValidationError(
            "교직원 신분의 전자증명서는 학교 화면이 다른 항목(재직 상태·보직 등)을 보내서 이 도구로 신청하지 않아. "
            "마이스누 > 증명서 > 전자증명서 발급에서 신청해."
        )
    all_rows = _cert_rows(c, ds)
    available = {(_s(r.get("certCd"))): r for r in all_rows}
    conds = _conditions(c)
    problems: list[str] = []
    selected = []
    for req in reqs:
        row = available.get(req["code"])
        if row is None:
            problems.append(f"{req['code']}번 증명서는 지금 이 신분으로 전자 발급할 수 있는 목록에 없어.")
            continue
        name = _s(row.get("certKorNm"))
        if req["code"] in _NOT_DRIVEN:
            problems.append(_NOT_DRIVEN[req["code"]])
            continue
        if req["english"] and _s(row.get("engCertIssuObjYn")).upper() != "Y":
            problems.append(f"{name}: 영문으로는 발급되지 않아.")
        elif req["english"] and not _s(info.get("engNm")):
            problems.append(f"{name}: 학적에 영문 이름이 없어서 학교 화면이 영문 부수를 막아. 영문 이름을 먼저 등록해 (마이스누 학적 정보).")
        if (_int(row.get("korIssuAmt")) or 0) * req["korean"] + (_int(row.get("engIssuAmt")) or 0) * req["english"] > 0:
            problems.append(f"{name}: 수수료가 있어서 이 도구로는 신청하지 않아. 마이스누 화면에서 직접 결제하고 신청해.")
        if req["code"] == TAX_CERT:
            period = _tax_period(c, ds)
            if not period["open"]:
                when = f" (발급 기간: {period['from']} ~ {period['to']})" if period.get("from") else ""
                problems.append(f"{name}: 지금은 발급 기간이 아니야{when}. 국세청 연말정산 간소화 서비스 기간에만 발급돼.")
            confirm.append(dict(TAX_NOTICE))
        problems += _option_problems(c, ds, req["code"], name, opts)
        selected.append((req, row, name))
    blockers = _blockers(c, ds)
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        # The 재적증명서 1부 issue was confirmed live with the earlier request; the request now follows the
        # page more closely (whole grid, computed print marks), and that exact shape has not been sent yet.
        "request_verified": False,
        "verified": False,
        "verify_note": UNVERIFIED_NOTE,
        "method": "전자증명서 (무료, 발급 후 30일 유효 PDF)",
        "certificates": [
            {"code": req["code"], "name": name, "korean": req["korean"], "english": req["english"], "print_options_available": conds.get(req["code"], [])}
            for req, _row, name in selected
        ],
    }
    if purpose:
        result["purpose_note"] = "학생용 학교 화면은 영문 증명서 사용처를 묻지 않아서 `purpose`는 보내지 않아."
    if confirm:
        result["needs_confirmation"] = confirm
    if blockers or problems:
        result.update(ok=False, status="not_ready", problems=blockers + problems)
        return result
    lacking = sf.missing_confirmations(confirm, given)

    marks = _printed_marks(c, info, ds, "electronic")
    grid, snu_tmp, snu_save = _electronic_bodies(ds, all_rows, reqs, opts, marks)
    if execute and lacking:
        result.update(
            ok=False,
            status="needs_confirmation",
            missing_confirmations=[x["id"] for x in lacking],
            message="학생 본인이 확인해야 하는 안내가 남아서 보내지 않았어. 학생에게 문구를 보여 주고, 확인한 항목 id를 confirmations로 넘겨.",
        )
        return result
    if not execute:
        result.update(
            status="preview",
            message="전자증명서 발급 신청을 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 신청해 (무료). "
            "신청이 끝나면 \ue000mysnu_cert_history\ue001에서 발급 상태를 보고 \ue000mysnu_cert_download\ue001로 PDF를 받아."
            + (" 보내기 전에 `needs_confirmation`의 안내문을 학생에게 보여 주고, 학생이 확인하면 그 id를 confirmations로 넘겨." if confirm else ""),
        )
        return result

    before = {_issue_id(r) for r in _history_rows(c, "electronic", _today_minus(3), _today_minus(0))}
    # The page empties the basket with no parameters at all when it opens (the server knows the user).
    c.call(_SSFC + "findCerteCdRegTmpAllDel.action", {}, PGM_ISSUE)
    tmp = c.call(_SSFC + "findCerteCdRegTmpList.action", {"dGridCert002": grid, "SNU": snu_tmp}, PGM_ISSUE)
    basket = next((v for v in tmp.values() if isinstance(v, list) and v), [])
    if not basket:
        result.update(ok=False, status="basket_failed", message="학교가 신청 목록에 증명서를 담아 주지 않았어. 아무것도 신청되지 않았어.")
        return result
    if not _basket_matches(basket, reqs):
        c.call(_SSFC + "findCerteCdRegTmpAllDel.action", {}, PGM_ISSUE)
        result.update(ok=False, status="basket_mismatch", message="학교 신청 목록에 담긴 증명서가 요청과 달라서 비우고 멈췄어. 아무것도 신청되지 않았어.")
        return result
    c.call(_SSFC + "saveTsaCerteStuInfo.action", {"dGridCert002": basket, "SNU": snu_save}, PGM_ISSUE)
    after_rows = _history_rows(c, "electronic", _today_minus(3), _today_minus(0))
    new = _new_matching([r for r in after_rows if _issue_id(r) not in before], [n for _q, _r, n in selected])
    result.update(
        executed=True,
        ok=bool(new),
        status="applied" if new else "unconfirmed",
        new_items=[{"id": _issue_id(r), "certificate": _s(r.get("certKorNm")), "status": _s(r.get("certeIssuTretStFgNm"))} for r in new],
        message="신청을 보냈고 발급 내역에서 확인했어. \ue000mysnu_cert_download\ue001로 PDF를 받아."
        if new
        else "신청은 보냈지만 발급 내역에서 새 항목을 아직 못 찾았어. 잠시 뒤 \ue000mysnu_cert_history\ue001로 확인해.",
    )
    return result


# ---------------------------------------------------------------------------
# Postal certificates (인터넷 우편신청): applied for here, paid by the student's bank transfer
# ---------------------------------------------------------------------------

POSTAL = "U120300002"  # 증명발급방법: 우편
DOMESTIC, OVERSEAS = "A010500001", "A010500002"
DOMESTIC_DELIVERY = "익일특급"
# The account the postal page shows for 무통장입금 (StdStaffFgChoicePst.html).
POSTAL_ACCOUNT = {"bank": "농협", "account": "301-0146-3422-41", "holder": "서울대학교(학사과)"}
POSTAL_NOTES = [
    "우편 증명서는 신청한 뒤 아래 계좌로 무통장입금해야 발송돼 (입금 다음날부터 국내 3일·국외 1일 안에 발송, 주말·공휴일 제외). 이 도구는 돈을 보내지 않아.",
    "신청자와 입금자가 다르면 `payer_name`에 실제 입금자 이름을 넣어. 그 이름으로 입금이 확인되지 않으면 발송되지 않아.",
]
_POSTAL_OPT_KEYS = {f"optVal{i}" for i in list(range(1, 12)) + [13]}
_PHONE = re.compile(r"^[0-9-]{1,30}$")
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,90}\.[^@\s]{1,20}$")


def _postal_dataset(ds: dict[str, Any]) -> dict[str, Any]:
    out = dict(ds, certeIssuMthdFg=POSTAL, cdGuLst="3")
    out.pop("elCertIssuObjYn", None)
    return out


def _postal_fees(c: Any, cer_tot: int, issu_tot: int) -> tuple[int | None, int | None]:
    """(domestic postage, sealing fee per sheet) as the page asks for them; None when not answered."""
    body = {"SNU": {"cerTot": cer_tot, "issuTot": issu_tot}}
    post = _int((_first(c.call(_SSFC + "findCertePstKorAmt.action", body, PGM_ISSUE), "GRD_CERT004") or {}).get("amt"))
    seal = _int((_first(c.call(_SSFC + "findCerteSealAmt.action", body, PGM_ISSUE), "GRD_CERT004") or {}).get("amt"))
    return post, seal


def _overseas_rates(c: Any) -> list[dict[str, Any]]:
    rows = _rows(c.call(_SSFC + "findCertePstOutList.action", {"SNU": {}}, PGM_ISSUE), "GRD_CERT004")
    return [
        {"code": _s(r.get("frnZipAmtCd")), "carrier": _s(r.get("zipFgNm")), "zone": _s(r.get("zipZoneNm")),
         "countries": _s(r.get("zipZoneDesct")), "amount": _int(r.get("zipAmt"))}
        for r in rows
        if _s(r.get("frnZipAmtCd")) and _s(r.get("useYn") or "Y").upper() == "Y" and (_int(r.get("zipAmt")) or 0) > 0
    ]


def cert_postal_info(*, identity: int = 0, countries: bool = False, client: Any = None) -> dict[str, Any]:
    """Certificates that can be mailed, their fees, postage, sealing fee and overseas rates."""
    c = _client(client)
    _info, ds, _ = _pick_identity(c, int(identity or 0))
    pds = _postal_dataset(ds)
    rows = _cert_rows(c, pds)
    conds = _conditions(c)
    certs = [_cert_public(r, conds) for r in rows if _s(r.get("certCd"))]
    for cert in certs:
        cert.pop("method", None)
        cert.pop("issue_here", None)
    post, seal = _postal_fees(c, 0, 1)
    out: dict[str, Any] = {
        "ok": True,
        "source": "마이스누 > 증명서 > 인터넷 우편신청",
        "certificates": certs,
        "domestic": {"delivery": DOMESTIC_DELIVERY, "postage": post},
        "sealing_fee_per_sheet": seal,
        "postal_allowed": _s(ds.get("userFg")) == STUDENT,
        "overseas_rates": _overseas_rates(c),
        "payment": dict(POSTAL_ACCOUNT, method="무통장입금"),
        "blocked_reasons": _blockers(c, pds) or None,
        "notes": POSTAL_NOTES + ["신청은 \ue000mysnu_cert_postal_apply\ue001(기본 미리 보기)로 해. 해외 배송은 `overseas_rates`의 code와 나라 코드(`countries=true`로 목록)를 줘."],
    }
    if countries:
        out["country_codes"] = [{"code": x["code"], "name": x["name"]} for x in sf.codes(c, "C0102", PGM_ISSUE).get("C0102", [])]
    return {k: v for k, v in out.items() if v is not None}


def _recipient(raw: Any, *, overseas: bool) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise security.InputValidationError("recipient는 {name, zip, address, detail, phone, mobile, email} 모양으로 줘.")
    # _s also folds line breaks into spaces, so every field goes out as one line
    r = {k: _s(raw.get(k)) for k in ("name", "zip", "address", "detail", "phone", "mobile", "email")}
    limits = {"name": 100, "zip": 200 if overseas else 7, "address": 500 if overseas else 200, "detail": 50, "phone": 30,
              "mobile": 30, "email": 100}
    for k in ("name", "zip", "address", "phone", "mobile", "email"):
        if not r[k]:
            raise security.InputValidationError(f"받는 사람 `{k}`가 필요해 (학교 화면 필수 항목).")
    for k, n in limits.items():
        if len(r[k]) > n:
            raise security.InputValidationError(f"받는 사람 `{k}`가 너무 길어 ({n}자 이하).")
    for k in ("phone", "mobile"):
        if not _PHONE.match(r[k]):
            raise security.InputValidationError(f"`{k}`는 숫자와 - 만 써 줘.")
    if not _EMAIL.match(r["email"]):
        raise security.InputValidationError("`email` 형식이 이상해.")
    return r


def _postal_basket_bodies(
    pds: dict[str, Any], all_rows: list[dict[str, Any]], reqs: list[dict[str, Any]], opts: dict[str, str], marks: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Basket grid and basket `SNU` as StdStaffFgChoicePst.js builds them for a student.

    When the list loads the page sets korCnt/engCnt "0" on every row (so every row goes, chosen ones with
    their counts as text), clears optVal1-5, 9 and 13 and then sets optVal13 "U120700004,".
    """
    want = {r["code"]: r for r in reqs}
    grid = []
    for row in all_rows:
        g = dict(row)
        r = want.get(_s(row.get("certCd")))
        g.update(korCnt=str(r["korean"]) if r else "0", engCnt=str(r["english"]) if r else "0")
        if g.get("rowStatus") != "insert":
            g["rowStatus"] = "update"
        grid.append(g)
    opt_block = {f"optVal{i}": "" for i in list(range(1, 12)) + [13]}
    opt_block["optVal13"] = "U120700004,"
    for k in opt_block:
        if k in opts:
            opt_block[k] = _s(opts.get(k))
    m = {k: marks.get(k, "") for k in ("rankNm", "prizeNm", "shyrCeteNm", "shyrCeastNm", "shyrCeastReshNm", "shyrCeastDay", "dayngtFgNm")}
    snu_tmp = {
        "strStuno": pds.get("strStuno"), "rpstPersNo": pds.get("rpstPersNo"), "schregFg": pds.get("schregFg"),
        "corsFg": pds.get("corsFg"), "progCorsFgNm": pds.get("progCorsFgNm"), **m, **opt_block,
        "dayngtFgYn": "N", "prcorsYn": pds.get("prcorsYn"), "prcorsGubun": pds.get("prcorsGubun"),
        **{k: "N" for k in _PRINT_FLAGS},
    }
    return grid, _json_ready(snu_tmp)


def _postal_save_body(
    pds: dict[str, Any], marks: dict[str, Any], rcp: dict[str, str], *, rate: dict[str, Any] | None, country: str,
    payer: str, note: str, sealing: int, seal_each: int, cer_tot: int, postage: int,
) -> dict[str, Any]:
    """The application `SNU` the postal page's 완료 button sends (values as the page holds them).

    - aplyt*Vw: the page reads `$("#aplytNm")` etc., which find the student's record values (hidden inputs
      that come first in the page), not the editable applicant fields; empty record values go as "".
    - Domestic: zipSendNm is left out (the page never fills it), pstAmt is the postage field's text.
      Overseas: zipSendNm "carrier zone", pstAmt the rate as a number, zipNo "" (the page empties the
      domestic zip field and never sends the overseas one) and no detail address.
    - sealngShts is the number 0 without sealing, else the count as text; fileNm is left out (no file).
    """
    m = {k: marks.get(k, "") for k in ("rankNm", "prizeNm", "shyrCeteNm", "shyrCeastNm", "shyrCeastReshNm", "shyrCeastDay", "dayngtFgNm")}
    record = lambda k: "" if pds.get(k) is None else _js_str(pds.get(k))  # noqa: E731 - an input's .val()
    if rate:
        addr1 = " ".join(x for x in (rcp["address"], rcp["detail"], rcp["zip"]) if x)
        addr2 = ""
    else:
        addr1, addr2 = rcp["address"], rcp["detail"]
    pst_amt: Any = rate["amount"] if rate else _js_str(postage)
    seal_total = seal_each * sealing
    body = {
        **{k: pds.get(k) for k in ("strStuno", "rpstPersNo", "schregFg", "corsFg", "progCorsFgNm", "stdFg", "userFg",
                                   "univsCd", "departmentCd", "mjCd")},
        "certeIssuMthdFg": POSTAL,
        **{k: pds.get(k) for k in ("aplytTelno", "aplytHandpNo", "aplytEmail", "aplytNm")},
        "dayngtFgYn": "N", "prizeNm": m["prizeNm"], "shyrCeteNm": m["shyrCeteNm"], "rankNm": m["rankNm"],
        "dayngtFgNm": m["dayngtFgNm"], "dayngtFg": pds.get("dayngtFg"), "shyrCeastNm": m["shyrCeastNm"],
        "shyrCeastReshNm": m["shyrCeastReshNm"], "shyrCeastDay": m["shyrCeastDay"],
        "prcorsYn": pds.get("prcorsYn"), "prcorsGubun": pds.get("prcorsGubun"),
        "zipGubun": OVERSEAS if rate else DOMESTIC,
        "accptPsnNm": rcp["name"], "remitPsnNm": payer or record("aplytNm"),
        "zipSendNm": f"{rate['carrier']} {rate['zone']}" if rate else _UNDEF,
        "zipNo": "" if rate else rcp["zip"],
        "accptPsnAddr": f"{addr1} {addr2}",
        "accptPsnTelno": rcp["phone"], "accptPsnHandpNo": rcp["mobile"], "accptPsnEmail": rcp["email"],
        "sealngShts": str(sealing) if sealing else 0, "sealngAmt": seal_each,
        "aplytNmVw": record("aplytNm"), "aplytEmailVw": record("aplytEmail"), "aplytTelnoVw": record("aplytTelno"),
        "aplytHandpNoVw": record("aplytHandpNo"),
        "cerAmtTot": cer_tot, "sealTotAmt": seal_total, "pstAmt": pst_amt,
        "zipSendAmt": cer_tot + seal_total + postage,
        "zipRemk": note, "fileNm": _UNDEF, "frnAddrCounFg": country if rate else "",
    }
    return _json_ready(body)


def cert_postal_apply(
    certs: list[Any],
    *,
    recipient: dict[str, Any],
    identity: int = 0,
    options: dict[str, str] | None = None,
    overseas_rate: str = "",
    country: str = "",
    sealing: int = 0,
    payer_name: str = "",
    note: str = "",
    applicant: dict[str, Any] | None = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Apply for mailed certificates (preview unless `execute=True`). The student pays by bank transfer.

    The page pre-fills the applicant's phone, mobile and e-mail from mySNU in required fields and will not
    go on while one is empty; `applicant` fills such an empty field. What the page then sends is still the
    mySNU record (see `_postal_save_body`), so `applicant` only satisfies the page's check.
    """
    reqs = _parse_requests(certs, max_copies=30)
    opts = dict(options or {})
    for k, v in opts.items():
        if k not in _POSTAL_OPT_KEYS or not _OPT_VAL.match(_s(v)):
            raise security.InputValidationError(f"옵션 {k!r}의 이름이나 값이 이상해 (우편 신청은 optVal1~11, optVal13).")
    staff_only = sorted(k for k in ("optVal6", "optVal7", "optVal8", "optVal10", "optVal11") if _s(opts.get(k)))
    if staff_only:
        raise security.InputValidationError(", ".join(staff_only) + "은(는) 학생 우편 신청 화면에서 정하지 않는 옵션이라 보내지 않아.")
    abroad = bool(_s(overseas_rate) or _s(country))
    rcp = _recipient(recipient, overseas=abroad)
    sealing = int(sealing or 0)
    if not 0 <= sealing <= 999:
        raise security.InputValidationError("봉인(sealing) 매수는 0~999야.")
    payer = _s(payer_name) or ""
    note = _s(note)
    if len(payer) > 100 or len(note) > 500:
        raise security.InputValidationError("입금자명은 100자, 비고는 500자 이하야.")
    c = _client(client)
    info, ds, _ = _pick_identity(c, int(identity or 0))
    pds = _postal_dataset(ds)
    problems: list[str] = []
    if _s(pds.get("userFg")) != STUDENT:
        raise security.InputValidationError("인터넷 우편신청은 학생 신분만 할 수 있어 (학교 화면도 그래). identity를 확인해 줘.")
    given = applicant if isinstance(applicant, dict) else {}
    form = {
        "aplytTelno": _s(given.get("phone")) or _s(pds.get("aplytTelno")),
        "aplytHandpNo": _s(given.get("mobile")) or _s(pds.get("aplytHandpNo")),
        "aplytEmail": _s(given.get("email")) or _s(pds.get("aplytEmail")),
    }
    for k, label in (("aplytTelno", "phone"), ("aplytHandpNo", "mobile")):
        if form[k] and not _PHONE.match(form[k]):
            raise security.InputValidationError(f"신청자 `{label}`는 숫자와 - 만 써 줘.")
    if form["aplytEmail"] and not _EMAIL.match(form["aplytEmail"]):
        raise security.InputValidationError("신청자 `email` 형식이 이상해.")
    missing = [lbl for k, lbl in (("aplytTelno", "phone(유선전화)"), ("aplytHandpNo", "mobile"), ("aplytEmail", "email")) if not form[k]]
    if missing or not _s(pds.get("aplytNm")):
        problems.append("신청자 연락처 칸이 비어 있어 (학교 화면 필수): `applicant`에 " + ", ".join(missing or ["이름"])
                        + "을(를) 줘. 마이스누에 저장된 값이 없어서 학생에게 물어봐야 해.")
    all_rows = _cert_rows(c, pds)
    available = {_s(r.get("certCd")): r for r in all_rows}
    selected = []
    for req in reqs:
        row = available.get(req["code"])
        if row is None:
            problems.append(f"{req['code']}번 증명서는 지금 이 신분으로 우편 신청할 수 있는 목록에 없어.")
            continue
        name = _s(row.get("certKorNm"))
        if req["english"] and _s(row.get("engCertIssuObjYn")).upper() != "Y":
            problems.append(f"{name}: 영문으로는 발급되지 않아.")
        elif req["english"] and not _s(info.get("engNm")):
            problems.append(f"{name}: 학적에 영문 이름이 없어서 학교 화면이 영문 부수를 막아. 영문 이름을 먼저 등록해 (마이스누 학적 정보).")
        if req["english"] and req["code"] == "01":
            blank = _int(_any_row(c.call(_SSFC + "findSbjtEngBlankCnt.action", {"SNU": pds}, PGM_ISSUE)).get("cnt"))
            if blank is None or blank > 0:
                problems.append(f"{name}: 영문 과목명이 없는 과목이 있어서 영문 성적증명서는 우편으로 신청할 수 없어 (학교 화면도 막음).")
        if req["code"] == TAX_CERT:
            problems.append(f"{name}: 우편 신청 화면에는 이 증명서의 연도 선택이 없어서 보내지 않아. 전자증명서로 신청해.")
        problems += _option_problems(c, pds, req["code"], name, opts)
        # The postal page checks these itself, whatever year choices exist (StdStaffFgChoicePst.js).
        if req["code"] == "22" and not _s(opts.get("optVal4")) and not any("optVal4" in x for x in problems):
            problems.append(f"{name}: 학교 화면의 비고(연도)를 골라야 해. options에 `optVal4` 값을 줘.")
        if req["code"] in ("24", "28", "31") and not _s(opts.get("optVal9")):
            problems.append(f"{name}: 학교 화면의 비고(재직기간)를 골라야 해. options에 `optVal9` 값을 줘.")
        selected.append((req, row, name))
    rate = None
    if abroad:
        rates = {r["code"]: r for r in _overseas_rates(c)}
        rate = rates.get(_s(overseas_rate))
        if rate is None or not rate.get("amount"):
            problems.append("해외 배송은 `overseas_rate`에 \ue000mysnu_cert_postal_info\ue001의 overseas_rates code를 줘.")
        countries = {x["code"] for x in sf.codes(c, "C0102", PGM_ISSUE).get("C0102", [])}
        if _s(country) not in countries:
            problems.append("해외 배송은 `country`에 나라 코드를 줘 (\ue000mysnu_cert_postal_info countries=true\ue001로 목록).")
    cer_tot = sum((_int(row.get("korIssuAmt")) or 0) * req["korean"] + (_int(row.get("engIssuAmt")) or 0) * req["english"] for req, row, _n in selected)
    issu_tot = sum(req["korean"] + req["english"] for req, _r, _n in selected)
    post, seal_each = _postal_fees(c, cer_tot, max(issu_tot, 1))
    if (post is None and not abroad) or (seal_each is None and sealing):
        problems.append("학교에서 배송비나 봉인 요금을 받지 못해서 금액을 정할 수 없어. 잠시 뒤에 다시 해 줘.")
    post, seal_each = post or 0, seal_each or 0
    postage = rate["amount"] if rate else post
    total = cer_tot + seal_each * sealing + postage
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "request_verified": False,
        "method": "우편 (신청 후 무통장입금)",
        "certificates": [{"code": req["code"], "name": name, "korean": req["korean"], "english": req["english"]} for req, _r, name in selected],
        "delivery": f"{rate['carrier']} {rate['zone']}" if rate else DOMESTIC_DELIVERY,
        "fees": {"certificates": cer_tot, "sealing": seal_each * sealing, "postage": postage, "total": total},
        "payment": dict(POSTAL_ACCOUNT, method="무통장입금", amount=total, payer=payer or "(신청자 이름)"),
        "recipient": {"name": rcp["name"], "address": f"{rcp['zip']} {rcp['address']} {rcp['detail']}".strip()},
        "notes": POSTAL_NOTES,
        "verified": False,
        "verify_note": UNVERIFIED_NOTE,
    }
    if abroad:
        result["notes"] = POSTAL_NOTES + [
            "해외 주소는 학교 화면처럼 주소 한 칸으로 보내. 학교 화면은 해외 우편번호 칸을 따로 보내지 않아서, 우편번호와 상세 주소를 주소 끝에 붙여 보내."
        ]
    if any(_s(given.get(k)) for k in ("phone", "mobile", "email")):
        result["applicant_note"] = (
            "학교 화면은 신청자 연락처 칸이 비어 있으면 진행을 막지만, 신청서에는 마이스누에 저장된 연락처를 그대로 보내. "
            "`applicant` 값은 그 칸을 채우는 데만 쓰여."
        )
    blockers = _blockers(c, pds)
    if blockers or problems:
        result.update(ok=False, status="not_ready", problems=blockers + problems)
        return result
    if not execute:
        result.update(
            status="preview",
            message=f"우편 증명서 신청을 보낼 준비가 됐어 (아직 안 보냄). 신청한 뒤 {POSTAL_ACCOUNT['bank']} {POSTAL_ACCOUNT['account']}"
            f" ({POSTAL_ACCOUNT['holder']})로 {total:,}원을 입금해야 발송돼. \ue000execute=true\ue001로 부르면 신청해.",
        )
        return result

    marks = _printed_marks(c, info, pds, "postal")
    grid, snu_tmp = _postal_basket_bodies(pds, all_rows, reqs, opts, marks)
    before = {_issue_id(r) for r in _history_rows(c, "postal", _today_minus(3), _today_minus(0))}
    c.call(_SSFC + "findCerteCdRegTmpAllDel.action", {}, PGM_ISSUE)
    tmp = c.call(_SSFC + "findCerteCdRegTmpList.action", {"dGridCert002": grid, "SNU": snu_tmp}, PGM_ISSUE)
    basket = next((v for v in tmp.values() if isinstance(v, list) and v), [])
    if not basket:
        result.update(ok=False, status="basket_failed", message="학교가 신청함에 증명서를 담아 주지 않았어. 아무것도 신청되지 않았어.")
        return result
    preview_total = total
    # Fees as the page computes them from its basket (Korean count x Korean fee per row).
    cer_tot = sum((_int(b.get("korCntTmp")) or 0) * (_int(b.get("korIssuAmtTmp")) or 0) for b in basket)
    issu_tot = sum(_int(b.get("korCntTmp")) or 0 for b in basket)
    post, seal_each = _postal_fees(c, cer_tot, issu_tot)
    postage = rate["amount"] if rate else post
    stop = None
    if not _basket_matches(basket, reqs):
        stop = ("basket_mismatch", "학교 신청함에 담긴 증명서가 요청과 달라서 비우고 멈췄어. 아무것도 신청되지 않았어.")
    elif postage is None or (seal_each is None and sealing):
        stop = ("fees_unknown", "학교에서 배송비나 봉인 요금을 받지 못해서 신청함을 비우고 멈췄어. 아무것도 신청되지 않았어.")
    else:
        total = cer_tot + (seal_each or 0) * sealing + postage
        if total != preview_total:
            stop = ("fees_changed", f"학교 신청함 기준 금액({total:,}원)이 미리 보기({preview_total:,}원)와 달라서 비우고 멈췄어. 새 금액을 학생에게 알리고 다시 불러 줘.")
    if stop:
        c.call(_SSFC + "findCerteCdRegTmpAllDel.action", {}, PGM_ISSUE)
        result.update(ok=False, status=stop[0], message=stop[1])
        return result
    seal_each = seal_each or 0
    snu_save = _postal_save_body(
        pds, marks, rcp, rate=rate, country=_s(country), payer=payer, note=note, sealing=sealing,
        seal_each=seal_each, cer_tot=cer_tot, postage=postage,
    )
    c.call(_SSFC + "saveCerteStuPstInfo.action", {"dGridCert004": basket, "SNU": snu_save}, PGM_ISSUE)
    new = _new_matching(
        [r for r in _history_rows(c, "postal", _today_minus(3), _today_minus(0)) if _issue_id(r) not in before],
        [n for _q, _r, n in selected],
    )
    result["fees"] = {"certificates": cer_tot, "sealing": seal_each * sealing, "postage": postage, "total": total}
    result["payment"]["amount"] = total
    result.update(
        executed=True,
        ok=bool(new),
        status="applied" if new else "unconfirmed",
        new_items=[{"id": _issue_id(r), "certificate": _s(r.get("certKorNm")), "status": _s(r.get("certeIssuTretStFgNm"))} for r in new],
        message=(f"우편 신청을 보냈어. {POSTAL_ACCOUNT['bank']} {POSTAL_ACCOUNT['account']} ({POSTAL_ACCOUNT['holder']})로 "
                 f"{total:,}원을 {repr(payer) if payer else '신청자 이름'}으로 입금해야 발송돼.")
        if new else "신청은 보냈지만 우편 신청 내역에서 새 항목을 아직 못 찾았어. 잠시 뒤 \ue000mysnu_cert_history kind=postal\ue001로 확인해.",
    )
    return result


# ---------------------------------------------------------------------------
# Internet-printed certificates (증명서 출력): handed to the student's own Windows PC
# ---------------------------------------------------------------------------

INTERNET = "U120300006"  # 증명발급방법: 인터넷 (출력)
PRINT_PGM = "S160101"
PRINT_URL = "https://shine.snu.ac.kr/mysnu/subIndex_haksa.html?_portal=S%7C16%7CS160101%7Cko"
# The school prints these only through its MarkAny anti-forgery print program, and only from
# Firefox or Internet Explorer on Windows (its page refuses Chrome, Edge and macOS).
PRINT_LIMITS = (
    "학교는 인터넷 출력 증명서를 위변조 방지 출력 프로그램(MarkAny)으로만, 윈도우의 파이어폭스(또는 인터넷 익스플로러)에서만 "
    "출력하게 해 둬 (크롬·엣지·맥은 학교 화면이 막음). 그래서 이 마지막 단계는 학생의 윈도우 PC에서 해야 해."
)


def _firefox_path() -> str:
    import shutil
    import sys

    if sys.platform != "win32":
        return ""
    found = shutil.which("firefox")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")):
        cand = Path(base) / "Mozilla Firefox" / "firefox.exe" if base else None
        if cand and cand.is_file():
            return str(cand)
    return ""


def cert_print_handoff(
    certs: list[Any],
    *,
    identity: int = 0,
    options: dict[str, str] | None = None,
    open_browser: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Check an internet-print request and hand the print step to the student's Windows PC.

    Nothing is sent to the school. With `open_browser` (CLI only) and Firefox on this Windows PC,
    the school's print screen is opened there.
    """
    reqs = _parse_requests(certs, max_copies=5)
    opts = dict(options or {})
    for k, v in opts.items():
        if not _OPT_KEY.match(str(k)) or not _OPT_VAL.match(_s(v)):
            raise security.InputValidationError(f"옵션 {k!r}의 이름이나 값이 이상해 (optVal1~16, 영문·숫자·쉼표).")
    c = _client(client)
    _info, ds, _ = _pick_identity(c, int(identity or 0))
    ids = dict(ds, certeIssuMthdFg=INTERNET, cdGuLst="2")
    ids.pop("elCertIssuObjYn", None)
    printable = {_s(r.get("certCd")): r for r in _cert_rows(c, ids)}
    electronic = {_s(r.get("certCd")) for r in _cert_rows(c, ds)}
    problems: list[str] = []
    steps_certs = []
    pdf_instead = []
    for req in reqs:
        row = printable.get(req["code"])
        if row is None:
            problems.append(f"{req['code']}번 증명서는 지금 이 신분으로 인터넷 출력할 수 있는 목록에 없어.")
            continue
        name = _s(row.get("certKorNm"))
        if req["english"] and _s(row.get("engCertIssuObjYn")).upper() != "Y":
            problems.append(f"{name}: 영문으로는 발급되지 않아.")
        problems += _option_problems(c, ds, req["code"], name, opts)
        chosen = {k: v for k, v in opts.items() if v}
        steps_certs.append({"code": req["code"], "name": name, "korean": req["korean"], "english": req["english"],
                            "options": chosen or None})
        if req["code"] in electronic and req["code"] not in _NOT_DRIVEN:
            pdf_instead.append(f"{name} ({req['code']})")
    blockers = _blockers(c, ids)
    result: dict[str, Any] = {
        "ok": not (blockers or problems),
        "status": "ready_for_student_pc" if not (blockers or problems) else "not_ready",
        "certificates": steps_certs,
        "print_url": PRINT_URL,
        "limits": PRINT_LIMITS,
        "student_steps": [
            "윈도우 PC에서 파이어폭스로 print_url을 연다 (크롬·엣지·맥은 학교가 막음).",
            "서울대 통합 로그인 (모바일 인증이면 폰 앱에서 번호만 고르면 돼).",
            "처음이면 화면 안내대로 위변조 방지 출력 프로그램을 설치한다.",
            "증명서 출력 화면에서 아래 증명서와 부수·옵션을 고르고 출력한다.",
        ],
        "sent": False,
    }
    if pdf_instead:
        result["pdf_alternative"] = (
            "이 증명서는 종이 출력 대신 전자증명서 PDF로도 받을 수 있어 (무료, 진본 확인 가능): "
            + ", ".join(pdf_instead) + ". \ue000mysnu_cert_issue\ue001 → \ue000mysnu_cert_download\ue001."
        )
    if blockers or problems:
        result["problems"] = blockers + problems
        return result
    if open_browser:
        ff = _firefox_path()
        if not ff:
            result["opened"] = False
            result["open_note"] = "이 컴퓨터는 윈도우 파이어폭스가 아니어서 열지 않았어. 학생의 윈도우 PC에서 print_url을 열어 줘."
        else:
            import subprocess

            subprocess.Popen([ff, "-new-tab", PRINT_URL], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            result["opened"] = True
    return result


def _today() -> "datetime.date":
    return clock.today()


def _today_minus(days: int) -> str:
    import datetime as _dt

    return (_today() - _dt.timedelta(days=days)).strftime("%Y%m%d")
