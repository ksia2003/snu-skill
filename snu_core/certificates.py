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

from . import auth, clock, library, paths, security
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
    lmt = _any_row(c.call(_SSFC + "findStuLmtInfo.action", {"SNU": ds}, PGM_ISSUE))
    if lmt and _s(lmt.get("issuYn")).upper() not in ("Y", ""):
        out.append("학교가 지금 이 신분으로는 증명서 발급을 막아 두었어 (학적 상태 확인 필요).")
    try:
        book = _any_row(c.call(_SSFC + "findStuBookEai.action", {"SNU": ds}, PGM_ISSUE))
        if (_int(book.get("cnt")) or 0) > 0:
            out.append("도서관 대출 도서를 오래 반납하지 않아 전자증명서 발급이 막혀 있어. 반납하면 풀려 (중앙도서관 대출실).")
    except auth.AuthRequiredError:
        raise
    except Exception:
        pass
    try:
        loan = _any_row(c.call(_SSFC + "findStuLendTtAmtInfo.action", {"SNU": ds}, PGM_ISSUE))
        if (_int(loan.get("cnt")) or 0) > 0:
            out.append("대여장학금 미납이 있어 발급이 막혀 있어 (복지과 문의).")
    except auth.AuthRequiredError:
        raise
    except Exception:
        pass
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
        except auth.AuthRequiredError:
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
            "전자증명서는 발급 후 30일 동안 유효한 PDF야. 발급 신청은 `mysnu_cert_issue`(기본 미리 보기)로 하고, 받은 PDF는 `mysnu_cert_download`로 저장해.",
            "영문 증명서는 사용처(`purpose`)를 골라야 해.",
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
        raise security.InputValidationError("id는 `mysnu_cert_history`가 준 값 그대로 줘.")
    c = _client(client)
    import datetime as _dt

    today = _today()
    rows = _history_rows(c, "electronic", (today - _dt.timedelta(days=400)).strftime("%Y%m%d"), today.strftime("%Y%m%d"))
    row = next((r for r in rows if _issue_id(r) == issue_id), None)
    if row is None:
        raise RuntimeError("그 id의 전자증명서를 최근 발급 내역에서 찾지 못했어. `mysnu_cert_history`로 다시 확인해.")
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
    fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
    return {
        "ok": True,
        "certificate": _s(row.get("certKorNm")),
        "language": _s(row.get("issuLangFgNm")),
        "valid_until": _date(row.get("valdTermToDt")) if _s(row.get("valdTermToDt")) else "",
        "path": str(dest),
        "bytes": len(raw),
        "notes": ["진위 확인용 전자서명이 들어 있는 원본 PDF야. 내용을 고치면 진본 확인이 깨져."],
    }


# ---------------------------------------------------------------------------
# Issue (act)
# ---------------------------------------------------------------------------


def _parse_requests(certs: list[Any]) -> list[dict[str, Any]]:
    if not isinstance(certs, list) or not certs:
        raise security.InputValidationError("발급할 증명서를 하나 이상 줘. 예: [{\"code\": \"03\", \"korean\": 1}]")
    out = []
    for item in certs[:10]:
        if isinstance(item, str):
            item = {"code": item, "korean": 1}
        if not isinstance(item, dict):
            raise security.InputValidationError("증명서는 {code, korean, english} 모양으로 줘.")
        code = _s(item.get("code"))
        if not re.fullmatch(r"[0-9A-Za-z]{1,4}", code):
            raise security.InputValidationError(f"증명서 코드가 이상해: {code!r}")
        kor = (_int(item.get("korean")) or 0) if "korean" in item else (0 if item.get("english") else 1)
        eng = _int(item.get("english")) or 0
        if not (0 <= kor <= 5 and 0 <= eng <= 5) or kor + eng == 0:
            raise security.InputValidationError("국문·영문 부수는 0~5부, 합쳐서 1부 이상이야.")
        out.append({"code": code, "korean": kor, "english": eng})
    if len({r["code"] for r in out}) != len(out):
        raise security.InputValidationError("같은 증명서는 한 번만 줘 (부수로 조절).")
    return out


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
    """
    given = sf.norm_confirmations(confirmations)
    confirm: list[dict[str, Any]] = []
    reqs = _parse_requests(certs)
    opts = dict(options or {})
    for k, v in opts.items():
        if not _OPT_KEY.match(str(k)) or not _OPT_VAL.match(_s(v)):
            raise security.InputValidationError(f"옵션 {k!r}의 이름이나 값이 이상해 (optVal1~16, 영문·숫자·쉼표).")
    purpose = _s(purpose)
    if purpose and purpose not in PURPOSES:
        raise security.InputValidationError("purpose는 " + ", ".join(f"{k}({v})" for k, v in PURPOSES.items()) + " 중 하나야.")
    c = _client(client)
    info, ds, _ = _pick_identity(c, int(identity or 0))
    available = {(_s(r.get("certCd"))): r for r in _cert_rows(c, ds)}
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
        if (_int(row.get("korIssuAmt")) or 0) * req["korean"] + (_int(row.get("engIssuAmt")) or 0) * req["english"] > 0:
            problems.append(f"{name}: 수수료가 있어서 이 도구로는 신청하지 않아. 마이스누 화면에서 직접 결제하고 신청해.")
        if req["code"] == TAX_CERT:
            period = _tax_period(c, ds)
            if not period["open"]:
                when = f" (발급 기간: {period['from']} ~ {period['to']})" if period.get("from") else ""
                problems.append(f"{name}: 지금은 발급 기간이 아니야{when}. 국세청 연말정산 간소화 서비스 기간에만 발급돼.")
            confirm.append(dict(TAX_NOTICE))
        if req["code"] in _YEAR_OPTIONS:
            key = _YEAR_OPTIONS[req["code"]][0]
            choices = _year_choices(c, ds, req["code"])
            if req["code"] == TAX_CERT and not choices:
                problems.append(f"{name}: 출력할 수 있는 교육비납입 내역이 없어 (그해 낸 교육비가 없거나 아직 집계 전).")
            elif not _s(opts.get(key)):
                problems.append(
                    f"{name}: 연도를 골라야 해. options에 `{key}`로 "
                    + ", ".join(f"{x['value']}({x['name']})" for x in choices[:12])
                    + " 중 하나를 줘."
                )
            elif req["code"] == TAX_CERT and _s(opts.get(key)) not in {x["value"] for x in choices}:
                problems.append(f"{name}: `{key}`는 " + ", ".join(x["value"] for x in choices[:12]) + " 중 하나여야 해.")
        selected.append((req, row, name))
    if any(r["english"] for r in reqs) and not purpose:
        problems.append("영문 증명서는 사용처(`purpose`)가 필요해: " + ", ".join(f"{k}({v})" for k, v in PURPOSES.items()))
    blockers = _blockers(c, ds)
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "request_verified": False,
        "method": "전자증명서 (무료, 발급 후 30일 유효 PDF)",
        "certificates": [
            {"code": req["code"], "name": name, "korean": req["korean"], "english": req["english"], "print_options_available": conds.get(req["code"], [])}
            for req, _row, name in selected
        ],
        "purpose": PURPOSES.get(purpose, "") or None,
    }
    result = {k: v for k, v in result.items() if v is not None}
    if confirm:
        result["needs_confirmation"] = confirm
    if any(req["code"] == TAX_CERT for req, _r, _n in selected):
        result["verified"] = False
        result["verified_note"] = "교육비납입증명서는 학교 화면 코드대로 보내지만 실제 신청으로는 아직 확인하지 못했어."
    if blockers or problems:
        result.update(ok=False, status="not_ready", problems=blockers + problems)
        return result
    lacking = sf.missing_confirmations(confirm, given)

    grid = []
    for req, row, _name in selected:
        g = dict(row)
        g.update(korCnt=req["korean"], engCnt=req["english"], watmRemovYn="N", watmRemovResnFg="", watmRemovEtcResnCtnt="", rowStatus="update")
        grid.append(g)
    opt_block = {f"optVal{i}": _s(opts.get(f"optVal{i}")) for i in list(range(1, 12)) + [13, 14, 15, 16]}
    if purpose:
        opt_block["optVal6"] = purpose
    snu_tmp = {
        "strStuno": ds.get("strStuno"), "rpstPersNo": ds.get("rpstPersNo"), "schregFg": ds.get("schregFg"),
        "corsFg": ds.get("corsFg"), "progCorsFgNm": ds.get("progCorsFgNm"), "rankNm": "", "prizeNm": "",
        "shyrCeteNm": "", "shyrCeastNm": "", "shyrCeastReshNm": "", "shyrCeastDay": "", "dayngtFgNm": ds.get("dayngtFgNm") or "",
        **opt_block,
        "issuUseFg": purpose, "issuUseFgNm": PURPOSES.get(purpose, ""), "dayngtFgYn": "N",
        "prcorsGubun": ds.get("prcorsGubun"), "basi40Mrks": "", "basi45Mrks": "", "specifyMrks": "",
        "originalMarkYn": "", "juMinMarkYn": "", "pctScor": "", "streStuno": ds.get("streStuno"),
    }
    snu_save = {
        "strStuno": ds.get("strStuno"), "rpstPersNo": ds.get("rpstPersNo"), "schregFg": ds.get("schregFg"),
        "corsFg": ds.get("corsFg"), "progCorsFgNm": ds.get("progCorsFgNm"), "stdFg": ds.get("stdFg"),
        "userFg": ds.get("userFg"), "univsCd": ds.get("univsCd"), "departmentCd": ds.get("departmentCd"),
        "certeIssuMthdFg": ELECTRONIC, "aplytTelno": ds.get("aplytTelno"), "aplytHandpNo": ds.get("aplytHandpNo"),
        "aplytEmail": ds.get("aplytEmail"), "aplytNm": ds.get("aplytNm"), "dayngtFgYn": "N",
        "prizeNm": "", "shyrCeteNm": "", "rankNm": "", "dayngtFgNm": ds.get("dayngtFgNm") or "", "dayngtFg": ds.get("dayngtFg"),
        "shyrCeastNm": "", "shyrCeastReshNm": "", "shyrCeastDay": "", "strOutsidSchaffFg": "", "strOutsidSchaffRecvNo": "",
        "prcorsGubun": ds.get("prcorsGubun"), "strFileNm": "", "issuUseFg": purpose, "issuUseFgNm": PURPOSES.get(purpose, ""),
        "optVal15": opt_block.get("optVal15", ""), "STUNO": ds.get("strStuno"), "SCHYY_SHTM_FG": _s(opts.get("optVal68")),
        "strPgmCd": PGM_ISSUE, "streStuno": ds.get("streStuno"),
    }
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
            message="전자증명서 발급 신청을 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. `execute=true`로 부르면 실제로 신청해 (무료). "
            "신청이 끝나면 `mysnu_cert_history`에서 발급 상태를 보고 `mysnu_cert_download`로 PDF를 받아."
            + (" 보내기 전에 `needs_confirmation`의 안내문을 학생에게 보여 주고, 학생이 확인하면 그 id를 confirmations로 넘겨." if confirm else ""),
        )
        return result

    before = {_issue_id(r) for r in _history_rows(c, "electronic", _today_minus(3), _today_minus(0))}
    c.call(_SSFC + "findCerteCdRegTmpAllDel.action", {"SNU": ds}, PGM_ISSUE)
    tmp = c.call(_SSFC + "findCerteCdRegTmpList.action", {"dGridCert002": grid, "SNU": snu_tmp}, PGM_ISSUE)
    basket = next((v for v in tmp.values() if isinstance(v, list) and v), [])
    if not basket:
        result.update(ok=False, status="basket_failed", message="학교가 신청 목록에 증명서를 담아 주지 않았어. 아무것도 신청되지 않았어.")
        return result
    c.call(_SSFC + "saveTsaCerteStuInfo.action", {"dGridCert002": basket, "SNU": snu_save}, PGM_ISSUE)
    after_rows = _history_rows(c, "electronic", _today_minus(3), _today_minus(0))
    new = [r for r in after_rows if _issue_id(r) not in before]
    result.update(
        executed=True,
        ok=bool(new),
        status="applied" if new else "unconfirmed",
        new_items=[{"id": _issue_id(r), "certificate": _s(r.get("certKorNm")), "status": _s(r.get("certeIssuTretStFgNm"))} for r in new],
        message="신청을 보냈고 발급 내역에서 확인했어. `mysnu_cert_download`로 PDF를 받아."
        if new
        else "신청은 보냈지만 발급 내역에서 새 항목을 아직 못 찾았어. 잠시 뒤 `mysnu_cert_history`로 확인해.",
    )
    return result


def _today() -> "datetime.date":
    return clock.today()


def _today_minus(days: int) -> str:
    import datetime as _dt

    return (_today() - _dt.timedelta(days=days)).strftime("%Y%m%d")
