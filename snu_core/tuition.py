"""
Tuition bill, payment status and installment plan (`snu_core.tuition`), read from mySNU (SHINE).

- Reads (`tuition_bill`) are the signed-in student's own records: `access_tier="personal-read"`.
- The installment application (`tuition_installment`) is an act: preview by default, sent only with
  `execute=True`, `access_tier="full"`. Paying tuition itself is a bank transfer to the student's own
  virtual account and never happens here.
- Same SHINE client as `snu_core.mysnu` (cached SSO-derived cookies, one silent re-open, then
  `AuthRequiredError`). Output is a whitelist: student number, name, bank refund account and guardian
  details SHINE returns are not copied into results.
"""

from __future__ import annotations

from typing import Any, Callable

from . import security, sso
from . import shine_forms as sf
from .mysnu import _TERM_CODES, _client, _date, _first, _int, _normalize_term, _rows, _s, _term_text

PGM_BILL = "S020101"
PGM_HISTORY = "S020103"
PGM_INSTALLMENT = "S020201"
PGM_SEASONAL = "S020104"
REQUEST_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."
_ENRO = "/uni/uni/enro/eweb/"
_DEFAULT_SCHE = "/uni/uni/common/base/findUniCommonDefaultSchaffSche.action"

NORMAL_REG = "U060200001"  # 일반등록
CONTRACT_REG = "U060200002"  # 계약학과
_LABEL_TO_CODES = {label: codes for codes, (label, _) in _TERM_CODES.items()}

PAYMENT_NOTE = (
    "등록금 납부는 학생 본인 가상계좌로 은행 이체해서 해. 이 도구는 돈을 보내지 않아. "
    "가상계좌는 학생마다 다르니 다른 사람에게 그대로 넘기지 마."
)


def _amount(v: Any) -> int | None:
    return _int(v)


def _term_codes(c: Any, year: int, term: str) -> dict[str, str]:
    """SHINE term codes for the requested term (default: the current tuition term)."""
    label = _normalize_term(term) if term else ""
    if year and label:
        shtm, deta = _LABEL_TO_CODES[label]
        return {"schyy": str(year), "shtmFg": shtm, "detaShtmFg": deta, "bdegrSystemFg": ""}
    row = _first(c.call(_DEFAULT_SCHE, {"SNU": {"strDetaBussCd": "F0066"}}, PGM_BILL), "GRD_COMM000")
    if not row.get("schyy"):
        raise RuntimeError("마이스누에서 등록금 학기를 받지 못했어.")
    out = {k: _s(row.get(k)) for k in ("schyy", "shtmFg", "detaShtmFg", "bdegrSystemFg")}
    if year:
        out["schyy"] = str(year)
    if label:
        out["shtmFg"], out["detaShtmFg"] = _LABEL_TO_CODES[label]
    return out


def _term_label(t: dict[str, str]) -> str:
    label = _TERM_CODES.get((t["shtmFg"], t["detaShtmFg"]), ("", 0))[0] or "학기 미상"
    return _term_text(int(t["schyy"]), label)


def _bill_amounts(b: dict[str, Any]) -> dict[str, Any]:
    def part(base: str, scal: str, recv: str, pay: str) -> dict[str, Any]:
        out = {
            "charged": _amount(b.get(base)),
            "scholarship": _amount(b.get(scal)),
            "already_received": _amount(b.get(recv)),
            "to_pay": _amount(b.get(pay)),
        }
        return {k: v for k, v in out.items() if v is not None}

    amounts = {
        "admission_fee": part("entrTotAmt", "scalEntrAmt", "recivEntrTotAmt", "gvEntrAmt"),
        "tuition": part("lsnTotAmt", "scalLsnAmt", "recivLsnTotAmt", "gvLsnAmt"),
        "total": part("regTotAmt", "scalTtAmt", "recivTotAmt", "gvTotAmt"),
    }
    union = {
        "charged": _amount(b.get("stduniAmt")),
        "already_received": _amount(b.get("recivStduniAmt")),
        "to_pay": _amount(b.get("stduniTotAmt")),
    }
    union = {k: v for k, v in union.items() if v is not None}
    if union:
        amounts["student_union_fee_optional"] = union
    if b.get("regTtAmt") is not None or b.get("breuRegTtAmt") is not None:  # contract-department bill
        amounts["contract_department"] = {
            k: v
            for k, v in (
                ("student_share_total", _amount(b.get("regTtAmt"))),
                ("institution_share_total", _amount(b.get("breuRegTtAmt"))),
                ("student_share_received", _amount(b.get("recivTtAmt"))),
                ("institution_share_received", _amount(b.get("breuRecivTtAmt"))),
                ("to_pay", _amount(b.get("gvTtAmt"))),
            )
            if v is not None
        }
    return {k: v for k, v in amounts.items() if v}


def _history_row(r: dict[str, Any]) -> dict[str, Any]:
    year = _int(r.get("gdSchyy")) or 0
    label = _TERM_CODES.get((_s(r.get("gdShtmFg")), _s(r.get("gdDetaShtmFg"))), ("", 0))[0]
    if not label:
        nm = _s(r.get("gdShtmFgNm"))
        label = f"{nm}학기" if nm in ("1", "2") else (nm or "학기 미상")
    row = {
        "term": _term_text(year, label),
        "status": _s(r.get("dtGvStFgNm")),
        "charged": _amount(r.get("gdRegTtAmt")),
        "scholarship": _amount(r.get("gdScalTtAmt")),
        "to_pay": _amount(r.get("gdGvTtAmt")),
        "received": _amount(r.get("gdRecivTtAmt")),
        "paid_on": _date(r.get("dtRecivDt")) if _s(r.get("dtRecivDt")) else "",
        "installments": _int(r.get("dtPartCnt")),
        "installment_no": _int(r.get("dtPartSeq")),
        "student_union_fee_received": _amount(r.get("dtRecivStduniAmt")),
    }
    return {k: v for k, v in row.items() if v not in ("", None)}


def _is_contract_department(c: Any, t: dict[str, str]) -> bool:
    info = _first(
        c.call("/uni/uni/port/stup/findMyInfo.action", {"SNU": {"strSchyy": t["schyy"], "strShtmFg": t["shtmFg"]}}, "S010101"),
        "GRD_SREG101",
    )
    dept = _s(info.get("posiDeptCd"))
    if not dept:
        return False
    row = _first(c.call(_ENRO + "findTuitNotiDocPrn01.action", {"SNU": {"strDetpCd": dept}}, PGM_BILL), "SNU")
    return _s(row.get("cntrSustYn")).upper() == "Y"


def tuition_bill(
    *, year: int = 0, term: str = "", include_history: bool = True, client: Any = None
) -> dict[str, Any]:
    """Own tuition bill for one term (amounts, scholarship, virtual accounts, payment status) + history."""
    c = _client(client)
    t = _term_codes(c, int(year or 0), term)
    seasonal = t["detaShtmFg"] == "U000300002"
    partial_errors: list[str] = []

    def _try(label: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:
            partial_errors.append(f"{label}: {security.sanitize_error_text(str(e))}")
            return None

    result: dict[str, Any] = {
        "ok": True,
        "source": "마이스누 > 학사정보 > 등록 > 등록금고지서 출력, 등록내역조회",
        "term": _term_label(t),
    }
    base = {
        "strSchyy": t["schyy"], "strShtmFg": t["shtmFg"], "strDetaShtmFg": t["detaShtmFg"],
        "strBdegrSystemFg": t.get("bdegrSystemFg", ""),
    }
    site: dict[str, Any] = {}
    bill: dict[str, Any] = {}
    reg_obj = NORMAL_REG
    if seasonal:
        rows = _try(
            "seasonal_bill",
            lambda: _rows(
                c.call(
                    "/uni/uni/cour/sean/findShtmswNotiDocPrnStd.action",
                    {"SNU": {
                        "strOpenSchyy": t["schyy"], "strOpenShtmFg": t["shtmFg"], "strOpenDetaShtmFg": t["detaShtmFg"],
                        "strSchyy": t["schyy"], "strShtmDetaShtmFg": t["shtmFg"] + t["detaShtmFg"],
                    }},
                    PGM_SEASONAL,
                ),
                "GRD_COUR307",
            ),
        )
        if rows:
            result["seasonal_courses"] = [
                {k: v for k, v in (
                    ("course", _s(r.get("sbjtNm") or r.get("sbjtKorNm"))),
                    ("credits", _int(r.get("acqPnt") or r.get("pnt"))),
                    ("to_pay", _amount(r.get("paidAmt") or r.get("gvAmt") or r.get("tuitAmt"))),
                    ("paid_on", _date(r.get("recivDt")) if _s(r.get("recivDt")) else ""),
                ) if v not in ("", None)}
                for r in rows
            ]
            accts = {_s(r.get("vracctNo")) for r in rows if _s(r.get("vracctNo"))}
            if accts:
                result["virtual_accounts"] = [{"bank": _s(rows[0].get("bankNm")) or "은행", "account": a} for a in sorted(accts)]
            result["has_bill"] = True
        elif rows is not None:
            result["has_bill"] = False
            result["message"] = f"{result['term']} 계절학기 고지서가 없어 (계절학기를 신청하지 않았거나 아직 고지 전)."
        result["seasonal_note"] = "계절학기 고지서 칸 이름은 실제 고지서로 아직 확인하지 못한 추정이야 (`fields_verified=false`)."
        result["fields_verified"] = False
    else:
        contract = _try("contract_check", lambda: _is_contract_department(c, t))
        if contract:
            reg_obj = CONTRACT_REG
            result["contract_department"] = True
        base["strRegObjFg"] = reg_obj
        target = _try("target", lambda: c.call(_ENRO + "findTuitNotiDocPrn02.action", {"SNU": base}, PGM_BILL).get("SNU"))
        period = _try("print_period", lambda: c.call(_ENRO + "findRecherPnfeNotiDocPrn02.action", {"SNU": base}, PGM_BILL).get("SNU"))
        leave = _try("leave", lambda: c.call(_ENRO + "findTuitNotiDocPrn03.action", {"SNU": base}, PGM_BILL).get("SNU"))
        sched = _try("schedule", lambda: c.call(_ENRO + "findRecherPnfeNotiDocPrn05.action", {"SNU": base}, PGM_BILL).get("SNU"))
        if not any(e.startswith("target:") for e in partial_errors):
            site["registration_target"] = bool(target)
        site["leave_applicant"] = bool(leave)
        site["bill_print_open"] = bool(period)
        period = period[0] if isinstance(period, list) and period else period
        sched = sched[0] if isinstance(sched, list) and sched else sched
        if isinstance(sched, dict):
            if _s(sched.get("paidDate")):
                site["payment_period"] = _s(sched.get("paidDate"))
            if _s(sched.get("prnDate")):
                site["print_period"] = _s(sched.get("prnDate"))
        usr_def2 = _s(period.get("usrDef2")) if isinstance(period, dict) else ""
        bill = _try(
            "bill",
            lambda: _first(
                c.call(
                    _ENRO + "findTuitNotiDocPrn04.action",
                    {"GRD_ERNO200": {"strSchyy": t["schyy"], "strShtmFg": t["shtmFg"], "strDetaShtmFg": t["detaShtmFg"], "strUsrDef2": usr_def2, "strRegObjFg": reg_obj}},
                    PGM_BILL,
                ),
                "GRD_ERNO200",
            ),
        ) or {}
        if bill:
            result["has_bill"] = True
            result["calculation_done"] = _s(bill.get("calClsYn")).upper() != "N"
            result["registration_kind"] = _s(bill.get("regObjFgNm")) or None
            result["amounts"] = _bill_amounts(bill)
            to_pay = (result["amounts"].get("total") or {}).get("to_pay")
            result["to_pay"] = to_pay
            if to_pay:
                accts = _try(
                    "virtual_accounts",
                    lambda: _first(
                        c.call(
                            _ENRO + "findRecherPnfeNotiDocPrn04.action",
                            {"GRD_ERNO240": {"strSchyy": t["schyy"], "strShtmFg": t["shtmFg"], "strDetaShtmFg": t["detaShtmFg"], "strDetaBussCd": "C0002" if contract else "C0001"}},
                            PGM_BILL,
                        ),
                        "GRD_ERNO240",
                    ),
                ) or {}
                va = [
                    {"bank": bank, "account": _s(accts.get(key))}
                    for bank, key in (("농협", "vracctNo"), ("신한은행", "vracctNo2"), ("우리은행", "vracctNo3"))
                    if _s(accts.get(key))
                ]
                if va:
                    result["virtual_accounts"] = va
        elif "bill" not in " ".join(partial_errors):
            result["has_bill"] = False
            result["message"] = f"{result['term']} 등록금 고지서가 없어 (등록 대상이 아니거나 아직 산출 전)."
        result["registration_kind"] = result.get("registration_kind") or ("계약학과" if contract else None)
        if site:
            reasons = []
            if site.get("leave_applicant"):
                reasons.append("휴학 신청자라 학교 화면에서는 고지서 출력이 막혀 있어 (금액은 위처럼 읽힘).")
            if not site.get("bill_print_open"):
                reasons.append("지금은 학교 고지서 출력 기간이 아니야.")
            if reasons:
                site["notes"] = reasons
            result["site"] = site
    if include_history:
        hist = _try("history", lambda: _rows(c.call(_ENRO + "findRegCtntInqList.action", {}, PGM_HISTORY), "GRD_ENRO200"))
        if hist is not None:
            items = [_history_row(r) for r in hist]
            result["history"] = items
            cur = next((h for h in items if h.get("term") == result["term"]), None)
            if cur:
                result["payment_status"] = {k: cur[k] for k in ("status", "paid_on", "received", "installments", "installment_no") if k in cur}
    inst = _try("installment", lambda: _installment_state(c, t)) if not (year or term) else None
    if inst:
        if (result.get("site") or {}).get("leave_applicant") and not inst.get("applied"):
            inst.update(can_apply=False, why_not="휴학 신청자는 분납을 신청할 수 없어.")
        result["installment"] = inst
    result = {k: v for k, v in result.items() if v is not None}
    result["notes"] = [
        PAYMENT_NOTE,
        "금액 단위는 원. `to_pay`가 실제로 낼 돈이고, 학생회비(`student_union_fee_optional`)는 선택 납부야.",
        "고지서 PDF는 \ue000mysnu_tuition_bill_pdf\ue001\ue002(snu mysnu bill-pdf)\ue003로 학교 화면과 같은 PDF를 저장할 수 있어 (출력 기간에만, 저장 사유가 학교에 기록됨).",
    ]
    if partial_errors:
        result["partial_errors"] = partial_errors
    return result


# ---------------------------------------------------------------------------
# Installment plan (분납 신청)
# ---------------------------------------------------------------------------


def _user_no(c: Any) -> str:
    """SnuUserController.snuUserInfo.userNo: the installment screen puts it in strStuno (never returned)."""
    info = _first(c.call("/com/dev/user/findWebUserInfo.action", {}, PGM_INSTALLMENT), "USER_INFO")
    return _s(info.get("loginUserNo"))


def _installment_target(c: Any, t: dict[str, str], user_no: str = "") -> dict[str, Any]:
    return _first(
        c.call(
            _ENRO + "findRegObjCtntInqList.action",
            {"GRD_ENRO200": {"strSchyy": t["schyy"], "strShtmFg": t["shtmFg"], "strDetaShtmFg": t["detaShtmFg"], "strBdegrSystemFg": t.get("bdegrSystemFg", ""), "strStuno": user_no}},
            PGM_INSTALLMENT,
        ),
        "GRD_ENRO200",
    )


def _installment_applied(c: Any, t: dict[str, str], user_no: str = "") -> list[dict[str, Any]]:
    # TuitPartAply's search row: addRow() (rowStatus "insert") with strDetaBussCd F0066 and the term, then find()
    # adds strOpen*; its substring slip always leaves strOpenDetaShtmFg "" (kept, it is what the screen sends).
    return _rows(
        c.call(
            _ENRO + "findTuitPartAplyList.action",
            {"SNU": {
                "strSchyy": t["schyy"], "strShtmDetaShtmFg": t["shtmFg"] + t["detaShtmFg"], "rowStatus": "insert", "strDetaBussCd": "F0066",
                "strOpenShtmFg": t["shtmFg"], "strOpenDetaShtmFg": "", "strOpenSchyy": t["schyy"], "strStuno": user_no,
            }},
            PGM_INSTALLMENT,
        ),
        "GRD_ENRO220",
    )


def _installment_blocker(target: dict[str, Any]) -> str:
    """TuitPartAply.init() checks, in its order (its GvStYn check reads a capitalised key the server never sends)."""
    if not target:
        return "등록 대상자가 아니라서 분납을 신청할 수 없어."
    if _s(target.get("totScalYn")) == "Y":
        return "전액 장학생은 분납을 신청할 수 없어."
    if not _s(target.get("partCnt")).strip():
        return "이번 학기 분납 대상이 아니야 (분납 횟수가 정해져 있지 않음)."
    if _s(target.get("schregModFg")).strip() in ("U030300035", "U030300036"):
        return "재입학생은 분납을 신청할 수 없어."
    return ""


def _installment_period(c: Any, t: dict[str, str]) -> str:
    """printSchaffSche(strDetaBussCd A0111): outside the window the screen blocks itself (apply and cancel)."""
    sch = sf.schedule(c, PGM_INSTALLMENT, strSchyy=t["schyy"], strShtmFg=t["shtmFg"], strDetaShtmFg=t["detaShtmFg"], strDetaBussCd="A0111")
    if sch.get("open"):
        return ""
    if not sch.get("found"):
        return "분납 신청 학사일정이 없어서 지금은 신청·취소할 수 없어."
    when = f" ({sch['from']} ~ {sch['to']})" if sch.get("from") else ""
    return f"{sch.get('name') or '분납 신청'} 기간이 아니야{when}. 학교 화면도 이때는 막혀 있어."


def _split(total: int, n: int) -> list[int]:
    """Same split as the SHINE page: equal parts floored to 1,000 won, the rest on the last part."""
    if n <= 0:
        return []
    part = (total // n // 1000) * 1000
    return [part] * (n - 1) + [total - part * (n - 1)]


def _installment_state(c: Any, t: dict[str, str]) -> dict[str, Any]:
    if t["detaShtmFg"] != "U000300001":
        return {}
    target = _installment_target(c, t)
    applied = _installment_applied(c, t)
    blocker = _installment_blocker(target)
    n = _int(target.get("partCnt")) or 0
    out: dict[str, Any] = {
        "applied": bool(applied),
        "can_apply": not blocker and not applied,
        "parts": n or None,
        "why_not": blocker or None,
    }
    if applied:
        out["application"] = [
            {k: v for k, v in (
                ("applied_on", _date(r.get("partAplyDt")) if _s(r.get("partAplyDt")) else ""),
                ("parts", _int(r.get("partCnt"))),
                ("approval", _s(r.get("aprvStFgNm") or r.get("partAplyStNm"))),
            ) if v not in ("", None)}
            for r in applied
        ]
    return {k: v for k, v in out.items() if v is not None}


def tuition_installment(
    action: str = "apply",
    *,
    reason: str = "",
    guardian_consent: bool = False,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Apply for / cancel the tuition installment plan (분납) for the current term. Preview unless `execute`."""
    action = _s(action).lower()
    if action not in ("apply", "cancel"):
        raise security.InputValidationError("action은 apply(분납 신청) 또는 cancel(신청 취소)이야.")
    reason = _s(reason)
    if len(reason) > 200:
        raise security.InputValidationError("분납 신청 사유는 200자 이내로 줘.")
    c = _client(client)
    t = _term_codes(c, 0, "")
    user_no = _user_no(c)
    period = _installment_period(c, t)
    target = _installment_target(c, t, user_no)
    applied = _installment_applied(c, t, user_no)
    leave = c.call(_ENRO + "findTuitNotiDocPrn03.action", {"SNU": {
        "strSchyy": t["schyy"], "strShtmFg": t["shtmFg"], "strDetaShtmFg": t["detaShtmFg"], "strBdegrSystemFg": t.get("bdegrSystemFg", ""), "strStuno": user_no,
    }}, PGM_INSTALLMENT).get("SNU")
    result: dict[str, Any] = {
        "ok": True,
        "action": action,
        "term": _term_label(t),
        "executed": False,
        # Built from the TuitPartAply screen code; this save has not been sent live yet.
        "request_verified": False,
        "request_note": REQUEST_NOTE,
    }
    blocker = period or _installment_blocker(target) or ("휴학 신청자는 분납을 신청할 수 없어." if leave else "")
    if action == "apply" and applied:
        blocker = blocker or "이미 분납을 신청했어."
    if action == "cancel" and not applied:
        blocker = blocker or "취소할 분납 신청이 없어."
    n = _int(target.get("partCnt")) or 0
    plan = []
    if target and n:
        cols = {"entr": "gvEntrAmt", "lsn": "gvLsnAmt", "sso": "gvSsoAmt", "tt": "gvTtAmt"}
        splits = {k: _split(_int(target.get(v)) or 0, n) for k, v in cols.items()}
        for i in range(n):
            plan.append({"part": i + 1, "amount": splits["tt"][i]})
        rows230 = []
        for i in range(n):
            row = {"schyy": target.get("schyy"), "shtmFg": target.get("shtmFg"), "detaShtmFg": target.get("detaShtmFg"), "stuno": target.get("stuno"), "recivYn": "N"}
            if action == "apply":
                row.update(partSeq=i + 1, partEntrAmt=splits["entr"][i], partLsnAmt=splits["lsn"][i], partSsoAmt=splits["sso"][i], partTtAmt=splits["tt"][i], rowStatus="insert")
            else:
                row["rowStatus"] = "delete"
            rows230.append(row)
        head = dict(target, rowStatus="insert" if action == "apply" else "delete")
        if action == "apply":
            head["partAplyResn"] = reason
        payload = {"MSV_ENRO200": head, "MSV_ENRO230": rows230}
    else:
        payload = {}
    if action == "apply":
        result["plan"] = plan
        result["parts"] = n or None
    if blocker:
        result.update(ok=False, status="not_allowed", message=blocker)
        return result
    if action == "apply" and not reason:
        result.update(ok=False, status="needs_reason", message="학교 화면처럼 분납 신청 사유(`reason`)가 필요해.")
        return result
    if action == "apply" and not guardian_consent:
        result.update(
            ok=False,
            status="needs_guardian_consent",
            message="학교 화면은 '보호자 동의' 확인을 받아. 학생이 보호자 동의를 받았다면 `guardian_consent=true`로 다시 불러.",
        )
        return result
    if not execute:
        result.update(
            status="preview",
            message=("분납 신청을" if action == "apply" else "분납 신청 취소를") + " 보낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 보내.",
        )
        return result
    c.call(_ENRO + "saveTuitPartAplyList.action", payload, PGM_INSTALLMENT)
    after = _installment_applied(c, t, user_no)
    done = bool(after) if action == "apply" else not after
    result.update(
        executed=True,
        ok=done,
        status="done" if done else "unconfirmed",
        message=("분납 신청을 보냈고 신청 내역에서 확인했어." if action == "apply" else "분납 신청을 취소했고 내역에서 빠진 걸 확인했어.")
        if done
        else "요청은 보냈지만 신청 내역에서 결과를 확인하지 못했어. 마이스누 > 등록 > 분납신청 화면을 확인해 줘.",
    )
    return result


# ---------------------------------------------------------------------------
# Bill PDF (OZ Report, as 등록금고지서 출력 saves it)
# ---------------------------------------------------------------------------

_BILL_REPORTS = {
    # regStdFg -> (report file, ODI name, sends strRegStdFg)
    "U060100002": ("uni/enro/rego/OutsidSchaffTuitNotiDocPrn.ozr", "OutsidSchaffTuitNotiDocPrn", True),  # 학점교류생
    "U060100003": ("uni/enro/rego/SpclTlsnrTuitNotiDocPrn.ozr", "SpclTlsnrTuitNotiDocPrn", True),  # 특별청강생
}
_USER_NO = "__SNU_USER_NO__"


def tuition_bill_pdf(
    *,
    layout: int = 2,
    reason: str = "",
    out_path: str = "",
    client: Any = None,
    exporter: Callable[..., tuple[bytes, int]] | None = None,
) -> dict[str, Any]:
    """Save this term's tuition bill as the PDF the school's 등록금고지서 출력 screen saves.

    Checks what the screen checks first (a bill exists, registration target, not a leave applicant,
    print period open); the save reason is recorded with the school as its viewer requires.
    """
    from . import library, oz_report, paths

    if layout not in (1, 2):
        raise security.InputValidationError("layout은 1 또는 2야 (학교 화면의 두 고지서 양식, 기본 2).")
    reason_sent = " ".join(str(reason or "").split())[:100] or oz_report.DEFAULT_REASON
    # check the destination before anything is recorded with the school
    dest = security.validate_cli_attachment_output_path(out_path, allowed_exts=(".pdf",)) if out_path else None
    c = _client(client)
    t = _term_codes(c, 0, "")
    if t["detaShtmFg"] == "U000300002":
        raise security.InputValidationError("계절학기 고지서는 아직 PDF로 받지 못해. 마이스누 > 계절학기고지서에서 받아.")
    info = tuition_bill(client=c, include_history=False)
    site = info.get("site") or {}
    problems = []
    if info.get("contract_department"):
        problems.append("계약학과 고지서는 학과별 양식이라 아직 이 도구로 만들지 않아. 마이스누 > 등록금고지서에서 받아.")
    if info.get("has_bill") is False or site.get("registration_target") is False:
        problems.append(info.get("message") or "이번 학기 등록 대상 고지서가 없어.")
    if site.get("leave_applicant"):
        problems.append("휴학 신청자라 학교 화면도 고지서 출력을 막아 (이 고지서로 내면 안 될 수 있어).")
    if not site.get("bill_print_open"):
        problems.append("지금은 학교 고지서 출력 기간이 아니야" + (f" (출력 기간: {site['print_period']})" if site.get("print_period") else "") + ".")
    result: dict[str, Any] = {"ok": False, "term": info.get("term"), "source": "마이스누 > 등록 > 등록금고지서 출력"}
    if info.get("partial_errors"):
        # the school's own error text may carry personal details, so only say which check failed
        problems.append("학교 확인 중 일부(" + ", ".join(str(e).split(":", 1)[0] for e in info["partial_errors"])
                        + ")가 실패해서 만들지 않았어. 잠시 뒤에 다시 해 줘.")
    if problems:
        result.update(status="not_ready", problems=problems)
        return result
    base = {"strSchyy": t["schyy"], "strShtmFg": t["shtmFg"], "strDetaShtmFg": t["detaShtmFg"],
            "strBdegrSystemFg": t.get("bdegrSystemFg", ""), "strRegObjFg": NORMAL_REG}
    target = _first(c.call(_ENRO + "findTuitNotiDocPrn02.action", {"SNU": base}, PGM_BILL), "SNU")
    period = _first(c.call(_ENRO + "findRecherPnfeNotiDocPrn02.action", {"SNU": base}, PGM_BILL), "SNU")
    if not target or not period:
        result.update(status="not_ready", problems=["다시 확인해 보니 등록 대상이나 출력 기간 정보가 없어서 만들지 않았어."])
        return result
    std_fg = _s(target.get("regStdFg")) or "U060100001"
    report, odi, with_std = _BILL_REPORTS.get(std_fg) or (
        f"uni/enro/rego/StdTuitNotiDocType{layout}Prn.ozr", f"StdTuitNotiDocType{layout}Prn", False)
    params = {
        "strBdegrSystemFg": t.get("bdegrSystemFg", ""), "strSchyy": t["schyy"], "strShtmFg": t["shtmFg"],
        "strDetaShtmFg": t["detaShtmFg"], "strUserNo": _USER_NO, "strStuno": _USER_NO, "strPgmCd": PGM_BILL,
        "strRegKndFg": _s(period.get("regKndFg")), "strRegKndUsrDef": _s(period.get("usrDef2")), "strCurrentLang": "ko",
    }
    if with_std:
        params["strRegStdFg"] = std_fg
    raw, pages = (exporter or oz_report.export_pdf)(report, odi, params, reason=reason_sent, user_placeholder=_USER_NO)
    if dest is None:
        stem = library.sanitize_filename(f"서울대_등록금고지서_{info.get('term') or t['schyy']}", fallback="snu_tuition_bill")
        dest = paths.downloads_dir() / f"{stem}.pdf"
    paths.write_private_bytes(dest, raw)
    result.update(
        ok=True, status="saved", path=str(dest), file_path=str(dest), pages=pages, bytes=len(raw),
        reason_recorded=reason_sent,
        notes=["학교 화면의 저장과 같은 PDF야. 저장 사유가 학교에 기록돼.", PAYMENT_NOTE],
    )
    return result
