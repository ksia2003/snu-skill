"""
mySNU scholarships (`snu_core.scholarship`): 교내 장학 신청(장학생 신청서·생활비월정·생활지원·긴급구호), 교외 장학 신청,
선발 현황, 장학 시뮬레이션.

Reads (personal-read tier):
- `mysnu_scholarships`: open school/outside scholarship windows, my applications, my selections (scholarship name,
  amount, date only), the year's scholarship calendar, and notes (국가장학금 is applied at 한국장학재단, outside SNU;
  a BK21 강의연구지원장학 복무협약 needs the student's own electronic signature on the screen).
- `mysnu_scholarship_simulate`: the school's "which scholarships could I get" simulation for given term/GPA/credits.

Act (full tier, preview unless `execute=True`):
- `mysnu_scholarship_apply(kind, action="apply"|"cancel"|"delete", ...)`.
- The scholarship hub's 개인정보 수집·이용·제공 동의 and any 기타사항 status declaration (국가유공자·북한이탈주민·
  기초생활수급자) are never answered here: the preview lists them under `needs_confirmation`.
- Bank account, address, guardian, income and family details are used only inside the request; results never show
  them (at most "등록된 계좌로", "주소 입력함").
"""

from __future__ import annotations

import re
from typing import Any

from . import mysnu, security, shine_screens, sso
from . import shine_forms as sf
from .student_status import _Plan, run_plan

_s, _int, _date, _strip_html = mysnu._s, mysnu._int, mysnu._date, mysnu._strip_html

U = sf.UNI
PGM_APPLY = "S050202"
PGM_OUTSIDE = "S050203"
PGM_SELECTED = "S050201"
PGM_SIMULATE = "S050101"
FUNC = "uniScalAply"

KINDS = {
    "ScalSltAply": "main",
    "LifScalAply": "living",
    "SOSScalApply": "emergency",
}
KIND_LABELS = {
    "main": "장학생 신청서(교내 장학)",
    "living": "생활비 장학(생활비월정·생활지원)",
    "emergency": "긴급구호장학",
    "outside": "교외 장학",
}
_KIND_ALIASES = {
    "main": "main", "school": "main", "교내": "main", "장학생": "main", "장학선정": "main",
    "living": "living", "생활비": "living", "생활비월정": "living", "생활지원": "living", "선한인재": "living",
    "emergency": "emergency", "sos": "emergency", "긴급": "emergency", "긴급구호": "emergency",
    "outside": "outside", "external": "outside", "교외": "outside",
}
DRAFT, APPLIED, APPLIED2 = "U002000001", "U002000002", "U002000008"
DECLARATIONS = {
    "national_merit": ("nation", "국가독립유공자 대상자"),
    "north_defector": ("north", "북한이탈주민 대상자"),
    "basic_livelihood": ("basic", "기초생활수급자"),
}
_DECL_ALIASES = {"유공자": "national_merit", "국가유공자": "national_merit", "북한이탈주민": "north_defector", "탈북": "north_defector",
                 "기초생활수급자": "basic_livelihood", "기초수급": "basic_livelihood", "none": "", "없음": "", "": ""}
_SELECTION_FIELDS = ("schyy", "shtmFgNm", "scalBussFgNm", "scalNm", "scalTtAmt", "sltDt")
NATIONAL_SCHOLARSHIP_NOTE = (
    "국가장학금(Ⅰ·Ⅱ유형)은 학교가 아니라 한국장학재단 누리집(kosaf.go.kr)에서 학생이 직접 신청해. "
    "재단 신청 기간·서류 제출은 재단 안내를 따라."
)
BK21_NOTE = (
    "강의·연구지원장학(BK21 등) 복무협약은 'BK21 중복 수혜 방지 및 반환 동의'와 전자서명이 필요해서, "
    "학생이 마이스누 선발현황 화면에서 직접 해야 해."
)
UNVERIFIED_NOTE = (
    "장학 신청서는 SHINE 화면의 요청을 그대로 재현했지만 실제로 보내 본 적은 아직 없어. "
    "보낸 뒤 결과 확인이 실패하면 마이스누 장학신청 화면에서 꼭 다시 확인해 줘."
)


def _client(client: Any = None) -> Any:
    return sf.client(client)


def _kind_of(r: dict[str, Any]) -> str:
    return KINDS.get(re.sub(r"\.html?$", "", _s(r.get("pgmSrcNm"))), "")


def _term(r: dict[str, Any]) -> str:
    y = _s(r.get("schyy"))
    t = _s(r.get("shtmFgNm")) or {"U000200001": "1학기", "U000200002": "2학기", "U000200003": "여름학기", "U000200004": "겨울학기"}.get(_s(r.get("shtmFg")), "")
    return f"{y}년 {t}".strip() if y else t


def _amount(v: Any) -> int | None:
    d = re.sub(r"[^0-9-]", "", _s(v))
    return int(d) if d not in ("", "-") else None


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def _outside_windows(c: Any, u: dict[str, str], role: str) -> list[dict[str, Any]]:
    t = sf.default_term(c, "F0065", PGM_OUTSIDE)
    body = {"stuno": u["user_no"], "schyy": _s(t.get("schyy")), "shtmFg": _s(t.get("shtmFg")), "detaShtmFg": _s(t.get("detaShtmFg")),
            "roleCd": role, "deptCd": u.get("posi_breu", "")}
    return sf.first_list(c.call(U + "scho/stdw/findOutcmpScalApplyPsblListWeb.action", {"SNU": body}, PGM_OUTSIDE))


def _outside_history(c: Any, u: dict[str, str]) -> list[dict[str, Any]]:
    return sf.first_list(c.call(U + "scho/stdw/findOutcmpScalApplyHstrlListWeb.action", {"SNU": {"stuno": u["user_no"]}}, PGM_OUTSIDE))


def _window_public(r: dict[str, Any], kind: str) -> dict[str, Any]:
    title, fr, to = sf.split_period(_s(r.get("aplyCtnt") or r.get("aplyCntn")))
    out = {
        "kind": kind or "",
        "name": _s(r.get("aplyBussNm")) or _s(r.get("aplyFgNm")),
        "title": title,
        "from": fr,
        "to": to,
        "term": _term(r),
        "notice": _strip_html(r.get("notiCtnt"), 600),
    }
    if kind:
        out["apply_with"] = f"\ue000mysnu_scholarship_apply kind={kind}\ue001"
    else:
        out["unsupported"] = f"'{out['name']}' 신청서는 아직 이 도구로 보낼 수 없어. 마이스누 장학신청 화면에서 직접 해 줘."
    return out


def mysnu_scholarships(*, year: str | int = "", client: Any = None) -> dict[str, Any]:
    """Open scholarship windows, my applications and selections, and the year's scholarship calendar."""
    c = _client(client)
    u = sf.user(c, PGM_APPLY)
    role = sf.role_cd(c, PGM_APPLY)
    errors: list[str] = []
    windows: list[dict[str, Any]] = []
    applications: list[dict[str, Any]] = []

    def _try(label: str, fn: Any) -> Any:
        try:
            return fn()
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:  # noqa: BLE001
            errors.append(f"{label}: {str(e)[:120]}")
            return []

    for r in _try("교내 장학 신청 가능 목록", lambda: sf.open_windows(c, FUNC, role, PGM_APPLY)):
        windows.append(_window_public(r, _kind_of(r)))
    for r in _try("교외 장학 신청 가능 목록", lambda: _outside_windows(c, u, role)):
        w = _window_public(r, "outside")
        w["foundation"] = _s(r.get("scalFoundtnNm")) or w["name"]
        windows.append(w)
    for r in _try("교내 장학 신청 내역", lambda: sf.history(c, FUNC, role, PGM_APPLY)):
        applications.append({
            "kind": _kind_of(r), "name": _s(r.get("aplyFgNm")), "content": _strip_html(r.get("aplyCtnt"), 200),
            "applied": _date(r.get("aplyDt")), "status": _s(r.get("progStFgNm")), "term": _term(r),
        })
    for r in _try("교외 장학 신청 내역", lambda: _outside_history(c, u)):
        applications.append({
            "kind": "outside", "name": _s(r.get("aplyBussNm")), "content": _s(r.get("schaffScheKorNm")),
            "applied": _date(r.get("aplyDt")), "status": _s(r.get("accpStFgNm")), "term": _term(r),
        })
    applications.sort(key=lambda a: a["applied"], reverse=True)

    yr = _s(year) or sf.today()[:4]
    if not re.fullmatch(r"20\d{2}", yr):
        raise security.InputValidationError("year는 2026 같은 학년도야.")
    selections: list[dict[str, Any]] = []
    sel_body = {"searchStdno": u["user_no"], "searchKorNm": "", "searchSussNm": "", "searchSchyy": yr, "searchShtmFg": "",
                "searchDetaShtmFg": "", "saveMode": "", "searchScalSltProgStFg": "U073300004", "searchDetaBussCd": "", "strOrderChk": "Y"}
    has_treaty = False
    for r in _try("장학 선발 현황", lambda: sf.first_list(c.call(U + "scho/stdw/findScalAplySltInqAplyWeb.action", {"SNU": sel_body}, PGM_SELECTED))):
        sel = {
            "year": _s(r.get("schyy")), "term": _s(r.get("shtmFgNm")), "type": _s(r.get("scalBussFgNm")),
            "scholarship": _s(r.get("scalNm")), "amount": _amount(r.get("scalTtAmt")), "selected": _date(r.get("sltDt")),
        }
        if _s(r.get("scalBussFg")) == "U070100006":
            has_treaty = True
            sel["service_agreement"] = "협약함" if (_int(r.get("stdAccpYnCnt")) or 0) > 0 else "협약 필요(학생이 직접 전자서명)"
        selections.append(sel)

    calendar: dict[str, str] = {}
    cal = _try("장학 일정", lambda: [sf.first_row(c.call(U + "scho/stdw/findScalSlfDiagInq.action", {"SNU": {"schyy": yr, "stuno": u["user_no"]}}, PGM_SIMULATE))])
    if cal and isinstance(cal[0], dict):
        for m in range(1, 13):
            text = _strip_html(cal[0].get(f"c{m}"), 400)
            if text:
                calendar[f"{m}월"] = text

    out: dict[str, Any] = {
        "ok": True,
        "open_windows": windows,
        "applications": applications,
        "selections": selections,
        "calendar": calendar,
        "year": yr,
        "national_scholarship": NATIONAL_SCHOLARSHIP_NOTE,
        "note": "신청은 \ue000mysnu_scholarship_apply\ue001로 해. 기본은 미리 보기고, 개인정보 동의·신분 확인 항목은 학생이 확인한 id를 confirmations로 넘겨야 보내.",
    }
    if has_treaty:
        out["service_agreement_note"] = BK21_NOTE
    if not windows:
        out["message"] = "지금 열려 있는 장학 신청이 없어."
    if errors:
        out["errors"] = errors
    return out


def mysnu_scholarship_simulate(
    *,
    term: str | int = "",
    registered_semesters: int | str = "",
    gpa: float | str = "",
    credits: int | str = "",
    income_bracket: str = "",
    client: Any = None,
) -> dict[str, Any]:
    """The school's scholarship simulation: which scholarships fit the given term, GPA and credits."""
    c = _client(client)
    u = sf.user(c, PGM_SIMULATE)
    t = sf.default_term(c, "F0007", PGM_SIMULATE)
    shtm = _s(t.get("shtmFg"))
    if _s(term):
        tv = _s(term).replace("학기", "")
        shtm = {"1": "U000200001", "2": "U000200002"}.get(tv, "")
        if not shtm:
            raise security.InputValidationError("term은 1 또는 2야.")
    try:
        n = int(_s(registered_semesters))
        avg = float(_s(gpa))
        pnt = int(_s(credits))
    except ValueError:
        raise security.InputValidationError("registered_semesters(등록 학기 수), gpa(평균평점), credits(신청 학점)를 숫자로 줘.") from None
    if not (0 <= n <= 20 and 0 <= avg <= 4.3 and 0 <= pnt <= 30):
        raise security.InputValidationError("등록 학기 수는 0~20, 평점은 0~4.3, 학점은 0~30 사이로 줘.")
    earn = ""
    if _s(income_bracket):
        earn = sf.pick_code(sf.codes(c, "U0710", PGM_SIMULATE)["U0710"], income_bracket, what="소득분위")
    body = {"strSchyy": _s(t.get("schyy")), "strShtmFg": shtm, "strRegShtmCnt": str(n), "strAplyAvg": str(avg), "strAplyPnt": str(pnt),
            "strEarnDecileFg": earn, "strStuno": u["user_no"], "strBdegrSystemFg": _s(t.get("bdegrSystemFg")), "strDetaShtmFg": _s(t.get("detaShtmFg"))}
    rows = sf.first_list(c.call(U + "scho/stdw/findScalSlfDiagList.action", {"SNU": body}, PGM_SIMULATE))
    items = [
        {
            "scope": _s(r.get("shioFgNm")), "scholarship": _s(r.get("scalNm")), "payment": _s(r.get("scalPayPayFg")),
            "basis": _s(r.get("scalSltBasiFgNm")), "double_benefit": _s(r.get("duplBnftExcpYn")), "criteria": _strip_html(r.get("sltBasiCntn"), 400),
        }
        for r in rows
    ]
    return {
        "ok": True,
        "term": _term({"schyy": t.get("schyy"), "shtmFg": shtm}),
        "count": len(items),
        "scholarships": items,
        "message": "학교 장학 시뮬레이션 결과야. 실제 선발은 장학 공지와 심사에 따라 달라." if items else "학교 시뮬레이션이 조건에 맞는 장학을 돌려주지 않았어(학교가 기준을 올려 두지 않았을 수 있어). 장학 공지도 함께 봐 줘.",
    }


# ---------------------------------------------------------------------------
# Act
# ---------------------------------------------------------------------------


def _pick_window(rows: list[dict[str, Any]], name: str, what: str) -> dict[str, Any]:
    if not rows:
        return {}
    if not _s(name):
        if len(rows) == 1:
            return rows[0]
        raise security.InputValidationError(
            f"{what}이 여러 개 열려 있어. window에 이름을 줘: " + ", ".join(_s(r.get("aplyBussNm")) or _s(r.get("aplyFgNm")) for r in rows)
        )
    q = _s(name).replace(" ", "")
    hits = [r for r in rows if q in (_s(r.get("aplyBussNm")) + _s(r.get("aplyFgNm")) + _s(r.get("aplyCtnt") or r.get("aplyCntn")) + _s(r.get("scalFoundtnNm"))).replace(" ", "")]
    if len(hits) != 1:
        raise security.InputValidationError(
            f"window '{_s(name)}'에 맞는 {what}이 {'여러 개' if hits else '없어'}: " + ", ".join(_s(r.get("aplyBussNm")) or _s(r.get("aplyFgNm")) for r in (hits or rows))
        )
    return hits[0]


# Program code each sub-screen runs under: the hub (IntgrtnScalApply) sets getArrayParam[1] to the clicked row's
# aplyScreenUrl before opening it, so every request the sub-screen makes carries that code. These are the codes
# seen live; the row's own aplyScreenUrl wins when it has one.
SUB_PGM = {"main": "U070202", "living": "U070207", "emergency": "U070220"}
GS_SCREEN = "U070219"
_HOPE_REASON = "선한인재장학금은 신청사유를 작성하지 않아도 신청됩니다."
# Which guardian inputs each form has (ScalSltAply / LifScalAply; SOSScalApply has none).
_GUARDIAN_FIELDS = {
    "main": (("name", "guardPsnNm"), ("phone", "guardPsnTelno")),
    "living": (("name", "guardPsnNm"), ("phone", "guardPsnTelno"), ("workplace", "guardPsnWrkplcNm"), ("position", "guardPsnWkpoNm")),
    "emergency": (),
}


def _sub_pgm(kind: str, w: dict[str, Any]) -> str:
    return _s(w.get("aplyScreenUrl")) or SUB_PGM[kind]


def _auth(c: Any, u: dict[str, str], pgm: str) -> dict[str, Any]:
    """The session's findWebUserAuthInfo row (the screens' SnuUserController.snuUserInfo: posiDeptNm, roleCd ...)."""
    try:
        for r in sf.first_list(c.call("/com/dev/user/findWebUserAuthInfo.action", {}, pgm)):
            if _s(r.get("userNo")) == u["user_no"]:
                return r
    except sso.SESSION_ERRORS:
        raise
    except Exception:  # noqa: BLE001 - only display fields come from here
        pass
    return {}


def _from_param(row: dict[str, Any], key: str, w: dict[str, Any], src: str) -> None:
    """`params.key = param.src` in the screen: an absent value is `undefined`, which JSON leaves out."""
    v = w.get(src)
    if v is None:
        row.pop(key, None)
    else:
        row[key] = v


def _search(screen: str, u: dict[str, str], w: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
    """The sub-screen's search row: addRow() of dFrmSreg101 (blank fields, rowStatus "insert") plus what init() sets."""
    row = shine_screens.blank_row(screen, "dFrmSreg101", values)
    for key, src in (("searchSchyy", "schyy"), ("searchShtmFg", "shtmFg"), ("searchDetaShtmFg", "detaShtmFg")):
        _from_param(row, key, w, src)
    row["searchStdno"] = u["user_no"]
    return row


def _call(c: Any, path: str, search: dict[str, Any], pgm: str) -> dict[str, Any]:
    return c.call(U + "scho/stdw/" + path, {"SNU": dict(search)}, pgm)


def _period(c: Any, search: dict[str, Any], plan: _Plan, label: str, pgm: str, *, need: str = "") -> bool:
    day = sf.first_row(_call(c, "findScalSltAplyWebDay.action", search, pgm))
    colg = _int(day.get("colgCnt")) or 0
    if need == "grad" and colg == 0:
        plan.blockers.append("대학원생만 신청할 수 있어.")
        return False
    if need == "undergrad" and colg > 0:
        plan.blockers.append("학부생만 신청할 수 있어.")
        return False
    if day.get("schyy") is not None:
        search["searchSchyy"] = day.get("schyy")
        search["searchShtmFg"] = day.get("shtmFg")
        search["searchDetaShtmFg"] = day.get("detaShtmFg")
        search["today"] = day.get("toDay")
        return True
    if (_int(day.get("cnt")) or 0) == 0:
        plan.blockers.append("이 장학을 신청할 수 있는 학생이 아니야.")
    elif (_int(day.get("progCnt")) or 0) > 0:
        plan.blockers.append(f"{label} 기간이 끝나서 지금은 볼 수만 있어(화면도 버튼이 꺼져).")
    else:
        plan.blockers.append(f"{label} 신청 기간이 아니야.")
    return False


def _student_checks(c: Any, search: dict[str, Any], plan: _Plan, pgm: str, *, check_overterm: bool) -> None:
    r = sf.first_row(_call(c, "findStuInfoCnt.action", search, pgm))
    if (_int(r.get("warnCnt")) or 0) > 0:
        plan.blockers.append("학사경고자라 이 장학을 신청할 수 없어.")
    elif (_int(r.get("stuCnt")) or 0) > 0:
        plan.blockers.append("재학생이 아니라 이 장학을 신청할 수 없어.")
    elif check_overterm and _s(r.get("shtmYn")) == "Y":
        plan.blockers.append("학기 초과자라 이 장학을 신청할 수 없어.")


def _apply_common_fields(c: Any, row: dict[str, Any], a: dict[str, Any], plan: _Plan, codes: dict[str, list[dict[str, str]]], u: dict[str, str]) -> dict[str, Any]:
    """Address, housing, bank presence, guardian; returns the safe summary."""
    summary: dict[str, Any] = {}
    if _s(a.get("zip_code")) or _s(a.get("address")):
        z = re.sub(r"[^0-9]", "", _s(a.get("zip_code")))
        if not re.fullmatch(r"\d{5}", z) or not _s(a.get("address")):
            raise security.InputValidationError("새 주소는 zip_code(우편번호 5자리)와 address를 함께 줘.")
        row["currAddrZipNo"], row["currAddr"] = z, _s(a.get("address"))[:200]
        summary["address"] = "새로 입력한 주소"
    if _s(a.get("address_detail")):
        row["currDetaAddr"] = _s(a.get("address_detail"))[:200]
    if not (_s(row.get("currAddrZipNo")) and _s(row.get("currAddr"))):
        plan.missing.append("zip_code, address, address_detail: 거주지 주소(등록된 주소가 없어)")
    elif not _s(row.get("currDetaAddr")):
        plan.missing.append("address_detail: 거주지 상세 주소")
    summary.setdefault("address", "등록된 주소")
    if _s(a.get("housing")):
        row["hsngTypeFg"] = sf.pick_code(codes["A0114"], a.get("housing"), what="주거 형태")
    if not _s(row.get("hsngTypeFg")):
        plan.missing.append("housing: " + ", ".join(r["name"] for r in codes["A0114"]))
    summary["housing"] = sf.code_name(codes["A0114"], _s(row.get("hsngTypeFg")))
    if not (_s(row.get("bankFg")) and _s(row.get("bacctNo")) and _s(row.get("depotrNm"))):
        plan.blockers.append("장학금 받을 계좌(은행·계좌번호·예금주)가 학적에 없어. 마이스누 나의정보 > 개인정보수정에서 먼저 등록해 줘.")
    elif plan.form in ("living", "emergency") and _s(row.get("natiFg")) == "C010200018" and _s(row.get("depotrNm")) != u.get("name", ""):
        # LifScalAply/SOSScalApply refuse when a Korean student's account holder is not the student (ScalSltAply doesn't check).
        plan.blockers.append("등록된 계좌의 예금주가 학생 이름과 달라. 개인정보수정에서 본인 계좌로 바꿔 줘.")
    summary["bank_account"] = "등록된 계좌로"
    g = a.get("guardian") or {}
    if g:
        if not isinstance(g, dict):
            raise security.InputValidationError("guardian은 {relation, name, phone, workplace, position} 형태로 줘.")
        allowed = dict(_GUARDIAN_FIELDS[plan.form])
        extra = [k for k in ("relation", "name", "phone", "workplace", "position") if _s(g.get(k)) and k != "relation" and k not in allowed]
        if plan.form == "emergency" or extra:
            raise security.InputValidationError(
                f"{KIND_LABELS[plan.form]} 신청서에는 " + ("보호자 칸이 없어." if plan.form == "emergency" else f"{', '.join(extra)} 칸이 없어.")
            )
        if _s(g.get("relation")):
            rel = [r for r in codes["A0169"] if plan.form == "living" or r["def2"] == "Y"]
            row["fmRelFg"] = sf.pick_code(rel, g.get("relation"), what="보호자 관계")
        for k, f in allowed.items():
            if _s(g.get(k)):
                if k == "phone" and not sf.valid_phone(g.get(k)):
                    raise security.InputValidationError("guardian.phone은 전화번호 형식으로 줘.")
                row[f] = _s(g.get(k))[:100]
        summary["guardian"] = "입력함"
    return summary


def _declaration(a: dict[str, Any], row: dict[str, Any], plan: _Plan) -> str:
    d = _s(a.get("declaration")).lower()
    d = _DECL_ALIASES.get(d, d)
    for key, (field, _label) in DECLARATIONS.items():
        row[field] = "N"
    if not d:
        return ""
    if d not in DECLARATIONS:
        raise security.InputValidationError("declaration은 national_merit, north_defector, basic_livelihood 중 하나(또는 없음)야.")
    field, label = DECLARATIONS[d]
    row[field] = "Y"
    plan.confirm.append({"id": f"declaration_{d}", "text": f"본인은 {label}임을 확인합니다.", "required": True})
    return label


def _consent_gate(c: Any, u: dict[str, str], plan: _Plan) -> None:
    # The hub checks with SnuCommonController.findPersInfoAgree(S050202): strPersNo "" (the server uses the session).
    if sf.consent_given(c, PGM_APPLY, "", PGM_APPLY):
        return
    form = sf.consent_form(c, PGM_APPLY, PGM_APPLY)
    if form["_found"]:
        plan.consent = form
        plan.consent_pgm = PGM_APPLY
        plan.confirm += [{"id": i["id"], "text": i["text"], "required": i["required"], "optional": not i["required"]} for i in form["items"]]


def _gs_check(c: Any, plan: _Plan, w: dict[str, Any]) -> None:
    """The hub refuses the GS scholarship (aplyScreenUrl U070219) to Korean nationals and 수료생."""
    if _s(w.get("aplyScreenUrl")) != GS_SCREEN:
        return
    t = sf.default_term(c, "F0065", PGM_APPLY)
    me = sf.first_row(c.call(U + "comm/comm/findGnrCerteCfmDocIssuMyInfo.action", {"SNU": {"strSchyy": t.get("schyy"), "strShtmFg": t.get("shtmFg")}}, PGM_APPLY))
    if _s(me.get("natiFg")) == "C010200018" or _s(me.get("schregFg")) == "U030200004":
        plan.blockers.append("한국 국적자와 수료생은 GS 장학금에 신청할 수 없어.")


def _existing_window(c: Any, kind: str, role: str, name: str, open_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """For cancel/delete: the open window or, failing that, my latest application of that kind."""
    if open_rows:
        try:
            return _pick_window(open_rows, name, KIND_LABELS[kind])
        except security.InputValidationError:
            if not _s(name):
                raise
    hist = [r for r in sf.history(c, FUNC, role, PGM_APPLY) if _kind_of(r) == kind]
    hist.sort(key=lambda r: _s(r.get("aplyDt")), reverse=True)
    if _s(name):
        q = _s(name).replace(" ", "")
        hist = [r for r in hist if q in (_s(r.get("aplyFgNm")) + _s(r.get("aplyCtnt"))).replace(" ", "")] or hist
    return hist[0] if hist else {}


def _set_action(plan: _Plan, row: dict[str, Any], state: str, label: str, *, cancel_states: tuple[str, ...] = (APPLIED, APPLIED2)) -> bool:
    if plan.action == "apply":
        if state in (APPLIED, APPLIED2):
            plan.blockers.append(f"{label}은 이미 신청됐어. 고치려면 action=cancel로 신청을 취소한 뒤 다시 신청해.")
            return False
        if state and state != DRAFT:
            plan.blockers.append(f"{label}은 이미 심사·처리 단계라 바꿀 수 없어.")
            return False
        return True
    if plan.action == "cancel":
        if state not in cancel_states:
            plan.blockers.append(f"취소할 {label} 신청이 없어(화면에서 취소 버튼이 켜지는 신청 상태만 취소할 수 있어).")
            return False
        return True
    if state != DRAFT or not row:
        plan.blockers.append(f"지울 수 있는 {label} 작성중 신청서가 없어(신청한 건 먼저 cancel로 취소해).")
        return False
    return True


def _blank_like_input(v: Any) -> str:
    """`$("#x").val()` of an input bound to `v`: the text, or "" for null."""
    return "" if v is None else _s(v)


def _main_save_row(row: dict[str, Any], search: dict[str, Any]) -> dict[str, Any]:
    """ScalSltAply dFrmScho400.save(): what it adds to the bound row before saveScalSltAplyWeb."""
    row["scalAplyMthdFg"] = "U071200001"
    row["persInfoOfferConsntYn"] = "N"
    row["adminCheck"] = search.get("adminCheck")
    if row.get("rowStatus") == "normal":
        return row
    for k in ("currAddrZipNo", "currAddr", "guardPsnZipNo", "guardPsnAddr"):
        row[k] = _blank_like_input(row.get(k))
    for k in ("nation", "north", "basic"):
        if row.get(k) != "Y":
            row[k] = "N"
    for k in ("ptjobMmIncAmt", "fatherHinsAmt", "motherHinsAmt", "fatherPropTax", "motherPropTax"):
        if row.get(k) is None or row.get(k) == "" or row.get(k) == 0:  # JS: v == null || v == ''
            row[k] = 0
    return row


def _plan_main(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan, w: dict[str, Any]) -> None:
    pgm = plan.pgm
    if plan.action == "apply":
        _gs_check(c, plan, w)
        if plan.blockers:
            return
    auth = _auth(c, u, pgm)
    search = _search("ScalSltAply", u, w, {"searchDetaBussCd": "A0057"})
    if not _period(c, search, plan, "장학생 신청", pgm):
        return
    search.update({"searchStdno": u["user_no"], "searchKorNm": u.get("name", ""), "searchSussNm": _s(auth.get("posiDeptNm"))})
    cnt = _int(sf.first_row(_call(c, "findScalSltAplyWebCnt.action", search, pgm)).get("cnt")) or 0
    if cnt == 0:
        search["rowStatus"] = "insert"
        data = sf.first_list(_call(c, "findScalSltAplyWebStdInfo.action", search, pgm))
        row = dict(data[0]) if data else {}
        row.update({"aplyDt": search.get("today"), "progStFg": DRAFT, "nation": "N", "north": "N", "basic": "N", "progStFgNm": "작성중"})
        state = ""
    else:
        search["rowStatus"] = "update"
        row = dict(sf.first_row(_call(c, "findScalSltAplyWeb.action", search, pgm)))
        state = _s(row.get("progStFg"))
    if not _set_action(plan, row, state, "장학생 신청서"):
        return
    url = "/uni//uni/scho/stdw/saveScalSltAplyWeb.action"  # uniBase + "/uni/scho/..." exactly as the screen builds it
    if plan.action == "cancel":
        row["rowStatus"] = "normal"
        plan.summary = {"cancel": KIND_LABELS["main"], "term": _term(row)}
    elif plan.action == "delete":
        row["rowStatus"] = "delete"
        plan.summary = {"delete": KIND_LABELS["main"] + " 작성중 신청서", "term": _term(row)}
    else:
        codes = sf.codes(c, "A0114|U0135|A0169", pgm)
        summary = _apply_common_fields(c, row, a, plan, codes, u)
        if _s(a.get("tuition_source")):
            row["schexpSuppFg"] = sf.pick_code(codes["U0135"], a.get("tuition_source"), what="학비 조달 방법")
        if not _s(row.get("schexpSuppFg")):
            plan.missing.append("tuition_source: " + ", ".join(r["name"] for r in codes["U0135"]))
        if _s(a.get("monthly_income")) != "":
            inc = _int(a.get("monthly_income"))
            if inc is None or inc < 0:
                raise security.InputValidationError("monthly_income은 만원 단위 숫자야.")
            row["ptjobMmIncAmt"] = inc
        reason = _s(a.get("reason"))
        if reason:
            if len(reason) > 400:
                raise security.InputValidationError("장학금 신청 사유는 400자까지야.")
            row["aplyResn"] = reason
        if not _s(row.get("aplyResn")):
            plan.missing.append("reason: 장학금 신청 사유(400자 이하, 화면 필수 칸)")
        decl = _declaration(a, row, plan)
        row.update({"progStFg": APPLIED, "rowStatus": "update"})
        summary.update({
            "scholarship": _s(w.get("aplyBussNm")) or KIND_LABELS["main"], "term": _term(row),
            "tuition_source": sf.code_name(codes["U0135"], _s(row.get("schexpSuppFg"))),
            "reason": _s(row.get("aplyResn")), "declaration": decl or "없음",
            "family": "학적에 등록된 가족사항 그대로(이 도구는 가족사항을 바꾸지 않아)",
        })
        plan.summary = summary
        plan.attach_row, plan.attach_name_key, plan.attach_ctnt_key = row, "attachNm", "attachNm"
        plan.existing_attach = _s(row.get("attachNo"))
    plan.url = url
    # Family grid untouched -> getChangedAllDataList() is null -> Controller.setParams("SUN", params) for every action.
    plan.body = lambda: {"SUN": _main_save_row(row, search)}
    finder = U + "scho/stdw/findScalSltAplyWeb.action"
    vsearch = dict(search, rowStatus="update")
    plan.verify = lambda c2: _verify(c2, finder, vsearch, plan.action, pgm)


_LIVING = {
    # exact window names LifScalAply.init() compares (aplyFgNm or aplyBussNm) -> searchDetaBussCd, strScalAplyMthdFg
    "생활비월정1차": ("A0061", "U071200001"), "Month living expenses paid scholarship": ("A0061", "U071200001"),
    "생활비월정2차": ("A0115", "U071200004"), "Living Cost Monthly Fixed 2nd": ("A0115", "U071200004"),
    "생활비월정3차": ("A0363", "U071200005"), "Living Cost Monthly Fixed 3rd": ("A0363", "U071200005"),
}


def _living_kind(w: dict[str, Any]) -> tuple[str, str, str]:
    for name in (_s(w.get("aplyFgNm")), _s(w.get("aplyBussNm"))):
        if name in _LIVING:
            deta, mthd = _LIVING[name]
            return deta, "AB0009", mthd
    return "A0206", "AB0031", "U071200001"


def _lif_save_row(row: dict[str, Any], search: dict[str, Any], deta: str) -> dict[str, Any]:
    """LifScalAply dFrmScho450.save()."""
    row["saveMode"] = search.get("saveMode")
    row["scalBussFg"] = "U070100005"
    if deta in ("A0061", "A0115", "A0363"):
        row["scalAplyMthdFg"] = {"A0061": "U071200001", "A0115": "U071200004", "A0363": "U071200005"}[deta]
        row["scalCd"] = "AB0009"
    else:
        row["scalAplyMthdFg"] = "U071200001"
        row["scalCd"] = "AE0084" if row.get("bdegrSystemFg") == "U000100002" else "AB0031"
    row["persInfoOfferConsntYn"] = "N"
    if row.get("hacctDffcltyYn") != "Y":
        row["hacctDffcltyYn"] = "N"
    for k in ("currAddrZipNo", "currAddr", "guardPsnZipNo", "guardPsnAddr"):
        row[k] = _blank_like_input(row.get(k))
    return row


def _plan_living(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan, w: dict[str, Any]) -> None:
    pgm = plan.pgm
    deta, scal, mthd = _living_kind(w)
    support = deta == "A0206"
    auth = _auth(c, u, pgm)
    search = _search("LifScalAply", u, w, {"searchDetaBussCd": deta, "searchScalCd": scal})
    search["searchScalBussFg"] = "U070100005"
    if deta == "A0115":
        dup = {"searchSchyy": search.get("searchSchyy"), "searchShtmFg": search.get("searchShtmFg"), "searchDetaShtmFg": search.get("searchDetaShtmFg"),
               "searchScalBussFg": search["searchScalBussFg"], "strScalAplyMthdFg": "U071200001", "searchStdno": search["searchStdno"],
               "searchScalCd": search["searchScalCd"]}
        dup = {k: v for k, v in dup.items() if v is not None}
        if (_int(sf.first_row(_call(c, "findLaborScalAplyWebCnt.action", dup, pgm)).get("cnt")) or 0) > 0:
            plan.blockers.append("생활비월정장학은 1차와 2차를 중복해서 신청할 수 없어.")
            return
    if not _period(c, search, plan, "생활비 장학", pgm, need="grad" if support else "undergrad"):
        return
    _student_checks(c, search, plan, pgm, check_overterm=not support)
    if plan.blockers:
        return
    search.update({"searchStdno": u["user_no"], "searchKorNm": u.get("name", ""), "searchSussNm": _s(auth.get("posiDeptNm")), "strScalAplyMthdFg": mthd})
    cnt = _int(sf.first_row(_call(c, "findLaborScalAplyWebCnt.action", search, pgm)).get("cnt")) or 0
    if cnt == 0:
        search["saveMode"] = "insert"
        data = sf.first_list(_call(c, "findScalSltAplyWebStdInfo.action", search, pgm))
        row = dict(data[0]) if data else {}
        row.update({"aplyDt": search.get("today"), "progStFg": DRAFT, "progStFgNm": "작성중"})
        if not support:
            row["aplyResn"] = _HOPE_REASON
        state = ""
    else:
        search["saveMode"] = "update"
        row = dict(sf.first_row(_call(c, "findLifScalAplyWeb.action", search, pgm)))
        state = _s(row.get("progStFg"))
    label = "생활지원장학" if support else "생활비월정장학"
    if not _set_action(plan, row, state, label):
        return
    if plan.action in ("cancel", "delete"):
        search["saveMode"] = "normal" if plan.action == "cancel" else "delete"
        plan.summary = {plan.action: label + (" 신청" if plan.action == "cancel" else " 작성중 신청서"), "term": _term(row)}
    else:
        codes = sf.codes(c, "A0114|A0169", pgm)
        summary = _apply_common_fields(c, row, a, plan, codes, u)
        reason = _s(a.get("reason"))
        if support:
            if len(reason) > 1000:
                raise security.InputValidationError("장학금 신청 사유는 1000자까지야.")
            if reason:
                row["aplyResn"] = reason
            if row.get("aplyResn") is None:
                plan.missing.append("reason: 장학금 신청 사유(1000자 이하)")
            plan.attach_required = True
        elif reason:
            raise security.InputValidationError("생활비월정(선한인재)장학은 신청 사유 칸이 잠겨 있어. reason 없이 보내.")
        row["progStFg"] = APPLIED
        search["saveMode"] = "update"
        search["msgChk"] = "Y"
        summary.update({"scholarship": _s(w.get("aplyBussNm")) or label, "term": _term(row), "reason": _s(row.get("aplyResn")) if support else ""})
        plan.summary = summary
        plan.attach_row, plan.attach_name_key, plan.attach_ctnt_key = row, "attachNm", "attachNm"
        plan.existing_attach = _s(row.get("attachNo"))
    plan.url = U + "scho/stdw/saveLifScalAplyWeb.action"
    plan.body = lambda: {"SNU": _lif_save_row(row, search, deta)}
    finder = U + "scho/stdw/findLifScalAplyWeb.action"
    vsearch = dict(search, saveMode="update")
    plan.verify = lambda c2: _verify(c2, finder, vsearch, plan.action, pgm)


def _sos_save_row(row: dict[str, Any], search: dict[str, Any]) -> dict[str, Any]:
    """SOSScalApply dFrmScho450.save()."""
    row["saveMode"] = search.get("saveMode")
    row["scalBussFg"] = "U070100001"
    row["scalCd"] = "AE0046"
    row["scalAplyMthdFg"] = "U071200001"
    row["persInfoOfferConsntYn"] = "N"
    if row.get("hacctDffcltyYn") != "Y":
        row["hacctDffcltyYn"] = "N"
    for k in ("currAddrZipNo", "currAddr"):
        row[k] = _blank_like_input(row.get(k))
    return row


def _plan_emergency(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan, w: dict[str, Any]) -> None:
    pgm = plan.pgm
    auth = _auth(c, u, pgm)
    search = _search("SOSScalApply", u, w, {"searchDetaBussCd": "A0181"})
    search.update({"searchScalBussFg": "U070100001", "strScalCd": "AE0046"})
    if not _period(c, search, plan, "긴급구호장학", pgm, need="undergrad"):
        return
    _student_checks(c, search, plan, pgm, check_overterm=False)
    if plan.blockers:
        return
    search.update({"searchStdno": u["user_no"], "searchKorNm": u.get("name", ""), "searchSussNm": _s(auth.get("posiDeptNm")),
                   "strScalAplyMthdFg": "U071200001", "searchScalCd": "AE0046"})
    cnt = _int(sf.first_row(_call(c, "findLaborScalAplyWebCnt.action", search, pgm)).get("cnt")) or 0
    if cnt == 0:
        search["saveMode"] = "insert"
        data = sf.first_list(_call(c, "findScalSltAplyWebStdInfo.action", search, pgm))
        row = dict(data[0]) if data else {}
        row.update({"aplyDt": search.get("today"), "progStFg": DRAFT, "progStFgNm": "작성중"})
        ctnt = _s(w.get("aplyCtnt"))
        if "선한인재장학금" in ctnt or "SNU HOPE SCHOLARSHIP" in ctnt.upper():
            row["aplyResn"] = _HOPE_REASON
        state = ""
    else:
        search["saveMode"] = "update"
        row = dict(sf.first_row(_call(c, "findSOSScalApplyWeb.action", search, pgm)))
        state = _s(row.get("progStFg"))
    if plan.action == "cancel" and state == APPLIED and _s(row.get("accpStFg")) != "U001600004":
        plan.blockers.append("긴급구호장학 신청이 이미 접수·처리 단계라 화면에서도 취소 버튼이 꺼져 있어.")
        return
    if not _set_action(plan, row, state, "긴급구호장학", cancel_states=(APPLIED,)):
        return
    if plan.action in ("cancel", "delete"):
        search["saveMode"] = "normal" if plan.action == "cancel" else "delete"
        plan.summary = {plan.action: "긴급구호장학" + (" 신청" if plan.action == "cancel" else " 작성중 신청서"), "term": _term(row)}
        if not _s(row.get("aplyResn")):
            plan.blockers.append("저장된 신청 사유가 비어 있어서 화면도 이 요청을 보내지 않아. 마이스누에서 직접 확인해 줘.")
            return
    else:
        codes = sf.codes(c, "A0114|A0169", pgm)
        summary = _apply_common_fields(c, row, a, plan, codes, u)
        reason = _s(a.get("reason"))
        if reason:
            if len(reason) > 1000:
                raise security.InputValidationError("장학금 신청 사유는 1000자까지야.")
            row["aplyResn"] = reason
        if not _s(row.get("aplyResn")):
            plan.missing.append("reason: 긴급구호가 필요한 사정(1000자 이하)")
        row["progStFg"] = APPLIED
        search["saveMode"] = "update"
        search["msgChk"] = "Y"
        summary.update({"scholarship": "SNU 긴급구호장학금", "term": _term(row), "reason": "입력함" if _s(row.get("aplyResn")) else ""})
        plan.summary = summary
        plan.attach_row, plan.attach_name_key, plan.attach_ctnt_key = row, "attachNm", "attachNm"
        plan.existing_attach = _s(row.get("attachNo"))
    plan.url = U + "scho/stdw/saveSOSScalApplyWeb.action"
    plan.body = lambda: {"SNU": _sos_save_row(row, search)}
    finder = U + "scho/stdw/findSOSScalApplyWeb.action"
    vsearch = dict(search, saveMode="update")
    plan.verify = lambda c2: _verify(c2, finder, vsearch, plan.action, pgm)


def _plan_outside(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    auth = _auth(c, u, PGM_OUTSIDE)
    role_cd = _s(auth.get("roleCd")) or role
    wins = _outside_windows(c, u, role)
    hist = _outside_history(c, u)
    pool = wins if plan.action == "apply" else (hist or wins)
    if not pool:
        plan.blockers.append("지금 열려 있는 교외 장학 신청이 없어." if plan.action == "apply" else "교외 장학 신청 내역이 없어.")
        return
    w = _pick_window(pool, _s(a.get("window")), "교외 장학")
    # ServiceController.str* values copied from the clicked row (absent -> undefined -> left out of the JSON)
    base: dict[str, Any] = {"stuno": u["user_no"]}
    for k in ("schyy", "shtmFg", "detaShtmFg"):
        if w.get(k) is not None:
            base[k] = w.get(k)
    base.update({"scalBussFg": "U070100002", "scalAplyMthdFg": "U071200001"})
    if w.get("scalFoundtnCd") is not None:
        base["scalFoundtnCd"] = w.get("scalFoundtnCd")
    found = shine_screens.blank_row("OutcmpScalApply", "dFrmSreg101")
    found.update({"strUnivCd": auth.get("posiBreuCd"), "strSustCd": auth.get("posiDeptCd"), "strSchregFg": auth.get("hoofStFg"), "strStuno": u["user_no"]})
    for k, src in (("strDetaShtmFg", "detaShtmFg"), ("strScalFoundtnCd", "scalFoundtnCd")):
        _from_param(found, k, w, src)
    found["strType"] = "search"
    for k in ("schyy", "shtmFg", "detaShtmFg", "scalBussFg", "scalAplyMthdFg"):
        if k in base:
            found[k] = base[k]
    found["strUseYn"] = "Y"
    found = {k: v for k, v in found.items() if v is not None}
    info = sf.first_row(c.call(U + "scho/base/findScalFoundtnReg.action", {"SNU": found}, PGM_OUTSIDE))
    cnt_rows = sf.first_list(c.call(U + "scho/stdw/findOutcmpScalApplyCntWeb.action", {"SNU": dict(base)}, PGM_OUTSIDE))
    if not cnt_rows:
        plan.blockers.append("이 교외 장학은 신청할 수 있는 대상이 아니야.")
        return
    hist_q = dict(base, posiBreuCd=auth.get("posiBreuCd"), roleCd=role_cd)
    hist_q = {k: v for k, v in hist_q.items() if v is not None}
    cnt = _int(cnt_rows[0].get("cnt")) or 0
    if cnt == 0:
        save_mode, prog = "insert", DRAFT
        row = shine_screens.blank_row("OutcmpScalApply", "dFrmScho450")  # addRow(): attachNo "" + rowStatus "insert"
        state = ""
        accp = ""
    else:
        prev = sf.first_row(c.call(U + "scho/stdw/findOutcmpScalApplyHstrlListWeb.action", {"SNU": hist_q}, PGM_OUTSIDE))
        row = dict(prev)
        if _s(row.get("isPast")) == "0":
            plan.blockers.append("이 교외 장학 신청 기간이 끝나서 바꿀 수 없어.")
            return
        save_mode, prog = "update", row.get("progStFg")
        state = _s(prog)
        accp = _s(row.get("accpStFg"))
    if plan.action == "delete" and save_mode == "insert":
        plan.blockers.append("지울 수 있는 교외 장학 작성중 신청서가 없어.")
        return
    if plan.action == "cancel" and state in (APPLIED, APPLIED2) and accp != "U001600004":
        plan.blockers.append("교외 장학 신청이 이미 접수·처리 단계라 화면에서도 취소 버튼이 꺼져 있어.")
        return
    if not _set_action(plan, row, state, "교외 장학"):
        return
    name = _s(info.get("scalFoundtnNm")) or _s(w.get("aplyBussNm"))
    plan.summary = {
        "scholarship": name,
        "term": _term(w),
        "requirements": {"grades": _strip_html(info.get("sltCondRemk1"), 300), "income": _strip_html(info.get("sltCondRemk2"), 300)},
        "documents": _strip_html(info.get("submDocCtnt"), 400),
        "note": _strip_html(info.get("remk"), 300),
    }
    evnt = {"apply": "aply", "cancel": "cancel", "delete": "delete"}[plan.action]
    if plan.action == "apply":
        plan.attach_row, plan.attach_name_key, plan.attach_ctnt_key = row, "attachNm", "attachNm"
        plan.existing_attach = _s(row.get("attachNo"))
        if _s(info.get("submDocCtnt")):
            plan.warnings.append("제출 서류가 정해진 장학이야. attachments로 서류를 함께 올려 줘.")
    elif plan.action == "cancel":
        plan.summary = {"cancel": name, "term": _term(w)}
    else:
        plan.summary = {"delete": name + " 작성중 신청서", "term": _term(w)}

    def _body() -> dict[str, Any]:
        """OutcmpScalApply dFrmScho450.save()."""
        row.update(base)
        row.update({"saveMode": save_mode, "evntMode": evnt, "progStFg": prog})
        if evnt == "aply":
            row.update({"aplyDt": sf.today(), "progStFg": APPLIED})
        elif evnt == "cancel" and save_mode == "update":
            row.update({"aplyDt": "", "progStFg": DRAFT})
        return {"SNU": row}

    plan.url, plan.body = U + "scho/stdw/saveOutcmpScalApplyWeb.action", _body

    def _v(c2: Any) -> tuple[bool, str]:
        cnt2 = _int(sf.first_row(c2.call(U + "scho/stdw/findOutcmpScalApplyCntWeb.action", {"SNU": dict(base)}, PGM_OUTSIDE)).get("cnt")) or 0
        if plan.action == "delete":
            return (cnt2 == 0, "신청서가 지워진 걸 확인했어." if cnt2 == 0 else "지우기를 보냈지만 신청서가 아직 남아 있어.")
        r2 = sf.first_row(c2.call(U + "scho/stdw/findOutcmpScalApplyHstrlListWeb.action", {"SNU": hist_q}, PGM_OUTSIDE))
        st = _s(r2.get("progStFg"))
        want = APPLIED if plan.action == "apply" else DRAFT
        return (st == want, "신청 상태가 바뀐 걸 확인했어." if st == want else "보냈지만 신청 상태가 확인되지 않았어.")

    plan.verify = _v


def _verify(c: Any, finder: str, search: dict[str, Any], action: str, pgm: str) -> tuple[bool, str]:
    row = sf.first_row(c.call(finder, {"SNU": dict(search)}, pgm))
    st = _s(row.get("progStFg"))
    if action == "apply":
        ok = st in (APPLIED, APPLIED2)
        return ok, "신청 상태로 저장된 걸 확인했어." if ok else "보냈지만 신청 상태가 확인되지 않았어."
    if action == "cancel":
        ok = st not in (APPLIED, APPLIED2)
        return ok, "신청이 취소된 걸 확인했어." if ok else "취소를 보냈지만 아직 신청 상태로 보여."
    ok = not row or st == ""
    return ok, "신청서가 지워진 걸 확인했어." if ok else "지우기를 보냈지만 신청서가 아직 남아 있어."


def mysnu_scholarship_apply(
    kind: str = "",
    *,
    action: str = "apply",
    window: str = "",
    housing: str = "",
    tuition_source: str = "",
    zip_code: str = "",
    address: str = "",
    address_detail: str = "",
    monthly_income: int | str = "",
    guardian: dict[str, Any] | None = None,
    reason: str = "",
    declaration: str = "",
    attachments: Any = None,
    attach_no: str = "",
    confirmations: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Apply for, cancel or delete a mySNU scholarship application. Preview unless `execute=True`."""
    act = _s(action).lower() or "apply"
    if act not in ("apply", "cancel", "delete"):
        raise security.InputValidationError("action은 apply, cancel, delete 중 하나야.")
    k = _KIND_ALIASES.get(_s(kind).lower().replace(" ", ""), "") if _s(kind) else ""
    if _s(kind) and not k:
        raise security.InputValidationError("kind는 main, living, emergency, outside 중 하나야.")
    c = _client(client)
    u = sf.user(c, PGM_APPLY)
    role = sf.role_cd(c, PGM_APPLY)
    a = {"window": window, "housing": housing, "tuition_source": tuition_source, "zip_code": zip_code, "address": address,
         "address_detail": address_detail, "monthly_income": monthly_income, "guardian": guardian or {}, "reason": reason, "declaration": declaration}
    if k == "outside":
        plan = _Plan("outside", act)
        plan.pgm = PGM_OUTSIDE
        _plan_outside(c, u, a, role, plan)
        return run_plan(c, plan, confirmations=confirmations, attachments=attachments, attach_no=attach_no,
                        allow_arbitrary_local=allow_arbitrary_local, execute=execute, label=KIND_LABELS["outside"] + ("" if act == "apply" else f" {act}"))
    open_rows = sf.open_windows(c, FUNC, role, PGM_APPLY)
    if not k:
        kinds = {_kind_of(r) for r in open_rows if _kind_of(r)}
        if _s(window):
            w = _pick_window([r for r in open_rows if _kind_of(r)], window, "장학 신청")
            k = _kind_of(w)
        elif len(kinds) == 1:
            k = kinds.pop()
        else:
            raise security.InputValidationError("kind(main, living, emergency, outside)나 window(장학 이름)를 줘." + (" 지금 열린 것: " + ", ".join(_s(r.get("aplyBussNm")) for r in open_rows) if open_rows else ""))
    rows = [r for r in open_rows if _kind_of(r) == k]
    plan = _Plan(k, act)
    plan.pgm = SUB_PGM[k]
    if act == "apply":
        if not rows:
            plan.blockers.append(f"지금 열려 있는 {KIND_LABELS[k]} 신청이 없어.")
            return run_plan(c, plan, confirmations=confirmations, attachments=None, attach_no="", allow_arbitrary_local=False, execute=False, label=KIND_LABELS[k])
        w = _pick_window(rows, window, KIND_LABELS[k])
        _consent_gate(c, u, plan)
    else:
        w = _existing_window(c, k, role, window, rows)
        if not w:
            plan.blockers.append(f"{KIND_LABELS[k]} 신청 내역이 없어.")
            return run_plan(c, plan, confirmations=confirmations, attachments=None, attach_no="", allow_arbitrary_local=False, execute=False, label=KIND_LABELS[k])
    # The hub hands the sub-screen getArrayParam[1] = the row's aplyScreenUrl: every sub-screen request carries it.
    plan.pgm = _sub_pgm(k, w)
    {"main": _plan_main, "living": _plan_living, "emergency": _plan_emergency}[k](c, u, a, role, plan, w)
    label = KIND_LABELS[k] + {"apply": "", "cancel": " 취소", "delete": " 작성중 신청서 삭제"}[act]
    out = run_plan(c, plan, confirmations=confirmations, attachments=attachments, attach_no=attach_no,
                   allow_arbitrary_local=allow_arbitrary_local, execute=execute, label=label)
    if out.get("note") == mysnu_status_note():
        out["note"] = UNVERIFIED_NOTE
    return out


def mysnu_status_note() -> str:
    from .student_status import UNVERIFIED_NOTE as n

    return n
