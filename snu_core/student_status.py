"""
mySNU student-status applications (`snu_core.student_status`): 휴학, 복학, 자퇴, 학적부 기재사항 정정, 전과, 전공배정.

Reads (personal-read tier):
- `mysnu_status_changes`: the application windows open to the signed-in student right now (each mapped to the
  form this tool can send, or named as a screen it can't) and the student's own application history.
- `mysnu_major_programs`: the multi-major catalogue (다전공 선발정보) and the 전공배정 quota notice.

Act (full tier, preview unless `execute=True`):
- `mysnu_status_apply(form, action="apply"|"cancel", ...)` reproduces the SHINE screen's own requests:
  it runs the screen's read-only eligibility checks first, then shows exactly what would be sent.
- Pledges and consents on a form (휴학 등록금 반환 서약, 전과 연계전공·교직 자동 취소 안내, 개인정보 수집·이용 동의)
  are never answered here: the preview lists them under `needs_confirmation` and the act sends only when the
  caller passes every required id in `confirmations`.
- A resident registration number change (학적부 정정) is left to the student on the screen.
- Bank account details (자퇴 환불 계좌), phone numbers and the student number are used only inside request
  bodies; results show at most a masked phone and whether an account is on file.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from . import mysnu, security, shine_screens, sso
from . import shine_forms as sf

_s, _int, _date, _strip_html = mysnu._s, mysnu._int, mysnu._date, mysnu._strip_html

U = sf.UNI
PGM_STATUS = "S070101"
PGM_TRANSFER = "S070102"
PGM_MAJOR = "S070103"
PGM_MAJOR_CANCEL = "S070104"
PGM_RECORD_FIX = "S070105"
PGM_MULTI_INFO = "S070106"

CATEGORIES: dict[str, tuple[str, str, str]] = {
    "status": ("uniSchregModAply", PGM_STATUS, "휴학·복학·자퇴·재입학"),
    "transfer": ("uniChgsubAply", PGM_TRANSFER, "전과"),
    "major": ("uniMjAply", PGM_MAJOR, "전공·과정 신청(전공배정·다전공)"),
    "major_cancel": ("uniMjCnclAply", PGM_MAJOR_CANCEL, "전공·과정 포기"),
    "record_fix": ("uniSchregChgAply", PGM_RECORD_FIX, "학적부 기재사항 정정"),
}
_CATEGORY_ALIASES = {
    "all": "all", "": "all", "전체": "all",
    "status": "status", "학적변동": "status", "휴학": "status", "복학": "status", "자퇴": "status",
    "transfer": "transfer", "전과": "transfer",
    "major": "major", "전공": "major", "다전공": "major", "복수전공": "major", "부전공": "major", "전공배정": "major",
    "major_cancel": "major_cancel", "전공포기": "major_cancel", "다전공포기": "major_cancel",
    "record_fix": "record_fix", "학적부정정": "record_fix", "정정": "record_fix",
}

FORMS = {
    "CeastAply": "leave",
    "ReshAply": "return",
    "QuitAply": "withdraw",
    "SchregChgAply": "record_fix",
    "ChgsubAply": "transfer",
    "MjAsgnAply": "major_assign",
    "MjAsgnAplyTermAndSltRcntNotiInq": "major_assign",
}
FORM_LABELS = {
    "leave": "휴학 신청",
    "return": "복학(복귀) 신청",
    "withdraw": "자퇴 신청",
    "record_fix": "학적부 기재사항 정정",
    "transfer": "전과 신청",
    "major_assign": "전공배정 신청",
}
_FORM_ALIASES = {
    "leave": "leave", "휴학": "leave", "휴학신청": "leave",
    "return": "return", "복학": "return", "복귀": "return", "복학신청": "return",
    "withdraw": "withdraw", "자퇴": "withdraw",
    "record_fix": "record_fix", "정정": "record_fix", "학적부정정": "record_fix",
    "transfer": "transfer", "전과": "transfer",
    "major_assign": "major_assign", "전공배정": "major_assign",
}
# Screen program codes (aplyScreenUrl) used when the open-window row doesn't give one.
_SCREEN_PGM = {"leave": "U031009", "return": "U031014", "withdraw": "U031026", "record_fix": "U030308", "transfer": PGM_TRANSFER, "major_assign": "U031304"}
_FORM_CATEGORY = {"leave": "status", "return": "status", "withdraw": "status", "record_fix": "record_fix", "transfer": "transfer", "major_assign": "major"}

APPLIED = "U001600004"
CANCELLED = "U001600005"
IN_PROGRESS = "U001600003"

LEAVE_KINDS = {
    "U030300004": "가사(일반)휴학",
    "U030300005": "질병휴학",
    "U030300014": "군휴학",
    "U030300045": "창업휴학",
    "U030300046": "육아휴학",
    "U030300047": "임신·출산휴학",
}
_LEAVE_ALIASES = {
    "general": "U030300004", "personal": "U030300004", "가사": "U030300004", "일반": "U030300004", "일반휴학": "U030300004",
    "illness": "U030300005", "sick": "U030300005", "질병": "U030300005",
    "military": "U030300014", "army": "U030300014", "군": "U030300014", "군입대": "U030300014",
    "startup": "U030300045", "창업": "U030300045",
    "childcare": "U030300046", "육아": "U030300046",
    "pregnancy": "U030300047", "임신": "U030300047", "출산": "U030300047", "임신출산": "U030300047",
}
_LEAVE_REASONS = {
    "U030300004": ("U030400001", "U030400004", "U030400026", "U030400027"),
    "U030300005": ("U030400005", "U030400006", "U030400007"),
    "U030300014": ("U030400028",),
    "U030300046": ("U030400016",),
    "U030300047": ("U030400014", "U030400015"),
}
_LEAVE_ATTACH_FREE = {"U030300004"}
_LEAVE_NO_COUNT_CHECK = {"U030300008", "U030300014", "U030300009"}
_LEAVE_BEFORE_END = {"U030300005", "U030300014", "U030300045", "U030300047", "U030300046"}

TUITION_REFUND_PLEDGES = [
    ("tuition_refund_pledge_1", "등록금 반환 신청자는 휴학 신청 후 휴학 취소가 되지 않음을 확인합니다."),
    ("tuition_refund_pledge_2", "등록금 반환 시 복학 학기로 이월되는 등록금이 없음을 확인합니다."),
    ("tuition_refund_pledge_3", "등록금 반환 시 장학금 수혜자는 장학금을 우선 반납함을 확인합니다."),
    ("tuition_refund_pledge_4", "등록금 반환 시 한국장학재단 학자금 대출자는 대출 잔액을 우선 상환함을 확인합니다."),
    ("tuition_refund_pledge_5", "휴학일에 따라 등록금의 일부만 반환될 수 있음을 확인합니다."),
]
TUITION_REFUND_FINAL = ("tuition_refund_final", "‘등록금 반환 신청’ 여부는 선택 후 변경이 불가능합니다. 이에 동의합니다.")
TRANSFER_NOTICE = (
    "transfer_cancels_linked_programs",
    "전과 후 이수 중인 연계전공(참여학과 여부) 및 교직(교직과정 설치 여부)이 자동으로 취소됨을 확인합니다.",
)

_TERM_NAMES = {"U000200001": "1학기", "U000200002": "2학기", "U000200003": "여름학기", "U000200004": "겨울학기"}
UNVERIFIED_NOTE = (
    "이 신청서는 SHINE 화면의 요청을 그대로 재현했지만 실제로 보내 본 적은 아직 없어. "
    "보낸 뒤 결과 확인이 실패하면 마이스누 화면에서 꼭 다시 확인해 줘."
)
REQUEST_UNVERIFIED_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."
REQUEST_VERIFIED_NOTE = "이 요청은 실제로 보내서 학교가 받아 준 것을 확인한 모양 그대로야."


def _client(client: Any = None) -> Any:
    return sf.client(client)


def _term_label(year: Any, shtm: Any) -> str:
    y = _s(year)
    t = _TERM_NAMES.get(_s(shtm), _s(shtm))
    return f"{y}년 {t}".strip() if y else t


def _term_code(v: Any) -> str:
    s = _s(v).lower().replace("학기", "")
    if s in ("1", "spring", "봄", "u000200001"):
        return "U000200001"
    if s in ("2", "fall", "가을", "u000200002"):
        return "U000200002"
    raise security.InputValidationError("복학 예정 학기는 1 또는 2로 줘.")


def _ymd(v: Any, what: str) -> str:
    s = re.sub(r"[^0-9]", "", _s(v))
    if not re.fullmatch(r"(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])", s):
        raise security.InputValidationError(f"{what}는 YYYY-MM-DD 날짜로 줘.")
    return s


def _form_of(row: dict[str, Any]) -> str:
    stem = re.sub(r"\.html?$", "", _s(row.get("pgmSrcNm")))
    return FORMS.get(stem, "")


def _sys_fg(u: dict[str, str]) -> str:
    if u.get("posi_dept") == "981C":
        return "U000100003"
    if u.get("posi_dept") == "981":
        return "U000100002"
    return "U000100001"


def _flag(data: dict[str, Any], key: str) -> str:
    return _s(sf.first_row(data).get(key))


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def _window_public(cat: str, r: dict[str, Any]) -> dict[str, Any]:
    title, fr, to = sf.split_period(_s(r.get("aplyCtnt")) or _s(r.get("aplyBussNm")))
    form = _form_of(r)
    out: dict[str, Any] = {
        "category": cat,
        "kind": _s(r.get("aplyBussNm")) or _s(r.get("aplyFgNm")) or _s(r.get("pgmNm")),
        "title": title,
        "from": fr,
        "to": to,
        "notice": _strip_html(r.get("notiCtnt"), 600),
        "new": _s(r.get("newFg")) == "Y",
    }
    if form:
        out["form"] = form
        out["apply_with"] = f"\ue000mysnu_status_apply form={form}\ue001"
    else:
        out["form"] = ""
        out["unsupported"] = (
            f"'{_s(r.get('pgmNm')) or out['kind']}' 화면은 아직 이 도구로 보낼 수 없어. 마이스누 학사정보의 해당 신청 화면에서 직접 해 줘."
        )
    for k in ("strUnivsKorNm", "strDepartmentKorNm", "strMajorKorNm"):
        if _s(r.get(k)):
            out.setdefault("target", " ".join(_s(r.get(x)) for x in ("strUnivsKorNm", "strDepartmentKorNm", "strMajorKorNm") if _s(r.get(x))))
            break
    return out


def _history_public(cat: str, r: dict[str, Any]) -> dict[str, Any]:
    form = _form_of(r)
    status = _s(r.get("progStFgNm"))
    cancelled = _s(r.get("cnclYn")) == "Y" or "취소" in status
    out = {
        "category": cat,
        "kind": _s(r.get("aplyFgNm")) or _s(r.get("pgmNm")),
        "content": _strip_html(r.get("aplyCtnt"), 200),
        "applied": _date(r.get("aplyDt")),
        "term": _term_label(r.get("schyy"), r.get("shtmFg")),
        "status": status,
        "cancelled": cancelled,
        "form": form,
    }
    if form and not cancelled and "신청" in status and "완료" not in status:
        out["cancel_with"] = f"\ue000mysnu_status_apply form={form} action=cancel\ue001"
    return out


def _categories(category: str) -> list[str]:
    key = _CATEGORY_ALIASES.get(_s(category).lower().replace(" ", ""), "")
    if not key:
        raise security.InputValidationError(f"category는 all, {', '.join(CATEGORIES)} 중 하나야.")
    return list(CATEGORIES) if key == "all" else [key]


def mysnu_status_changes(*, category: str = "all", client: Any = None) -> dict[str, Any]:
    """Open student-status application windows (with the form to use) and the student's own history."""
    c = _client(client)
    cats = _categories(category)
    role = sf.role_cd(c, PGM_STATUS)
    windows: list[dict[str, Any]] = []
    hist: list[dict[str, Any]] = []
    errors: list[str] = []
    for cat in cats:
        func, pgm, label = CATEGORIES[cat]
        try:
            windows += [_window_public(cat, r) for r in sf.open_windows(c, func, role, pgm)]
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:  # noqa: BLE001 - one list failing shouldn't hide the others
            errors.append(f"{label} 신청 가능 목록: {str(e)[:120]}")
        try:
            hist += [_history_public(cat, r) for r in sf.history(c, func, role, pgm)]
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:  # noqa: BLE001
            errors.append(f"{label} 신청 내역: {str(e)[:120]}")
    hist.sort(key=lambda h: h["applied"], reverse=True)
    out: dict[str, Any] = {
        "ok": True,
        "categories": [CATEGORIES[c_][2] for c_ in cats],
        "open_windows": windows,
        "history": hist,
        "forms": FORM_LABELS,
        "note": (
            "신청은 \ue000mysnu_status_apply\ue001로 해. 기본은 미리 보기고, 서약·동의 항목은 학생이 확인한 id를 confirmations로 넘겨야 보내."
        ),
    }
    if not windows:
        out["message"] = "지금 열려 있는 신청이 없어."
    if errors:
        out["errors"] = errors
    return out


_MULTI_KINDS = {"major": "U030700001", "double": "U030700003", "minor": "U030700002"}
_MULTI_ALIASES = {"all": "", "": "", "전체": "", "주전공": "major", "major": "major", "복수전공": "double", "double": "double", "부전공": "minor", "minor": "minor"}


def mysnu_major_programs(*, kind: str = "all", query: str = "", limit: int = 50, client: Any = None) -> dict[str, Any]:
    """다전공 선발정보 (programs open to multi-major) and the current 전공배정 quota notice."""
    c = _client(client)
    k = _MULTI_ALIASES.get(_s(kind).lower(), None)
    if k is None:
        raise security.InputValidationError("kind는 all, major, double, minor 중 하나야.")
    mj = ",".join(_MULTI_KINDS.values()) if not k else _MULTI_KINDS[k]
    data = c.call("/uni//uni/sreg/muma/findMultiMjInfo.action", {"SNU": {"strCorsCd": "C013300001", "strMultiMjCd": mj}}, PGM_MULTI_INFO)
    q = _s(query).replace(" ", "")
    programs = []
    for r in sf.first_list(data):
        p = {
            "type": _s(r.get("mjFgKorNm")),
            "college": _s(r.get("univsKorNm")),
            "department": _s(r.get("departmentKorNm")),
            "major": _s(r.get("majorKorNm")),
            "intro": _strip_html(r.get("majorKorIntr"), 300),
        }
        if q and q not in (p["college"] + p["department"] + p["major"] + p["type"]).replace(" ", ""):
            continue
        programs.append(p)
    lim = max(1, min(int(limit or 50), 300))
    out: dict[str, Any] = {"ok": True, "count": len(programs), "programs": programs[:lim]}
    if len(programs) > lim:
        out["truncated"] = True
    try:
        t = sf.default_term(c, "F0071", PGM_MAJOR, strFg=True)
        body = {
            "strSchyy": _s(t.get("strSchyy") or t.get("schyy")), "strShtmFg": _s(t.get("strShtmFg") or t.get("shtmFg")),
            "strDetaBussCd": "F0071", "strCorsFg": "C013300001", "strCheckInwon": "Y", "strMjFg": "U030700001",
        }
        rows = sf.first_list(c.call(U + "sreg/mamj/findMjAsgnAplyTermAndSltRcntNotiInq.action", {"SNU": body}, PGM_MAJOR))
        quota = [
            {
                "college": _s(r.get("univsNm")), "department": _s(r.get("departmentNm")), "major": _s(r.get("majorNm")),
                "quota": _int(r.get("sltCapaCnt")), "in_quota": _int(r.get("capaInCapaCnt")), "extra_quota": _int(r.get("supnmrCapaCnt")),
            }
            for r in rows
        ]
        if quota:
            out["major_assign_quota"] = quota
            out["major_assign_term"] = _term_label(body["strSchyy"], body["strShtmFg"])
    except sso.SESSION_ERRORS:
        raise
    except Exception as e:  # noqa: BLE001
        out["major_assign_quota_error"] = str(e)[:120]
    out["note"] = (
        "다전공(복수전공·부전공) 지원서는 학과마다 다른 화면이라 신청 가능 목록(\ue000mysnu_status_changes category=major\ue001)에 뜬 경우에만 보낼 수 있어. "
        "전공배정은 \ue000mysnu_status_apply form=major_assign\ue001으로 보내."
    )
    return out


# ---------------------------------------------------------------------------
# Act plumbing
# ---------------------------------------------------------------------------


class _Plan:
    def __init__(self, form: str, action: str) -> None:
        self.form = form
        self.action = action
        self.summary: dict[str, Any] = {}
        self.blockers: list[str] = []
        self.missing: list[str] = []
        self.warnings: list[str] = []
        self.confirm: list[dict[str, Any]] = []
        self.consent: dict[str, Any] | None = None
        self.consent_pgm = ""
        self.attach_required = False
        self.attach_row: dict[str, Any] | None = None
        self.attach_keys: tuple[str, ...] = ("attachNo",)
        self.attach_name_key = ""
        # Status screens set this key from findFileCtnt's fileCtnt after the file popup closes.
        self.attach_ctnt_key = ""
        # True only for an act whose exact request has been sent live and seen to work.
        self.request_verified = False
        self.existing_attach = ""
        self.url = ""
        self.body: Any = None
        self.verify: Any = None
        self.pgm = ""


def _phone(c: Any, u: dict[str, str], pgm: str, given: str, *, muma: bool = False) -> str:
    if _s(given):
        if not sf.valid_phone(given):
            raise security.InputValidationError("phone은 010-1234-5678 같은 전화번호로 줘.")
        return _s(given)
    if muma:
        data = c.call(U + "sreg/muma/findMyPhoneno.action", {"SNU": {"strStuno": u["user_id"] or u["user_no"]}}, pgm)
    else:
        data = c.call(U + "sreg/mast/findSchregBase.action", {"SNU": {"strStuno": u["user_no"]}}, pgm)
    return _s(sf.first_row(data, "DET_HURT200").get("handTelno"))


def _library_warning(c: Any, pgm: str, plan: _Plan) -> None:
    try:
        r = sf.first_row(c.call(U + "sreg/mast/findLibrryConnApi.action", {}, pgm), "BOOK_LOAD")
        if _s(r.get("bookLoanYn")) == "Y":
            plan.warnings.append("도서관에서 빌린 책이 있어. 반납해 달라는 안내가 나와(신청은 막지 않아).")
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        pass


def _find_window(c: Any, form: str, role: str, target: str = "") -> list[dict[str, Any]]:
    cat = _FORM_CATEGORY[form]
    func, pgm, _ = CATEGORIES[cat]
    return [r for r in sf.open_windows(c, func, role, pgm) if _form_of(r) == form]


def _find_history(c: Any, form: str, role: str) -> list[dict[str, Any]]:
    cat = _FORM_CATEGORY[form]
    func, pgm, _ = CATEGORIES[cat]
    out = []
    for r in sf.history(c, func, role, pgm):
        if _form_of(r) != form:
            continue
        status = _s(r.get("progStFgNm"))
        if _s(r.get("cnclYn")) == "Y" or "취소" in status:
            continue
        out.append(r)
    out.sort(key=lambda r: _s(r.get("aplyDt")), reverse=True)
    return out


def _confirm_items(items: list[tuple[str, str]]) -> list[dict[str, Any]]:
    return [{"id": i, "text": t, "required": True} for i, t in items]


# ---------------------------------------------------------------------------
# 휴학 (CeastAply)
# ---------------------------------------------------------------------------


def _rest_count(s_year: str, s_shtm: str, t_year: str, t_shtm: str, four: bool) -> int:
    if (s_year + s_shtm) >= (t_year + t_shtm):
        return -1
    sd, td = int(s_shtm[9:10] or 0), int(t_shtm[9:10] or 0)
    k = 4 if four else 2
    if s_year == t_year:
        return td - sd
    return (int(t_year) - int(s_year)) * k + (td - sd)


def _plan_leave(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    pgm = plan.pgm
    sys_fg = _sys_fg(u)
    term = sf.default_term(c, "F0001", pgm, strBdegrSystemFg=sys_fg)
    schyy, shtm, deta = _s(term.get("schyy")), _s(term.get("shtmFg")), _s(term.get("detaShtmFg"))
    base = {"strStuno": u["user_no"], "strSchyy": schyy, "strShtmFg": shtm}
    if _flag(c.call(U + "sreg/modi/findCeastQuitAplyInfoChk.action", {"SNU": {"strStuno": u["user_no"]}}, pgm), "ceastQuitChk") == "N":
        plan.blockers.append("복적·재입학한 학기 시작일 전까지는 휴학을 신청할 수 없어.")
    mx = sf.first_row(c.call(U + "sreg/modi/findCeastAplyMaxShtmFg.action", {"SNU": {"strBdegrSystemFg": sys_fg}}, pgm))
    max_shtm = _s(mx.get("cmmnCd"))
    four = max_shtm == "U000200004"

    if plan.action == "cancel":
        hist = _find_history(c, "leave", role)
        if not hist:
            plan.blockers.append("취소할 휴학 신청이 없어.")
            return
        h = hist[0]
        body = dict(base, strSchyy=_s(h.get("schyy")) or schyy, strShtmFg=_s(h.get("shtmFg")) or shtm, strMaxShtmFg=max_shtm,
                    strSchregModFg=_s(h.get("schregModFg")), strSchregModSeq=_s(h.get("schregModSeq")), strAddYn="N")
        rows = mysnu._rows(c.call(U + "sreg/modi/findCeastAply.action", {"SNU": body}, pgm), "DET_SREG404")
        row = dict(rows[-1]) if rows else {}
        if _s(row.get("accpStFg")) != APPLIED:
            plan.blockers.append("이 휴학 신청은 이미 처리 단계로 넘어가서 여기서 취소할 수 없어. 학과 사무실에 문의해 줘.")
            return
        reason = _s(a.get("cancel_reason"))
        if not reason:
            plan.missing.append("cancel_reason: 취소 사유(글)")
        codes = sf.codes(c, "U0010", pgm)["U0010"]
        rc = sf.pick_code(codes, a.get("cancel_reason_type"), what="취소 사유 구분") if _s(a.get("cancel_reason_type")) else (codes[0]["code"] if codes else "U001000001")
        if _s(row.get("tuitRetAplyYn")) == "Y":
            plan.warnings.append("이 휴학은 등록금 반환을 신청한 건이라, 서약대로라면 휴학 취소가 안 될 수 있어(학교가 거절할 수 있어).")
        phone = _phone(c, u, pgm, a.get("phone", ""))
        # The screen edits the bound server row with setValue, which marks it rowStatus "update".
        row.update({"cnclAplyDt": sf.today(), "schregModCnclAplyResnFg": rc, "cnclResn": reason, "accpStFg": CANCELLED, "cnclYn": "Y",
                    "handTelno": phone, "detaBussCd": "B0010", "tuitRetAplyYn": _s(row.get("tuitRetAplyYn")) or "N", "rowStatus": "update"})
        plan.summary = {"cancel": LEAVE_KINDS.get(_s(row.get("schregModFg")), _s(row.get("schregModFgNm")) or "휴학"),
                        "term": _term_label(row.get("schyy"), row.get("shtmFg")), "cancel_reason": reason, "phone": sf.mask_phone(phone)}
        plan.url = U + "sreg/modi/saveCeastAply.action"
        plan.body = {"MSV_SREG404": row}
        seq = _s(row.get("schregModSeq"))
        plan.verify = lambda c2: _verify_history_gone(c2, "leave", role, seq)
        return

    if _flag(c.call(U + "sreg/modi/findCeastAplyChk.action", {"SNU": dict(base, strDetaShtmFg=deta)}, pgm), "isAplyPsb") != "true":
        plan.blockers.append("이미 진행 중인 학적변동 신청이 있어서 휴학을 새로 신청할 수 없어.")
    rows = mysnu._rows(
        c.call(U + "sreg/modi/findCeastAply.action", {"SNU": dict(base, strMaxShtmFg=max_shtm, strSchregModFg="", strSchregModSeq="", strAddYn="Y")}, pgm),
        "DET_SREG404",
    )
    row = dict(rows[-1]) if rows else {}
    period = sf.schedule(c, pgm, strDetaBussCd="A0020", strSchaffScheFg="U000500003", strSchyy=schyy, strShtmFg=shtm, strBdegrSystemFg=sys_fg)
    if not period["open"]:
        plan.blockers.append(f"휴학 신청기간이 아니야{(' (기간: ' + period['from'] + ' ~ ' + period['to'] + ')') if period['from'] else ''}.")
    today = sf.today()
    enro = _s(row.get("enroRegFg"))
    registered = enro == "C017200003"
    phase = "before_q1"
    marks = {}
    for code in ("A0002", "A0003", "A0005"):
        try:
            marks[code] = sf.schedule(c, pgm, strDetaBussCd=code, strSchaffScheFg="U000500003", strSchyy=schyy, strShtmFg=shtm, strDetaShtmFg=deta, strBdegrSystemFg=sys_fg).get("to_raw", "")
        except sso.SESSION_ERRORS:
            raise
        except Exception:
            marks[code] = ""
    if marks.get("A0005") and today > marks["A0005"]:
        phase = "after_end"
        if period["open"]:
            plan.blockers.append("종강일이 지나서 휴학을 신청할 수 없어.")
    elif marks.get("A0003") and today > marks["A0003"]:
        phase = "after_q2"
    elif marks.get("A0002") and today > marks["A0002"]:
        phase = "after_q1"
    if phase in ("after_q1", "after_q2") and not registered and period["open"]:
        plan.blockers.append("수업일수 1/4이 지나서, 등록하지 않은 상태로는 휴학을 신청할 수 없어.")
    if _flag(c.call(U + "sreg/modi/findCeastReshDupChk.action", {"SNU": base}, pgm), "isAplyPsb") in ("false", ""):
        plan.blockers.append("같은 학년도·학기에 처리 중인 휴학·복학 신청이 있어서 신청할 수 없어.")
    for chk, key, msg in (
        ("findCeastAplyChk3", "isAplyPsb3", "졸업 신청 정보가 있어서 휴학을 신청할 수 없어."),
        ("findCeastAplyChk4", "isAplyPsb4", "신입생은 개강일 이후부터 휴학을 신청할 수 있어."),
        ("findCeastAplyChk5", "isAplyPsb5", "등록금을 나눠 내는 중이면 다 낸 뒤에 휴학을 신청할 수 있어."),
    ):
        if _flag(c.call(U + f"sreg/modi/{chk}.action", {"SNU": base}, pgm), key) in ("false", ""):
            plan.blockers.append(msg)

    if plan.blockers:
        # The screen stops at the first failed gate; later checks would only add noise.
        plan.summary = {"term": _term_label(schyy, shtm), "period": f"{period['from']} ~ {period['to']}" if period["from"] else ""}
        return

    # tuition refund radio
    y1 = _flag(c.call(U + "sreg/modi/findTuitRetAplyYnChk1.action", {"SNU": base}, pgm), "enroYn")
    y2 = _flag(c.call(U + "sreg/modi/findTuitRetAplyYnChk2.action", {"SNU": {"strBdegrSystemFg": sys_fg, "strSchyy": schyy, "strShtmFg": shtm, "strDetaShtmFg": deta, "strSchregModAplyDt": today}}, pgm), "enroYn2")
    y3 = _flag(c.call(U + "sreg/modi/findTuitRetAplyYnChk3.action", {"SNU": base}, pgm), "enroYn3")
    y4 = sf.first_list(c.call(U + "sreg/modi/findTuitRetAplyYnChk4.action", {"SNU": {"strStuno": u["user_no"]}}, pgm))
    refund_choice = "N"
    refund_open = y1 == "Y" and y2 == "Y"
    locked = ""
    if y3 == "Y":
        refund_choice, locked = "Y", "이번 학기에 이미 등록금 반환을 신청해서 '반환 신청'으로 고정돼."
    if not y4:
        refund_choice, locked = "N", "등록금 반환 대상이 아니라 '반환 미신청'으로 보내져."
    if not refund_open and not locked:
        locked = "등록금 반환 신청 조건(등록·반환 기한)이 아니라 '반환 미신청'으로 보내져."
        refund_choice = "N"
    if not locked:
        want = _s(a.get("tuition_refund")).lower()
        if want in ("refund", "y", "yes", "반환", "반환신청"):
            refund_choice = "Y"
            plan.confirm += _confirm_items(TUITION_REFUND_PLEDGES + [TUITION_REFUND_FINAL])
        elif want in ("carry_over", "carry", "n", "no", "이월", "미신청"):
            refund_choice = "N"
            plan.confirm += _confirm_items([TUITION_REFUND_FINAL])
        else:
            plan.missing.append("tuition_refund: refund(납부한 등록금 일부 반환) 또는 carry_over(전액 다음 학기로 이월) 중 학생이 고른 것")

    # leave kind
    codes = sf.codes(c, "U0303|U0304|C0102|U0010", pgm)
    kinds = [r for r in codes["U0303"] if r["def1"] == "U032600002" and r["code"] not in ("U030300008", "U030300009")] or [
        {"code": k, "name": v, "up": "", "use": "Y", "def1": "", "def2": ""} for k, v in LEAVE_KINDS.items()
    ]
    kind = sf.pick_code(kinds, a.get("leave_type"), what="휴학 종류", aliases=_LEAVE_ALIASES) if _s(a.get("leave_type")) else ""
    if not kind:
        plan.missing.append("leave_type: " + ", ".join(r["name"] for r in kinds))
        plan.summary = {"term": _term_label(schyy, shtm), "tuition_refund": "반환 신청" if refund_choice == "Y" else "반환 미신청(이월)"}
        return
    kind_name = sf.code_name(kinds, kind) or LEAVE_KINDS.get(kind, kind)
    if kind == "U030300004" and phase == "after_q2":
        plan.blockers.append("수업일수 2/4이 지나서 가사(일반)휴학은 신청할 수 없어.")
    same_term = schyy == _s(row.get("bfShregModSchyy")) and shtm == _s(row.get("bfShregModShtmFg"))
    if _s(row.get("bfSchregModFg")) == kind and same_term:
        plan.blockers.append(f"지금 {kind_name} 중이라 같은 휴학을 또 신청할 수 없어.")
    if kind == "U030300047" and u.get("gen_fg") == "C010600001":
        plan.blockers.append("남학생은 자녀 돌봄을 위해 육아휴학을 신청할 수 있어(임신·출산휴학은 불가).")
    if kind in _LEAVE_BEFORE_END and marks.get("A0005") and today > marks["A0005"]:
        plan.blockers.append("종강일 전에만 신청할 수 있는 휴학이야.")

    child_nm = _s(a.get("child_name"))
    child_bd = re.sub(r"[^0-9]", "", _s(a.get("child_birth")))
    milsv = "U033400001"
    chk_row = dict(row)
    chk_row.update({"strMaxShtmFg": max_shtm, "strDeptCd": u.get("posi_dept", ""), "strStuNo": u["user_no"], "strSchregModFg": kind, "schregModFg": kind})
    if kind == "U030300046":
        if not child_nm or not child_bd:
            plan.missing.append("child_name, child_birth: 자녀 이름과 생년월일")
        chk_row.update({"strChildNm": child_nm, "strChildBirthDt": child_bd})
    if kind == "U030300014":
        chk_row["strMilsvKndFg"] = milsv
    info_data = c.call(U + "sreg/modi/findSchregModFgChk.action", {"SNU": chk_row}, pgm)
    info = mysnu._first(info_data, "CEAST_INFO")
    if not info:
        plan.blockers.append("학적변동 기준 정보가 등록돼 있지 않아서 신청할 수 없어. 소속 학과에 문의해 줘.")
        return
    base_cnt = _int(info.get("schregModBaseShtmCnt"))
    posb_cnt = _int(info.get("schregModPosbCnt"))
    if kind not in _LEAVE_NO_COUNT_CHECK and posb_cnt is not None and posb_cnt <= 0:
        plan.blockers.append(f"남은 휴학 가능 학기가 없어({posb_cnt}학기까지만 가능).")
    ret_year, ret_shtm = _s(info.get("ceastToSchyy")), _s(info.get("ceastToShtmFg"))

    enst = dcmi = ""
    if kind == "U030300014":
        if not _s(a.get("enlist_date")):
            plan.missing.append("enlist_date: 입대일자")
        else:
            enst = _ymd(a.get("enlist_date"), "enlist_date")
        if not _s(a.get("discharge_date")):
            plan.missing.append("discharge_date: 제대(예정)일자")
        else:
            dcmi = _ymd(a.get("discharge_date"), "discharge_date")
        if enst and dcmi and enst > dcmi:
            plan.blockers.append("제대일자가 입대일자보다 빠를 수 없어.")
        if dcmi and _s(row.get("cuSchregModFg")) != "U030300014":
            m, y = int(dcmi[4:6]), int(dcmi[:4])
            ret_year, ret_shtm = (str(y + 1), "U000200001") if m >= 9 else ((str(y), "U000200001") if m <= 2 else (str(y), "U000200002"))
    if _s(a.get("return_year")) or _s(a.get("return_term")):
        ret_year = _s(a.get("return_year")) or ret_year
        ret_shtm = _term_code(a.get("return_term")) if _s(a.get("return_term")) else ret_shtm
        if not re.fullmatch(r"20\d{2}", ret_year):
            raise security.InputValidationError("return_year는 2027 같은 학년도야.")
    rest = _rest_count(schyy, shtm, ret_year, ret_shtm, four) if ret_year and ret_shtm else -1
    if not ret_year or not ret_shtm:
        plan.missing.append("return_year, return_term: 복학 예정 학년도·학기")
    elif rest <= 0:
        plan.blockers.append("복학 예정 학기는 지금 학기보다 뒤여야 해.")
    elif base_cnt is not None and kind not in _LEAVE_NO_COUNT_CHECK and rest > base_cnt:
        plan.blockers.append(f"한 번에 휴학할 수 있는 학기는 {base_cnt}학기까지야. 복학 예정 학기를 앞당겨 줘(기본: {_term_label(info.get('ceastToSchyy'), info.get('ceastToShtmFg'))}).")
    if kind == "U030300004" and rest > 0:
        cnt = mysnu._first(c.call(U + "sreg/modi/findCeastCntChk.action", {"SNU": {"strSchyy": schyy, "strStuno": u["user_no"]}}, pgm), "ceastCntInfo")
        used, lim = _int(cnt.get("ceastCnt")), _int(cnt.get("baseCnt"))
        if used is not None and lim is not None and rest + used > lim:
            plan.blockers.append(f"휴학 연한을 넘는 학기가 들어 있어(지금까지 {used}학기, 한도 {lim}학기). 학과 담당자에게 문의해 줘.")

    reason_code = ""
    allowed = _LEAVE_REASONS.get(kind)
    reasons = [r for r in codes["U0304"] if (r["code"] in allowed if allowed else r["up"] in ("U030300004", "U030300005", "U030300006", "U030300007", "U030300008"))]
    if kind != "U030300045":
        if _s(a.get("reason")):
            reason_code = sf.pick_code(reasons, a.get("reason"), what="휴학 사유")
        elif len(reasons) == 1:
            reason_code = reasons[0]["code"]
        else:
            plan.missing.append("reason: " + ", ".join(r["name"] for r in reasons))
    detail = _s(a.get("reason_detail"))
    if len(detail.encode("utf-8")) > 4000:
        raise security.InputValidationError("reason_detail이 너무 길어.")
    country = ""
    if reason_code == "U030400004" and _s(a.get("study_country")):
        country = sf.pick_code(codes["C0102"], a.get("study_country"), what="연수 국가")

    plan.attach_required = kind not in _LEAVE_ATTACH_FREE or _s(row.get("cuSchregModFg")) == "U030300014"
    plan.existing_attach = _s(row.get("attachNo"))
    for chk, key, msg, bad in (
        ("findCeastAplyChk2", "isAplyPsb2", "같은 종류의 휴학 신청이 이미 있어.", ("false", "")),
        ("findCeastAplyChk7", "isAplyPsb7", "일부 또는 같은 학기에 같은 학적변동 신청이 있어.", ("Y",)),
        ("findCeastAplyChk8", "isAplyPsb8", "일부 또는 같은 학기에 같은 학적변동이 이미 승인돼 있어.", ("Y",)),
    ):
        if _flag(c.call(U + f"sreg/modi/{chk}.action", {"SNU": dict(base, strSchregModFg=kind)}, pgm), key) in bad:
            plan.blockers.append(msg)
    phone = _phone(c, u, pgm, a.get("phone", ""))
    if not phone:
        plan.missing.append("phone: 연락받을 휴대폰 번호(학적에 등록된 번호가 없어)")
    _library_warning(c, pgm, plan)

    # CeastAply.js never adds a row: it binds the findCeastAply row and sets values on it (setValue on a bound
    # server row marks it rowStatus "update"). Only keys the screen's setValue calls and bound inputs write go
    # in; values it shows with jQuery .val() alone (detaShtmFg, basic 휴학 counts) never reach the row.
    row.update(
        {
            "schregModAplyDt": today, "schyy": schyy, "shtmFg": shtm, "regFg": enro,
            "schregModFg": kind, "strSchregModFg": kind,
            "strMaxShtmFg": max_shtm, "strDeptCd": u.get("posi_dept", ""), "strStuNo": u["user_no"],
            "ceastToSchyy": ret_year, "ceastToShtmFg": ret_shtm,
            "accpStFg": APPLIED, "detaBussCd": "B0010", "handTelno": phone, "tuitRetAplyYn": refund_choice,
            "rowStatus": "update",
        }
    )
    if kind != "U030300045":  # 창업휴학: the reason select and text are disabled on the screen
        row.update({"schregModResnFg": reason_code, "strSchregModResnFg": reason_code, "schregModResn": detail})
    if country:
        row["stdtrCounFg"] = country
    if kind == "U030300014":
        row.update({"enstDt": enst, "dcmiDt": dcmi, "milsvKndFg": milsv, "strMilsvKndFg": milsv, "orginlCfmFg": "C015900003"})
    else:
        row["strMilsvKndFg"] = ""
    if kind == "U030300046":
        row.update({"childNm": child_nm, "childBirthDt": child_bd, "strChildNm": child_nm, "strChildBirthDt": child_bd})
        if posb_cnt is not None and base_cnt is not None and 0 < posb_cnt and posb_cnt >= base_cnt:  # the child-birth handler's setValue
            row["schregModPosbCnt"] = _s(info.get("schregModPosbCnt"))
    plan.attach_row = row
    plan.attach_ctnt_key = "attachNoNm"
    plan.summary = {
        "leave_type": kind_name,
        "term": _term_label(schyy, shtm),
        "return_term": _term_label(ret_year, ret_shtm),
        "semesters": rest if rest > 0 else None,
        "reason": sf.code_name(codes["U0304"], reason_code),
        "reason_detail": detail,
        "tuition_refund": "반환 신청(납부한 등록금 일부 반환)" if refund_choice == "Y" else "반환 미신청(전액 다음 학기 이월)",
        "phone": sf.mask_phone(phone),
        "registered": registered,
        "period": f"{period['from']} ~ {period['to']}" if period["from"] else "",
    }
    if locked:
        plan.summary["tuition_refund_note"] = locked
    if kind == "U030300014":
        plan.summary.update({"enlist_date": _date(enst), "discharge_date": _date(dcmi)})
    plan.url = U + "sreg/modi/saveCeastAply.action"
    plan.body = {"MSV_SREG404": row}
    plan.verify = lambda c2: _verify_history_new(c2, "leave", role)


# ---------------------------------------------------------------------------
# 복학 (ReshAply)
# ---------------------------------------------------------------------------


def _return_kind(cur: str, enro: str) -> str:
    if cur == "U030300014":
        return "U030300018" if enro == "C017200003" else "U030300016"
    return "U030300017" if enro == "C017200003" else "U030300015"


_RETURN_NAMES = {"U030300015": "일반복학", "U030300016": "군복학", "U030300017": "일반복귀", "U030300018": "군복귀"}


def _window_term(wins: list[dict[str, Any]]) -> tuple[str, str]:
    """'2027학년도 1학기 복학 신청' in an open-window row -> ("2027", "U000200001")."""
    for w in wins:
        m = re.search(r"(20\d{2})\s*학년도\s*([12])\s*학기", _s(w.get("aplyCtnt")) + " " + _s(w.get("aplyBussNm")))
        if m:
            return m.group(1), "U00020000" + m.group(2)
    return "", ""


# Keys the live-accepted 복학 request (2026-12) carried beyond ReshAply's dFrmSreg404 form: the screen writes
# them with setValue when a reason or file is picked. Kept so the request stays exactly the one sent live.
_RETURN_LIVE_EXTRAS = {"attachNo": "", "strSchregModResnFg": ""}


def _with_edits(row: dict[str, Any], orig: dict[str, Any] | None) -> dict[str, Any]:
    """A bound server row as the screen sends it: setValue marks it rowStatus "update" once a value changed."""
    if orig is not None and "rowStatus" not in row and any(row.get(k) != orig.get(k) for k in set(row) | set(orig)):
        return dict(row, rowStatus="update")
    return row


def _plan_return(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    pgm = plan.pgm
    sys_fg = _sys_fg(u)
    term = sf.default_term(c, "F0097", pgm, strBdegrSystemFg=sys_fg)
    schyy, shtm = _s(term.get("schyy")), _s(term.get("shtmFg"))
    wy, ws = _window_term(a.get("_windows") or [])
    if wy and (wy, ws) != (schyy, shtm):
        # The school's default term can lag behind a newly opened window: follow the open window's term.
        if sf.schedule(c, pgm, strDetaBussCd="A0021", strSchaffScheFg="U000500003", strSchyy=wy, strShtmFg=ws, strBdegrSystemFg=sys_fg)["open"]:
            schyy, shtm = wy, ws
            term = dict(term, schyy=wy, shtmFg=ws, shtmFgNm=_TERM_NAMES.get(ws, ""))
    base = {"strStuno": u["user_no"], "strSchyy": schyy, "strShtmFg": shtm}
    rows = sf.first_list(c.call(U + "sreg/modi/findReshAply.action", {"SNU": base}, pgm))
    phone = _phone(c, u, pgm, a.get("phone", ""))
    if plan.action == "cancel":
        row = dict(rows[0]) if rows else {}
        if _s(row.get("accpStFg")) != APPLIED:
            plan.blockers.append("취소할 수 있는 복학 신청이 없어(신청 상태인 것만 취소할 수 있어).")
            return
        reason = _s(a.get("cancel_reason"))
        codes = sf.codes(c, "U0010", pgm)["U0010"]
        rc = sf.pick_code(codes, a.get("cancel_reason_type"), what="취소 사유 구분") if _s(a.get("cancel_reason_type")) else "U001000001"
        # ReshAply.js binds the server row and setValue()s these, which marks it rowStatus "update".
        row.update({"cnclAplyDt": sf.today(), "schregModCnclAplyResnFg": rc, "cnclResn": reason, "rowStatus": "update"})
        plan.summary = {"cancel": _RETURN_NAMES.get(_s(row.get("schregModFg")), "복학"), "term": _term_label(schyy, shtm), "cancel_reason": reason}
        plan.url = U + "sreg/modi/saveReshAplyList.action"
        plan.body = {"MSV_SREG404": [row], "SNU": {"accpStFg": CANCELLED, "handTelno": phone}}
        plan.verify = lambda c2: _verify_find_status(c2, U + "sreg/modi/findReshAply.action", base, pgm, gone=True)
        return
    period = sf.schedule(c, pgm, strDetaBussCd="A0021", strSchaffScheFg="U000500003", strSchyy=schyy, strShtmFg=shtm, strBdegrSystemFg=sys_fg)
    if not period["found"]:
        plan.blockers.append("복학 신청 일정이 없어. 학사과에 문의해 줘.")
    elif not period["open"]:
        plan.blockers.append(f"복학 신청기간이 아니야 (기간: {period['from']} ~ {period['to']}).")
    codes = sf.codes(c, "U0303|U0304|U0010", pgm)
    cur = _s(sf.first_row(c.call(U + "common/base/findPopUniCommonPopStdInfoList2.action", {"SNU": {"strStuno": u["user_no"]}}, pgm)).get("schregModFg"))
    leave_codes = {r["code"] for r in codes["U0303"] if r["def1"] == "U032600002"}
    if cur not in leave_codes:
        plan.blockers.append("휴학 중인 학생만 복학(복귀) 신청을 할 수 있어.")
    orig: dict[str, Any] | None = None
    if rows:
        row = dict(rows[0])
        orig = dict(row)
        st = _s(row.get("accpStFg"))
        if st == APPLIED:
            plan.blockers.append("이번 학기 복학 신청이 이미 들어가 있어. 고치려면 action=cancel로 취소한 뒤 다시 신청해.")
        elif st:
            plan.blockers.append(f"이번 학기 복학 신청이 이미 처리됐어({sf.ACCEPT_STATUS.get(st, st)}).")
    else:
        p = sf.first_row(c.call(U + "sreg/modi/findCeastAplytPers.action", {"SNU": base}, pgm))
        if _s(p.get("aplyCnt")) == "Y":
            plan.blockers.append("이미 진행 중인 학적변동 신청이 있어서 복학을 신청할 수 없어.")
        # ReshAply.js: addRow() on dFrmSreg404 (every enabled field, blank), then setValue()s these.
        reg = _s(p.get("enroReg"))
        row = shine_screens.blank_row("ReshAply", "dFrmSreg404", {
            "schyy": schyy, "shtmFg": shtm, "shtmFgNm": _s(term.get("shtmFgNm")), "schregModAplyDt": sf.today(),
            "posiDeptCd": _s(p.get("posiDeptCd")) or u.get("posi_dept", ""), "stuno": _s(p.get("stuno")) or u["user_no"],
            "thtmShyr": _s(p.get("thtmShyr")), "schregModFg": _return_kind(cur, reg), "regFg": reg,
            **_RETURN_LIVE_EXTRAS,
        })
    kind = _s(row.get("schregModFg")) or _return_kind(cur, _s(row.get("regFg")))
    military = kind in ("U030300016", "U030300018")
    if military:
        reasons = [r for r in codes["U0304"] if r["code"] in ("U030400030", "U030400031")] or [
            {"code": "U030400030", "name": "제대", "up": "", "use": "Y", "def1": "", "def2": ""},
            {"code": "U030400031", "name": "귀가", "up": "", "use": "Y", "def1": "", "def2": ""},
        ]
        rc = ""
        if _s(a.get("reason")):
            rc = sf.pick_code(reasons, a.get("reason"), what="복학 사유", aliases={"discharge": "U030400030", "제대": "U030400030", "home_return": "U030400031", "귀가": "U030400031"})
        else:
            plan.missing.append("reason: discharge(제대) 또는 home_return(귀가)")
        row.update({"schregModResnFg": rc, "strSchregModResnFg": rc})
        if _s(a.get("enlist_date")):
            row["enstDt"] = _ymd(a.get("enlist_date"), "enlist_date")
        else:
            plan.missing.append("enlist_date: 입대일자")
        if rc == "U030400030":
            if _s(a.get("discharge_date")):
                row["dcmiDt"] = _ymd(a.get("discharge_date"), "discharge_date")
            else:
                plan.missing.append("discharge_date: 제대일자")
        if rc == "U030400031":
            if _s(a.get("home_return_date")):
                row["hmcmDt"] = _ymd(a.get("home_return_date"), "home_return_date")
            else:
                plan.missing.append("home_return_date: 귀가일자")
        plan.attach_required = True
        plan.existing_attach = _s(row.get("attachNo"))
    if not phone:
        plan.missing.append("phone: 연락받을 휴대폰 번호")
    _library_warning(c, pgm, plan)
    plan.attach_row = row
    plan.summary = {
        "return_type": _RETURN_NAMES.get(kind, kind),
        "term": _term_label(schyy, shtm),
        "period": f"{period['from']} ~ {period['to']}" if period.get("from") else "",
        "phone": sf.mask_phone(phone),
    }
    if military:
        plan.summary.update({k: _date(row.get(f)) for k, f in (("enlist_date", "enstDt"), ("discharge_date", "dcmiDt"), ("home_return_date", "hmcmDt")) if row.get(f)})
    plan.url = U + "sreg/modi/saveReshAplyList.action"
    # Built at send time so a file attached by run_plan counts as an edit of a bound draft row.
    plan.body = lambda: {"MSV_SREG404": [_with_edits(row, orig)], "SNU": {"accpStFg": APPLIED, "handTelno": phone}}
    plan.verify = lambda c2: _verify_find_status(c2, U + "sreg/modi/findReshAply.action", base, pgm)
    plan.attach_ctnt_key = "attachNoNm"
    # The new-row request (blank draft, not military) is the one sent live on 2026-12-18 and accepted.
    plan.request_verified = orig is None and not military


# ---------------------------------------------------------------------------
# 자퇴 (QuitAply)
# ---------------------------------------------------------------------------


def _plan_withdraw(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    pgm = plan.pgm
    sys_fg = _sys_fg(u)
    term = sf.default_term(c, "F0098", pgm, strBdegrSystemFg=sys_fg)
    schyy, shtm = _s(term.get("schyy")), _s(term.get("shtmFg"))
    base = {"strStuno": u["user_no"], "strSchyy": schyy, "strShtmFg": shtm}
    phone = _phone(c, u, pgm, a.get("phone", ""))
    rows = sf.first_list(c.call(U + "sreg/modi/findQuitAplyList.action", {"SNU": dict(base, strSchregModFg="U030300026")}, pgm))
    if plan.action == "cancel":
        row = dict(rows[0]) if rows else {}
        if _s(row.get("accpStFg")) != APPLIED:
            plan.blockers.append("취소할 수 있는 자퇴 신청이 없어.")
            return
        reason = _s(a.get("cancel_reason"))
        # QuitAply.js binds the server row and setValue()s these, which marks it rowStatus "update".
        row.update({"cnclAplyDt": sf.today(), "schregModCnclAplyResnFg": "U001000001", "cnclResn": reason, "cnclYn": "Y", "rowStatus": "update"})
        plan.summary = {"cancel": "자퇴 신청", "term": _term_label(schyy, shtm), "cancel_reason": reason}
        plan.url = U + "sreg/modi/saveQuitAplyList.action"
        plan.body = {"MSV_SREG404": [row], "SNU": {"accpStFg": CANCELLED, "handTelno": phone}}
        plan.verify = lambda c2: _verify_find_status(c2, U + "sreg/modi/findQuitAplyList.action", dict(base, strSchregModFg="U030300026"), pgm, gone=True)
        return
    if _flag(c.call(U + "sreg/modi/findCeastQuitAplyInfoChk.action", {"SNU": {"strStuno": u["user_no"]}}, pgm), "ceastQuitChk") == "N":
        plan.blockers.append("복적·재입학한 학기 시작일 전까지는 자퇴를 신청할 수 없어.")
    if _flag(c.call(U + "sreg/modi/findCeastAplyChk.action", {"SNU": dict(base, strDetaShtmFg=_s(term.get("detaShtmFg")))}, pgm), "isAplyPsb") != "true":
        plan.blockers.append("이미 진행 중인 학적변동 신청이 있어서 자퇴를 신청할 수 없어.")
    codes = sf.codes(c, "U0304|A0614", pgm)
    orig: dict[str, Any] | None = None
    if rows:
        row = dict(rows[0])
        orig = dict(row)
        st = _s(row.get("accpStFg"))
        if st:
            plan.blockers.append("이번 학기 자퇴 신청이 이미 있어." + (" 취소는 action=cancel." if st == APPLIED else ""))
    else:
        p = sf.first_row(c.call(U + "sreg/modi/findCeastAplytPers.action", {"SNU": base}, pgm))
        if _s(p.get("aplyCnt")) == "Y":
            plan.blockers.append("이미 진행 중인 학적변동 신청이 있어서 자퇴를 신청할 수 없어.")
        key = base64.b64encode((u.get("user_id") or u["user_no"]).encode("utf-8")).decode("ascii")
        info = sf.first_row(c.call(U + "common/base/findPopUniCommonPopStdInfoList.action", {"SNU": {"strStuno": u["user_no"], "dmndKey": key}}, pgm))
        if _s(info.get("schregFg")) != "U030200001":
            plan.blockers.append("재적 중인 학생만 자퇴를 신청할 수 있어.")
        # QuitAply.js: addRow() on dFrmSreg404 (every enabled field, blank), then setValue()s these.
        row = shine_screens.blank_row("QuitAply", "dFrmSreg404", {
            "schyy": schyy, "shtmFg": shtm, "shtmFgNm": _s(term.get("shtmFgNm")), "schregModFg": "U030300026", "schregModAplyDt": sf.today(),
            "posiDeptCd": _s(p.get("posiDeptCd")) or u.get("posi_dept", ""), "stuno": _s(p.get("stuno")) or u["user_no"],
            "bacctNoYn": "N", "depotrNm": _s(info.get("depotrNm")), "bacctNo": _s(info.get("bacctNo")), "bankFg": _s(info.get("bankFg")),
            "thtmShyr": _s(info.get("shyr")),
        })
    reasons = [r for r in codes["U0304"] if r["up"] == "U030300026"]
    rc = sf.pick_code(reasons, a.get("reason"), what="자퇴 사유") if _s(a.get("reason")) else ""
    if not rc:
        plan.missing.append("reason: " + (", ".join(r["name"] for r in reasons) or "자퇴 사유"))
    detail = _s(a.get("reason_detail"))
    if rc == "U030400038":
        if not detail:
            plan.missing.append("reason_detail: 기타 사유 내용")
        elif len(detail.encode("utf-8")) > 400:
            raise security.InputValidationError("reason_detail은 400바이트(한글 약 130자)까지야.")
    else:
        detail = ""
    if _s(a.get("refund_bank")):
        row["bankFg"] = sf.pick_code(codes["A0614"], a.get("refund_bank"), what="환불 은행")
    if _s(a.get("refund_account")):
        acct = _s(a.get("refund_account"))
        if not re.fullmatch(r"[0-9-]{6,20}", acct):
            raise security.InputValidationError("refund_account는 숫자와 - 로 된 계좌번호야(20자 이하).")
        row["bacctNo"] = acct
    if _s(a.get("refund_holder")):
        row["depotrNm"] = _s(a.get("refund_holder"))[:30]
    if not (row.get("bankFg") and row.get("bacctNo") and row.get("depotrNm")):
        plan.missing.append("refund_bank, refund_account, refund_holder: 등록금 환불 받을 계좌(등록된 계좌가 없어)")
    row.update({"schregModResnFg": rc, "schregModResn": detail})
    if not phone:
        plan.missing.append("phone: 연락받을 휴대폰 번호")
    _library_warning(c, pgm, plan)
    plan.attach_row = row
    plan.existing_attach = _s(row.get("attachNo"))
    plan.warnings.append("자퇴는 학적이 없어지는 신청이야. 보내기 전에 학생 본인 뜻인지 꼭 확인해 줘.")
    plan.summary = {
        "term": _term_label(schyy, shtm),
        "reason": sf.code_name(codes["U0304"], rc),
        "reason_detail": detail,
        "refund_account": "등록된 계좌로" if row.get("bacctNo") else "없음",
        "phone": sf.mask_phone(phone),
    }
    plan.url = U + "sreg/modi/saveQuitAplyList.action"
    plan.body = lambda: {"MSV_SREG404": [_with_edits(row, orig)], "SNU": {"accpStFg": APPLIED, "handTelno": phone}}
    plan.attach_ctnt_key = "attachNoNm"
    plan.verify = lambda c2: _verify_find_status(c2, U + "sreg/modi/findQuitAplyList.action", dict(base, strSchregModFg="U030300026"), pgm)


# ---------------------------------------------------------------------------
# 학적부 기재사항 정정 (SchregChgAply)
# ---------------------------------------------------------------------------


_RECORD_FIX_PERSON = (("StdKorNm", "korNm"), ("StdEngNm", "engNm"), ("StdChaNm", "chaNm"), ("ResNo", "resNo"), ("NatiFg", "natiFg"), ("GenFg", "genFg"))
# Keys SchregChgAply.js copies (setValue) from the last request into a fresh addRow() row.
_RECORD_FIX_COPY = (
    "aplyDt", "stuno",
    *("befchg" + x for x, _ in _RECORD_FIX_PERSON), *("aftchg" + x for x, _ in _RECORD_FIX_PERSON),
    "chgResn", "accpStFg", "accpStFgNm", "schaffAccpDmndNo", "schregEntryChgAplySeq", "attachNoNm", "attachNo",
    "progCorsFg", "passpoIssuFg",
)


def _record_fix_row_from(last: dict[str, Any]) -> dict[str, Any]:
    return shine_screens.blank_row("SchregChgAply", "dFrmSreg111", {k: last.get(k) for k in _RECORD_FIX_COPY})


def _plan_record_fix(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    pgm = plan.pgm
    if _s(a.get("new_resident_no")):
        raise security.SecurityPolicyError("주민등록번호 정정은 학생이 마이스누 화면에서 직접 해야 해. 이 도구는 주민등록번호를 다루지 않아.")
    base_row = sf.first_row(c.call(U + "sreg/mast/findSchregBaseListWeb.action", {"SNU": {"strStuNo": u["user_no"]}}, pgm))
    rows = sf.first_list(c.call(U + "sreg/mast/findSchregChgAplyChkList.action", {"SNU": {"strPgmCd": pgm}}, pgm))
    last = dict(rows[-1]) if rows else {}
    st = _s(last.get("accpStFg"))
    # The screen's save merges its dFrmHurt200 row (findSchregBaseListWeb) under the form row:
    # $.extend(hurt200Row, formRow). (Its setValue("rpstpersNo") runs before that row is bound, so it never lands.)
    contact = dict(base_row)
    if plan.action == "cancel":
        if st != APPLIED:
            plan.blockers.append("취소할 수 있는 학적부 정정 신청이 없어.")
            return
        # SchregChgAply.js: for an applied request it addRow()s and copies the listed keys of the last
        # request into the new row; the cancel button sends that row to deleteSchregChgAply.
        params = dict(contact)
        params.update(_record_fix_row_from(last))
        plan.summary = {"cancel": "학적부 기재사항 정정 신청", "applied": _date(last.get("aplyDt"))}
        plan.url = U + "sreg/mast/deleteSchregChgAply.action"
        plan.body = {"DET_SREG111": params, "SNU": {"strProgCorsFg": _s(base_row.get("progCorsFg"))}}
        plan.verify = lambda c2: _verify_record_fix(c2, pgm, gone=True)
        return
    if st == IN_PROGRESS:
        plan.blockers.append("진행 중인 학적부 정정 신청이 있어서 새로 쓸 수 없어.")
        return
    if st == APPLIED:
        plan.blockers.append("이미 신청한 학적부 정정이 있어. 고치려면 action=cancel로 취소한 뒤 다시 신청해.")
        return
    if last and last.get("accpStFg") is None:
        row = _record_fix_row_from(last)  # an unsent draft: the screen copies it into a new row
    else:
        vals: dict[str, Any] = {"aplyDt": sf.today(), "stuno": u["user_no"]}
        for suffix, key in _RECORD_FIX_PERSON:
            vals["befchg" + suffix] = base_row.get(key)
        for suffix, key in _RECORD_FIX_PERSON:
            vals["aftchg" + suffix] = base_row.get(key)
        vals.update({"accpStFgNm": "", "schregEntryChgAplySeq": 1})
        row = shine_screens.blank_row("SchregChgAply", "dFrmSreg111", vals)
    codes = sf.codes(c, "C0102", pgm)
    changes: dict[str, str] = {}
    for arg, field in (("new_korean_name", "aftchgStdKorNm"), ("new_english_name", "aftchgStdEngNm"), ("new_hanja_name", "aftchgStdChaNm")):
        v = _s(a.get(arg))
        if v:
            if arg == "new_english_name":
                v = re.sub(r"[0-9~!@#$%^&*()=+_']", "", v).strip()
            row[field] = v
            changes[arg] = v
    if _s(a.get("new_nationality")):
        row["aftchgNatiFg"] = sf.pick_code(codes["C0102"], a.get("new_nationality"), what="국적")
        changes["new_nationality"] = sf.code_name(codes["C0102"], row["aftchgNatiFg"])
    if a.get("passport_not_issued"):
        row["passpoIssuFg"] = "U033700002"
    reason = _s(a.get("reason"))
    if reason:
        row["chgResn"] = reason
    elif not _s(row.get("chgResn")):
        plan.missing.append("reason: 정정 사유")

    def _same(x: str) -> bool:
        return _s(row.get("befchg" + x)) == _s(row.get("aftchg" + x))

    if all(_same(x) for x in ("StdKorNm", "StdEngNm", "StdChaNm", "ResNo", "NatiFg")):
        plan.missing.append("new_korean_name / new_english_name / new_hanja_name / new_nationality: 바꿀 내용")
    if _s(row.get("befchgStdChaNm")) and not _same("StdKorNm") and (_same("StdChaNm") or _same("StdEngNm")):
        plan.blockers.append("한글 성명을 바꾸면 영문·한자 성명도 함께 바꿔야 해.")
    eng_only = _s(row.get("befchgStdEngNm")) and _same("StdKorNm") and not _same("StdEngNm")
    if eng_only and _s(row.get("passpoIssuFg")) != "U033700002":
        plan.attach_required = True
        plan.warnings.append("영문 성명만 바꿀 때는 여권 사본(또는 외국인등록증 사본)을 첨부해야 해. 여권이 없으면 passport_not_issued=true.")
    if not _s(contact.get("handTelno")):
        plan.missing.append("학적에 휴대폰 번호가 없어서 신청할 수 없어. 마이스누 개인정보에서 먼저 등록해 줘.")
    plan.existing_attach = _s(row.get("attachNo"))
    if not sf.consent_given(c, pgm, u["user_no"], pgm):
        form = sf.consent_form(c, pgm, pgm)
        if form["_found"]:
            plan.consent = form
            plan.consent_pgm = pgm
            plan.confirm += [{"id": i["id"], "text": i["text"], "required": i["required"], "optional": not i["required"]} for i in form["items"]]
    plan.attach_row = row
    plan.attach_ctnt_key = "attachNoNm"
    plan.summary = {
        "current": {"korean_name": _s(row.get("befchgStdKorNm")), "english_name": _s(row.get("befchgStdEngNm")), "hanja_name": _s(row.get("befchgStdChaNm"))},
        "changes": changes,
        "reason": _s(row.get("chgResn")),
        "passport_not_issued": _s(row.get("passpoIssuFg")) == "U033700002",
    }

    def _body() -> dict[str, Any]:
        params = dict(contact)
        params.update(row)
        return {"DET_SREG111": params, "SNU": {"strProgCorsFg": _s(base_row.get("progCorsFg"))}}

    plan.url = U + "sreg/mast/saveSchregChgAply.action"
    plan.body = _body
    plan.verify = lambda c2: _verify_record_fix(c2, pgm)


# ---------------------------------------------------------------------------
# 전과 (ChgsubAply)
# ---------------------------------------------------------------------------


def _window_target_text(r: dict[str, Any]) -> str:
    parts = [_s(r.get(k)) for k in ("strUnivsKorNm", "strDepartmentKorNm", "strMajorKorNm", "aplyBussNm", "aplyCtnt")]
    return " ".join(p for p in parts if p)


def _plan_transfer(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    pgm = plan.pgm
    t = sf.default_term(c, "F0070", pgm, strFg=True)
    schyy = _s(t.get("strSchyy") or t.get("schyy"))
    shtm = _s(t.get("strShtmFg") or t.get("shtmFg"))
    deta = _s(t.get("strDetaShtmFg") or t.get("detaShtmFg"))
    period = sf.schedule(c, pgm, strDetaBussCd="A0023", strSchaffScheFg="U000500003", strSchyy=schyy, strShtmFg=shtm, strDetaShtmFg=deta)
    if not period["open"]:
        plan.blockers.append(f"전과 신청기간이 아니야{(' (기간: ' + period['from'] + ' ~ ' + period['to'] + ')') if period['from'] else ''}.")
    phone = _phone(c, u, pgm, a.get("phone", ""), muma=True)
    if plan.action == "cancel":
        hist = _find_history(c, "transfer", role)
        if not hist:
            plan.blockers.append("취소할 전과 신청이 없어.")
            return
        h = hist[0]
        body = {"strStuno": u["user_no"], "strAplySchyy": _s(h.get("aplySchyy") or h.get("schyy")), "strAplyShtmFg": _s(h.get("aplyShtmFg") or h.get("shtmFg")),
                "strAplyDeptCd": _s(h.get("aplyDeptCd")), "strParams": "Y"}
        row = sf.first_row(c.call(U + "sreg/chgs/findChgsubAplyBasiRegChkList.action", {"SNU": body}, pgm), "DET_SREG513")
        st, pst = _s(row.get("accpStFg")), _s(row.get("posiAccpStFg"))
        # ChgsubAply's 취소 button: on for 신청; off for 진행중; otherwise off when both sides are U001600002,
        # or (unless the row is at the 학과장 level, U001500002) when either side is U001600001.
        if st == APPLIED:
            can_cancel = True
        elif not row or st == IN_PROGRESS or (st == pst == "U001600002"):
            can_cancel = False
        elif _s(row.get("accpStRoleLvlFg")) == "U001500002":
            can_cancel = True
        else:
            can_cancel = "U001600001" not in (st, pst)
        if not can_cancel:
            plan.blockers.append("이 전과 신청은 이미 심사 단계라 여기서 취소할 수 없어.")
            return
        row = dict(row, rowStatus="delete")
        plan.summary = {"cancel": "전과 신청", "target": " ".join(_s(row.get(k)) for k in ("univNm", "departmentNm", "majorNm") if _s(row.get(k)))}
        plan.url = U + "sreg/chgs/saveChgsubAplyList.action"
        plan.body = {"DET_SREG513": [row], "SNU": {"handTelno": phone, "strPosiDeptCd": u.get("posi_dept", ""), "strStuno": u["user_no"], "strAplyDayngtFg": _s(row.get("aplyDayngtFg"))}}
        plan.verify = lambda c2: _verify_history_gone(c2, "transfer", role, "")
        return
    wins = _find_window(c, "transfer", role)
    if not wins:
        plan.blockers.append("지금 열려 있는 전과 신청이 없어.")
        return
    q = _s(a.get("target")).replace(" ", "")
    if not q:
        plan.missing.append("target: 전과할 학과·전공 (" + ", ".join(_window_target_text(w) for w in wins[:20]) + ")")
        return
    hits = [w for w in wins if q in _window_target_text(w).replace(" ", "")]
    if len(hits) != 1:
        names = ", ".join(_window_target_text(w) for w in (hits or wins)[:20])
        raise security.InputValidationError(f"target '{_s(a.get('target'))}'에 맞는 전과 학과가 {'여러 개' if hits else '없어'}: {names}")
    w = hits[0]
    univ, dept, major = _s(w.get("strUnivCd")), _s(w.get("strDepartmentCd")), _s(w.get("strMajorCd"))
    if not univ or not dept:
        plan.blockers.append("신청 가능 목록에서 학과 코드를 읽지 못했어. 마이스누 화면에서 직접 신청해 줘.")
        return
    chk = sf.first_row(c.call(U + "sreg/chgs/findChgsAplyChkList.action", {"SNU": {"strSchyy": schyy, "strShtmFg": shtm, "strStuno": u["user_no"]}}, pgm))
    if (_int(chk.get("chgsAplyCnt")) or 0) != 0:
        plan.blockers.append("진행 중인 전과 신청이 있어서 새로 신청할 수 없어.")
    elif (_int(chk.get("mvotRcnt")) or 0) == 0:
        plan.blockers.append("소속 학과에서 전과를 허락하지 않아(전출 인원 0).")
    if _s(chk.get("mjReserYn")) == "Y" or _s(chk.get("entrFg")) == "U032200002":
        plan.blockers.append("편입생과 전공예약자는 전과를 신청할 수 없어.")
    dept_cd = major or dept or univ
    basis = sf.first_list(c.call(U + "sreg/chgs/findChgsubAplyBasiRegCheck.action", {"SNU": {"strStuno": u["user_no"], "strDeptCd": dept_cd, "strAplySchyy": schyy, "strAplyShtmFg": shtm, "strDetaBussCd": "F0070"}}, pgm))
    if not basis:
        plan.blockers.append("이 학과의 전과 신청 기준 정보가 없어.")
    elif _s(basis[0].get("mjAplyYn")) != "YES":
        plan.blockers.append("이 학과의 전과 신청 기준(학점·성적 등)에 못 미쳐.")
    dn_codes = sf.codes(c, "C0132", pgm)["C0132"]
    org = sf.first_row(c.call(U + "comm/orgn/findAcadAffaOrgnDetaInfo.action", {"SNU": {"strDeptCd": dept_cd}}, pgm))
    dn = _s(org.get("dayngtFg"))
    options = [r for r in dn_codes if r["code"] == dn] if dn in ("C013200001", "C013200002") else [r for r in dn_codes if r["code"] != "C013200003"]
    day_night = sf.pick_code(options, a.get("day_night"), what="주야 구분") if _s(a.get("day_night")) else (options[0]["code"] if options else dn)
    if not phone:
        plan.missing.append("phone: 연락받을 휴대폰 번호")
    plan.confirm += _confirm_items([TRANSFER_NOTICE])
    # ChgsubAply: addRow() on dFrmSreg513 (univCd, departmentCd, majorCd, aplyDayngtFg), then these setValue()s;
    # majorCd/majorNm only when the window names a major; aplyDayngtFg comes from the 주야 select.
    vals: dict[str, Any] = {
        "aplySchyy": schyy, "aplyShtmFgNm": _s(t.get("strShtmFgNm") or t.get("shtmFgNm")), "aplyShtmFg": shtm, "aplyDt": sf.today(),
        "strChgsCheck": "true", "strStuno": u["user_no"], "strSchyy": schyy, "strShtmFg": shtm, "strPosiDeptCd": u.get("posi_dept", ""),
        "univCd": univ, "departmentCd": dept, "univNm": _s(w.get("strUnivsKorNm")), "departmentNm": _s(w.get("strDepartmentKorNm")),
    }
    if major:
        vals.update({"majorCd": major, "majorNm": _s(w.get("strMajorKorNm"))})
    vals["aplyDayngtFg"] = day_night
    row = shine_screens.blank_row("ChgsubAply", "dFrmSreg513", vals)
    title, fr, to = sf.split_period(_s(w.get("aplyCtnt")))
    plan.summary = {
        "target": _window_target_text({k: w.get(k) for k in ("strUnivsKorNm", "strDepartmentKorNm", "strMajorKorNm")}) or title,
        "term": _term_label(schyy, shtm),
        "day_night": sf.code_name(dn_codes, day_night),
        "period": f"{fr} ~ {to}" if fr else "",
        "notice": _strip_html(w.get("notiCtnt"), 400),
        "phone": sf.mask_phone(phone),
    }
    plan.url = U + "sreg/chgs/saveChgsubAplyList.action"
    plan.body = {"DET_SREG513": [row], "SNU": {"handTelno": phone, "strPosiDeptCd": u.get("posi_dept", ""), "strStuno": u["user_no"], "strAplyDayngtFg": day_night}}
    plan.verify = lambda c2: _verify_history_new(c2, "transfer", role)


# ---------------------------------------------------------------------------
# 전공배정 (MjAsgnAply)
# ---------------------------------------------------------------------------


def _major_label(r: dict[str, Any]) -> str:
    return " ".join(_s(r.get(k)) for k in ("univNm", "departmentNm", "majorNm") if _s(r.get(k)))


def _plan_major_assign(c: Any, u: dict[str, str], a: dict[str, Any], role: str, plan: _Plan) -> None:
    pgm = plan.pgm
    t = sf.default_term(c, "F0071", pgm, strPosiDeptCd=u.get("posi_dept", ""), strFg=True)
    schyy = _s(t.get("schyy") or t.get("strSchyy"))
    shtm = _s(t.get("shtmFg") or t.get("strShtmFg"))
    period = sf.schedule(c, pgm, strDetaBussCd="A0024", strSchyy=schyy, strShtmFg=shtm, strPosiDeptCd=u.get("posi_dept", ""))
    if not period["open"]:
        plan.blockers.append(f"전공배정 신청기간이 아니야{(' (기간: ' + period['from'] + ' ~ ' + period['to'] + ')') if period['from'] else ''}.")
    stud = sf.first_list(c.call(U + "sreg/mamj/findMjAsgnStudInfo.action", {"SNU": {"strStuno": u["user_no"], "strSchyy": schyy, "strShtmFg": shtm}}, pgm))
    if not stud:
        plan.blockers.append("전공배정 신청 대상자가 아니야.")
        return
    body = {"strStuno": u["user_no"], "strSchyy": schyy, "strShtmFg": shtm, "schyy": schyy, "shtmFg": shtm, "strDetaBussCd": "F0071",
            "strPosiDeptCd": u.get("posi_dept", ""), "strFg": True}
    rows = sf.first_list(c.call("/uni//uni/sreg/mamj/findMjAsgnAplyChoicePosbMjList.action", {"SNU": body}, pgm))
    phone = _phone(c, u, pgm, a.get("phone", ""), muma=True)
    applied = bool(rows) and _s(rows[0].get("accpStFg")) == APPLIED
    if plan.action == "cancel":
        if not applied:
            plan.blockers.append("취소할 전공배정 신청이 없어.")
            return
        send = [dict(r, strAddYn="Y", rowStatus="delete") for r in rows]
        plan.summary = {"cancel": "전공배정 신청", "choices": [f"{_s(r.get('aplyDesireSeq'))}지망 {_major_label(r)}" for r in rows if _s(r.get("aplyDesireSeq"))]}
        plan.url = U + "sreg/mamj/saveMjAsgnAplyList.action"
        plan.body = {"GRD_SREG522": send, "SNU": {"handTelno": phone}}
        plan.verify = lambda c2: _verify_major_assign(c2, body, pgm, gone=True)
        return
    if not rows:
        plan.blockers.append("고를 수 있는 전공이 없어.")
        return
    if applied:
        plan.blockers.append("전공배정 신청이 이미 들어가 있어. 바꾸려면 action=cancel로 취소한 뒤 다시 신청해.")
        return
    choices = a.get("choices") or []
    if isinstance(choices, str):
        choices = [x for x in re.split(r"[,\n>]+", choices) if x.strip()]
    if not choices:
        plan.missing.append("choices: 지망 순서대로 전공 이름 목록 (" + ", ".join(_major_label(r) for r in rows) + ")")
        plan.summary = {"choosable": [_major_label(r) for r in rows]}
        return
    picked: list[dict[str, Any]] = []
    used: set[int] = set()
    for i, ch in enumerate(choices, 1):
        q = _s(ch).replace(" ", "")
        hits = [(j, r) for j, r in enumerate(rows) if q and q in _major_label(r).replace(" ", "")]
        if len(hits) != 1:
            raise security.InputValidationError(
                f"{i}지망 '{_s(ch)}'에 맞는 전공이 {'여러 개' if hits else '없어'}: " + ", ".join(_major_label(r) for _, r in (hits or list(enumerate(rows))))
            )
        j, r = hits[0]
        if j in used:
            raise security.InputValidationError(f"'{_major_label(r)}'을 두 번 골랐어.")
        used.add(j)
        picked.append(dict(r, aplyDesireSeq=str(i), aplyDt=sf.today(), stuno=u["user_no"], rowStatus="insert"))
    if not phone:
        plan.missing.append("phone: 연락받을 휴대폰 번호")
    plan.summary = {
        "term": _term_label(schyy, shtm),
        "choices": [f"{r['aplyDesireSeq']}지망 {_major_label(r)}" for r in picked],
        "choosable": [_major_label(r) for r in rows],
        "period": f"{period['from']} ~ {period['to']}" if period["from"] else "",
        "phone": sf.mask_phone(phone),
    }
    plan.url = U + "sreg/mamj/saveMjAsgnAplyList.action"
    plan.body = {"GRD_SREG522": picked, "SNU": {"handTelno": phone}}
    plan.verify = lambda c2: _verify_major_assign(c2, body, pgm)


# ---------------------------------------------------------------------------
# Verification after a real send
# ---------------------------------------------------------------------------


def _verify_history_new(c: Any, form: str, role: str) -> tuple[bool, str]:
    today = sf.today()
    for r in _find_history(c, form, role):
        if re.sub(r"[^0-9]", "", _s(r.get("aplyDt")))[:8] == today:
            return True, f"신청 내역에 오늘 날짜 {FORM_LABELS[form]}({_s(r.get('progStFgNm'))})이 보여."
    return False, "보냈지만 신청 내역에서 아직 확인되지 않았어."


def _verify_history_gone(c: Any, form: str, role: str, seq: str) -> tuple[bool, str]:
    live = _find_history(c, form, role)
    if seq:
        live = [r for r in live if _s(r.get("schregModSeq")) == seq]
    if not live:
        return True, "신청 내역에서 취소된 것으로 보여."
    return False, "취소를 보냈지만 신청 내역에 아직 신청 상태로 남아 있어."


def _verify_find_status(c: Any, url: str, body: dict[str, Any], pgm: str, *, gone: bool = False) -> tuple[bool, str]:
    rows = sf.first_list(c.call(url, {"SNU": body}, pgm))
    st = _s(rows[0].get("accpStFg")) if rows else ""
    if gone:
        return (st != APPLIED, "신청 취소로 바뀐 걸 확인했어." if st != APPLIED else "취소를 보냈지만 아직 신청 상태로 보여.")
    return (st == APPLIED, "신청 상태로 저장된 걸 확인했어." if st == APPLIED else "보냈지만 신청 상태가 확인되지 않았어.")


def _verify_record_fix(c: Any, pgm: str, *, gone: bool = False) -> tuple[bool, str]:
    rows = sf.first_list(c.call(U + "sreg/mast/findSchregChgAplyChkList.action", {"SNU": {"strPgmCd": pgm}}, pgm))
    st = _s(rows[-1].get("accpStFg")) if rows else ""
    if gone:
        return (st != APPLIED, "정정 신청이 취소된 걸 확인했어." if st != APPLIED else "취소를 보냈지만 아직 신청 상태로 보여.")
    return (st == APPLIED, "정정 신청이 신청 상태로 저장된 걸 확인했어." if st == APPLIED else "보냈지만 신청 상태가 확인되지 않았어.")


def _verify_major_assign(c: Any, body: dict[str, Any], pgm: str, *, gone: bool = False) -> tuple[bool, str]:
    rows = sf.first_list(c.call("/uni//uni/sreg/mamj/findMjAsgnAplyChoicePosbMjList.action", {"SNU": body}, pgm))
    applied = bool(rows) and _s(rows[0].get("accpStFg")) == APPLIED
    if gone:
        return (not applied, "전공배정 신청이 취소된 걸 확인했어." if not applied else "취소를 보냈지만 아직 신청 상태로 보여.")
    return (applied, "전공배정 신청이 저장된 걸 확인했어." if applied else "보냈지만 신청 상태가 확인되지 않았어.")


# ---------------------------------------------------------------------------
# Public act
# ---------------------------------------------------------------------------

_PLANNERS = {
    "leave": _plan_leave,
    "return": _plan_return,
    "withdraw": _plan_withdraw,
    "record_fix": _plan_record_fix,
    "transfer": _plan_transfer,
    "major_assign": _plan_major_assign,
}


def _file_ctnt(c: Any, attc_no: str, pgm: str) -> str:
    """What the screens' file popup writes into attachNoNm (SnuCommonController.findFileCtnt → fileCtnt)."""
    if not attc_no:
        return ""
    # The screen puts attcFileNo in the URL (findFileCtnt.action?attcFileNo=...); the body copy is harmless.
    return _s(sf.first_row(c.call(sf.COM + "sstm/attc/findFileCtnt.action", {"SNU": {"attcFileNo": attc_no}}, pgm,
                                  query={"attcFileNo": attc_no}), "GRD_SSTM040").get("fileCtnt"))


def run_plan(
    c: Any,
    plan: _Plan,
    *,
    confirmations: Any,
    attachments: Any,
    attach_no: str,
    allow_arbitrary_local: bool,
    execute: bool,
    label: str,
) -> dict[str, Any]:
    """Shared preview/execute tail for status and scholarship acts."""
    given = sf.norm_confirmations(confirmations)
    files = sf.load_attachments(attachments, allow_arbitrary_local=allow_arbitrary_local)
    attach_no = _s(attach_no)
    if attach_no and not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", attach_no):
        raise security.InputValidationError("attach_no 형식이 이상해.")
    has_attach = bool(files or attach_no or plan.existing_attach)
    if plan.attach_required and not has_attach and plan.action == "apply":
        plan.missing.append("attachments: 증빙 서류 파일(이 신청은 첨부가 필수야)")
    out: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "form": plan.form,
        "action": plan.action,
        "label": label,
        "summary": plan.summary,
        # Whether this exact request shape has been sent live and accepted (not the post-send check `verified`).
        "request_verified": plan.request_verified,
        "request_note": REQUEST_VERIFIED_NOTE if plan.request_verified else REQUEST_UNVERIFIED_NOTE,
    }
    if plan.warnings:
        out["warnings"] = plan.warnings
    if plan.blockers:
        out.update(ok=False, status="blocked", blockers=plan.blockers, message=f"{label}: 지금은 보낼 수 없어. " + " ".join(plan.blockers))
        return out
    if plan.missing:
        out.update(ok=False, status="needs_input", missing=plan.missing, message=f"{label}: 아래 값을 더 받아야 해.")
        if plan.confirm:
            out["needs_confirmation"] = plan.confirm
        return out
    if files:
        out["attachments"] = [f["name"] for f in files]
    elif attach_no or plan.existing_attach:
        out["attachments"] = "이미 올린 첨부 묶음을 사용해"
    if plan.consent:
        out["consent_form"] = sf.consent_public(plan.consent)
    lacking = sf.missing_confirmations(plan.confirm, given)
    if plan.confirm:
        out["needs_confirmation"] = plan.confirm
    if not execute:
        out["status"] = "preview"
        msg = f"{label} 준비가 됐어. 아직 아무것도 보내지 않았어."
        if lacking:
            msg += " 학생 본인이 확인해야 하는 항목이 있어: 학생이 직접 읽고 확인한 항목의 id만 confirmations로 넘겨."
        msg += " \ue000execute=true\ue001로 부르면 실제로 보내."
        out["message"] = msg
        if not plan.request_verified:
            out["note"] = UNVERIFIED_NOTE
        return out
    if lacking:
        out.update(
            ok=False,
            status="needs_confirmation",
            missing_confirmations=[x["id"] for x in lacking],
            message="학생 본인이 확인해야 하는 항목이 남아서 보내지 않았어. 학생에게 문구를 보여 주고, 확인한 항목 id를 confirmations로 넘겨.",
        )
        return out
    if plan.consent:
        sf.save_consent(c, plan.consent_pgm, plan.consent, given, plan.pgm)
        out["consent_saved"] = True
    if files and plan.attach_row is not None:
        group, names = sf.upload_attachments(c, files, plan.pgm, attc_no=attach_no or plan.existing_attach)
        for k in plan.attach_keys:
            plan.attach_row[k] = group
        if plan.attach_name_key and names:
            plan.attach_row[plan.attach_name_key] = names[0]
        if plan.attach_ctnt_key:
            plan.attach_row[plan.attach_ctnt_key] = _file_ctnt(c, group, plan.pgm) or (names[0] if names else "")
        out["attachments"] = names
    elif attach_no and plan.attach_row is not None:
        for k in plan.attach_keys:
            plan.attach_row[k] = attach_no
        if plan.attach_ctnt_key:
            plan.attach_row[plan.attach_ctnt_key] = _file_ctnt(c, attach_no, plan.pgm)
    body = plan.body() if callable(plan.body) else plan.body
    resp = c.call(plan.url, body, plan.pgm)
    out["executed"] = True
    server_msg = ""
    for k in ("rData", "success", "message"):
        v = resp.get(k) if isinstance(resp, dict) else None
        if isinstance(v, list) and v and isinstance(v[0], str):
            server_msg = v[0]
        elif isinstance(v, str):
            server_msg = v
    ok, detail = (True, "")
    if plan.verify:
        try:
            ok, detail = plan.verify(c)
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"보낸 뒤 결과를 다시 읽지 못했어: {str(e)[:100]}"
    out["verified"] = ok
    out["status"] = "sent" if ok else "sent_unverified"
    out["message"] = f"{label}을(를) 보냈어. {detail}".strip()
    if server_msg:
        out["server_message"] = _strip_html(server_msg, 200)
    if not ok:
        out["note"] = UNVERIFIED_NOTE
    return out


def mysnu_status_apply(
    form: str,
    *,
    action: str = "apply",
    leave_type: str = "",
    reason: str = "",
    reason_detail: str = "",
    return_year: str | int = "",
    return_term: str | int = "",
    enlist_date: str = "",
    discharge_date: str = "",
    home_return_date: str = "",
    child_name: str = "",
    child_birth: str = "",
    study_country: str = "",
    tuition_refund: str = "",
    refund_bank: str = "",
    refund_account: str = "",
    refund_holder: str = "",
    new_korean_name: str = "",
    new_english_name: str = "",
    new_hanja_name: str = "",
    new_nationality: str = "",
    passport_not_issued: bool = False,
    new_resident_no: str = "",
    target: str = "",
    day_night: str = "",
    choices: list[str] | str | None = None,
    cancel_reason: str = "",
    cancel_reason_type: str = "",
    phone: str = "",
    attachments: Any = None,
    attach_no: str = "",
    confirmations: Any = None,
    execute: bool = False,
    allow_arbitrary_local: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Apply for (or cancel) a student-status change on mySNU. Preview unless `execute=True`."""
    f = _FORM_ALIASES.get(_s(form).lower().replace(" ", ""), "")
    if not f:
        raise security.InputValidationError(f"form은 {', '.join(FORM_LABELS)} 중 하나야.")
    act = _s(action).lower() or "apply"
    if act not in ("apply", "cancel"):
        raise security.InputValidationError("action은 apply 또는 cancel이야.")
    c = _client(client)
    role = sf.role_cd(c, PGM_STATUS)
    u = sf.user(c, PGM_STATUS)
    if u.get("user_fg") and u["user_fg"] != "C020100008":
        raise security.SecurityPolicyError("학적 정보가 있는 학생 계정만 학적변동 신청을 할 수 있어.")
    plan = _Plan(f, act)
    wins = []
    try:
        wins = _find_window(c, f, role)
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        wins = []
    plan.pgm = _s(wins[0].get("aplyScreenUrl")) if wins and _s(wins[0].get("aplyScreenUrl")) else _SCREEN_PGM[f]
    if act == "apply" and not wins and f not in ("transfer",):
        plan.warnings.append("신청 가능 목록에 이 신청이 보이지 않아. 기간이 아니거나 대상이 아닐 수 있어.")
    if act == "apply" and wins:
        starts = sorted(
            (fr, title) for title, fr, _to in (sf.split_period(_s(w.get("aplyCtnt"))) for w in wins) if fr
        )
        today_iso = f"{sf.today()[:4]}-{sf.today()[4:6]}-{sf.today()[6:]}"
        if starts and all(fr > today_iso for fr, _t in starts):
            fr, title = starts[0]
            plan.blockers.append(f"'{title}'은 {fr}부터 열려. 그날부터 다시 미리 보기 해 줘.")
            return run_plan(c, plan, confirmations=None, attachments=None, attach_no="", allow_arbitrary_local=False,
                            execute=False, label=FORM_LABELS[f])
    args = {
        "leave_type": leave_type, "reason": reason, "reason_detail": reason_detail, "return_year": return_year, "return_term": return_term,
        "enlist_date": enlist_date, "discharge_date": discharge_date, "home_return_date": home_return_date, "child_name": child_name,
        "child_birth": child_birth, "study_country": study_country, "tuition_refund": tuition_refund, "refund_bank": refund_bank,
        "refund_account": refund_account, "refund_holder": refund_holder, "new_korean_name": new_korean_name,
        "new_english_name": new_english_name, "new_hanja_name": new_hanja_name, "new_nationality": new_nationality,
        "passport_not_issued": passport_not_issued, "new_resident_no": new_resident_no, "target": target, "day_night": day_night,
        "choices": choices, "cancel_reason": cancel_reason, "cancel_reason_type": cancel_reason_type, "phone": phone,
        "_windows": wins,
    }
    _PLANNERS[f](c, u, args, role, plan)
    label = FORM_LABELS[f] + (" 취소" if act == "cancel" else "")
    return run_plan(
        c, plan, confirmations=confirmations, attachments=attachments, attach_no=attach_no,
        allow_arbitrary_local=allow_arbitrary_local, execute=execute, label=label,
    )
