"""
mySNU (SHINE) course evaluations and course surveys (`snu_core.lecture_eval`).

- `mysnu_lecture_eval`: the evaluation round of a term (dates), the courses to evaluate and their state
  (`kind="lecture"` = 강의평가, `kind="ta"` = 강의조교 평가). With `course`, the full question sheet with each
  question's answer scale and the answers saved so far.
- `mysnu_lecture_eval_submit`: answer (save) an evaluation, and for the regular end-of-term evaluation
  optionally confirm it (확정, cannot be changed afterwards).
- `mysnu_surveys` / `mysnu_survey_submit`: 강좌설문 (course surveys the school posts on mySNU).

Reads are `access_tier="personal-read"`, the submits `access_tier="full"` and previews unless `execute=True`.
Student and staff numbers that SHINE puts into these rows never leave this module.
"""

from __future__ import annotations

import re
from typing import Any

from . import mysnu, security, sso

PGM_LECTURE_EVAL = "S030301"
PGM_TA_EVAL = "S030321"
PGM_SURVEY = "S030401"
_APPR = "/uni/uni/cour/appr/"
_SRVY = "/uni/uni/comm/srvy/"
_DEFAULT_TERM = "/uni/uni/common/base/findUniCommonDefaultSchaffSche.action"
MAX_TEXT = 1300
UNVERIFIED_NOTE = "학교 화면 코드와 대조한 요청이지만 실제 전송으로는 아직 확인하지 않았어."


def _js_len(text: str) -> int:
    """Length as the page's JavaScript counts it (UTF-16 code units), for the 1,300-character limit."""
    return len(text.encode("utf-16-le")) // 2

_s, _rows, _first, _int = mysnu._s, mysnu._rows, mysnu._first, mysnu._int

EVAL_TYPES = {"U040200001": "정기(기말) 강의평가", "U040200002": "중간 강의평가"}
REGULAR_EVAL = "U040200001"

# Answer scales per SHINE reply type (ltApprReplyTypeFg). `required` = 0 is not a valid answer.
REPLY_TYPES: dict[str, dict[str, Any]] = {
    "U04A900001": {"choices": {5: "매우 그렇다", 4: "그렇다", 3: "보통이다", 2: "그렇지 않다", 1: "매우 그렇지 않다"}, "required": True},
    "U04A900002": {"choices": {5: "매우 그렇다", 4: "그렇다", 3: "보통이다", 2: "그렇지 않다", 1: "매우 그렇지 않다", 0: "해당없음"}, "required": False},
    "U04A900003": {"choices": {5: "매우 그렇다", 4: "그렇다", 3: "보통이다", 2: "그렇지 않다", 1: "매우 그렇지 않다", 0: "해당없음(과제없음)"}, "required": False},
    "U04A900004": {"choices": {5: "매우 어려웠다", 4: "어려웠다", 3: "보통이다", 2: "쉬웠다", 1: "매우 쉬웠다"}, "required": True},
    "U04A900005": {"choices": {5: "매우 많았다", 4: "많았다", 3: "보통이다", 2: "적었다", 1: "매우 적었다", 0: "해당없음(과제없음)"}, "required": False},
    "U04A900006": {"choices": {5: "매우 우수", 4: "우수", 3: "보통", 2: "부족", 1: "매우 부족", 0: "해당없음"}, "required": False},
    "U04A900007": {"text": True},
}
TA_SCALE = {5: "매우 그렇다", 4: "그렇다", 3: "보통이다", 2: "그렇지 않다", 1: "매우 그렇지 않다"}

# Question groups: common groups always, special-area groups by the course's characterization flags.
_COMMON_GROUPS = ("11", "12", "13", "14", "15")
_SPECIAL_GROUPS = {
    "U049100001": "50010",  # 외국어(원어) 강좌
    "U049100002": "50020",  # 실험·실습
    "U049100003": "50030",  # 토론·세미나
    "U049100004": "50040",  # 팀티칭
    "U049100005": "50050",  # 원격
    "U049100006": "50060",  # 글쓰기
}
_PRIVATE_KEYS = {"stuno", "persno", "ltapprstdstuno", "ltassistapprstdstuno", "inptid", "modid", "inptip", "modip"}

_TERM_FG = {
    "1학기": ("U000200001", "U000300001"),
    "여름학기": ("U000200001", "U000300002"),
    "2학기": ("U000200002", "U000300001"),
    "겨울학기": ("U000200002", "U000300002"),
}


def _client(client: Any = None) -> Any:
    return mysnu._client(client)


def _yyyymmdd(v: Any) -> str:
    return mysnu._date(v)


# ---------------------------------------------------------------------------
# Term and targets
# ---------------------------------------------------------------------------


def _term_ctx(c: Any, *, year: int | None, term: str, buss_cd: str, pgm: str) -> dict[str, Any]:
    row = _first(c.call(_DEFAULT_TERM, {"SNU": {"strDetaBussCd": buss_cd}}, pgm), "GRD_COMM000")
    system_fg = _s(row.get("bdegrSystemFg")) or "U000100001"
    if year or _s(term):
        label = mysnu._normalize_term(term) if _s(term) else ""
        if not label:
            raise security.InputValidationError("학기(1, 2, 여름, 겨울)도 함께 줘.")
        if not year:
            raise security.InputValidationError("연도(year)도 함께 줘.")
        shtm, deta = _TERM_FG[label]
        y = int(year)
    else:
        y = _int(row.get("schyy"))
        shtm, deta = _s(row.get("shtmFg")), _s(row.get("detaShtmFg"))
        if not y or not shtm:
            raise RuntimeError("마이스누에서 평가 학기를 받아오지 못했어. 연도와 학기를 직접 줘.")
        label = mysnu._TERM_CODES.get((shtm, deta), ("", 0))[0] or _s(row.get("shtmDetaShtmFgNm"))
    return {"year": y, "term": label, "shtmFg": shtm, "detaShtmFg": deta, "systemFg": system_fg or "U000100001"}


def _term_body(t: dict[str, Any]) -> dict[str, Any]:
    return {
        "strBdegrSystemFg": t["systemFg"],
        "strSystemFg": t["systemFg"],
        "strSchyy": str(t["year"]),
        "strShtmDetaShtmFg": t["shtmFg"] + t["detaShtmFg"],
        "strOpenSchyy": str(t["year"]),
        "strOpenShtmFg": t["shtmFg"],
        "strOpenDetaShtmFg": t["detaShtmFg"],
    }


def _rounds(c: Any, t: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        rows = _rows(
            c.call(
                _APPR + "findUniCommonSchaffScheChasuList.action",
                {"SNU": {k: v for k, v in _term_body(t).items() if k in ("strSystemFg", "strOpenSchyy", "strOpenShtmFg", "strOpenDetaShtmFg")}},
                PGM_LECTURE_EVAL,
            ),
            "GRD_COUR504",
        )
    except sso.SESSION_ERRORS:
        raise
    except Exception:
        rows = []
    return [
        {
            "type": EVAL_TYPES.get(_s(r.get("ltApprTypeFg")), _s(r.get("ltApprTypeFg"))),
            "type_code": _s(r.get("ltApprTypeFg")),
            "title": _s(r.get("ltApprSmryCtnt")),
            "from": _yyyymmdd(r.get("ltApprFrDt")),
            "to": _yyyymmdd(r.get("ltApprToDt")),
            "results_public": _s(r.get("ltApprRsltPubcYn")) == "Y",
        }
        for r in rows
    ]


def _lecture_targets(c: Any, t: dict[str, Any], type_codes: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for code in type_codes:
        body = {**_term_body(t), "strLtApprTypeFg": code}
        for r in _rows(c.call(_APPR + "findLtApprRunRegStdTarSbjt.action", {"SNU": body}, PGM_LECTURE_EVAL), "GRD_COUR504"):
            r.setdefault("ltApprTypeFg", code)
            out.append(r)
    return out


def _lecture_target_public(r: dict[str, Any]) -> dict[str, Any]:
    code = _s(r.get("ltApprTypeFg"))
    return {
        "course_key": f"{_s(r.get('sbjtCd'))}-{_s(r.get('ltNo'))}" + ("" if code == REGULAR_EVAL else "/mid"),
        "course_code": _s(r.get("sbjtCd")),
        "section": _s(r.get("ltNo")),
        "title": _s(r.get("sbjtNm")),
        "category": _s(r.get("openSubmattFgNm")),
        "instructor": _s(r.get("persNm")),
        "eval_type": EVAL_TYPES.get(code, code),
        "regular": code == REGULAR_EVAL,
        "answered": _s(r.get("apprYn")) == "Y",
        "confirmed": _s(r.get("ltApprFxdYn")) == "Y",
        "open_now": _s(r.get("ltApprFlag")) != "N",
    }


def _ta_targets(c: Any, t: dict[str, Any]) -> list[dict[str, Any]]:
    body = _term_body(t)
    body.pop("strSystemFg", None)
    return _rows(c.call(_APPR + "findLtAssistApprStdTarSbjt.action", {"SNU": body}, PGM_TA_EVAL), "GRD_COUR623")


def _ta_target_public(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "course_key": f"{_s(r.get('sbjtNo'))}-{_s(r.get('ltNo'))}#{_s(r.get('ltAssistInptSeq'))}",
        "course_code": _s(r.get("sbjtNo")),
        "section": _s(r.get("ltNo")),
        "title": _s(r.get("sbjtNm")),
        "category": _s(r.get("openSubmattFgNm")),
        "instructor": _s(r.get("persNm")),
        "ta_name": _s(r.get("stunoNm")),
        "answered": _s(r.get("apprYn")) == "Y",
        "open_now": _s(r.get("ltApprFlag")) != "N",
    }


def _pick_target(rows: list[dict[str, Any]], course: str, public: Any) -> dict[str, Any]:
    want = _s(course).lower()
    if not want:
        raise security.InputValidationError("평가할 과목(course)을 줘: 과목명, 교과목번호 또는 course_key.")
    pubs = [(r, public(r)) for r in rows]
    for key in ("course_key",):
        hit = [p for p in pubs if p[1][key].lower() == want]
        if len(hit) == 1:
            return hit[0][0]
    hit = [p for p in pubs if p[1]["course_code"].lower() == want or p[1]["title"].lower() == want]
    if len(hit) != 1:
        hit = [p for p in pubs if want in p[1]["title"].lower() or want in p[1]["course_code"].lower()] if len(hit) == 0 else hit
    if len(hit) > 1:
        live = [p for p in hit if p[1]["open_now"]]
        if len(live) == 1:
            hit = live
        elif len({p[1]["course_key"].split("/")[0] for p in hit}) == 1:
            reg = [p for p in hit if p[1].get("regular")]
            if len(reg) == 1:
                hit = reg  # same course in two rounds, none open: the regular one
    if len(hit) == 1:
        return hit[0][0]
    if not hit:
        raise security.InputValidationError(f"'{course}'에 맞는 평가 대상 과목이 없어.")
    names = ", ".join(f"{p[1]['title']} [{p[1]['course_key']}] {p[1].get('eval_type', '')}".strip() for p in hit[:6])
    raise security.InputValidationError(f"'{course}'에 맞는 과목이 여러 개야. course_key로 지정해 줘: {names}")


# ---------------------------------------------------------------------------
# Question sheets
# ---------------------------------------------------------------------------


def _label(text: str) -> str:
    m = re.match(r"\s*([0-9]+(?:-[0-9]+)?)\.", text or "")
    return m.group(1) if m else ""


def _lecture_sheet(c: Any, target: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Raw objective/short rows and raw free-text rows, in page order."""
    base = {**target, "strSystemFg": _s(target.get("bdegrSystemFg")) or "U000100001"}
    groups = list(_COMMON_GROUPS)
    for f in ("chrtznFldFg", "chrtznFld2Fg", "chrtznFld3Fg"):
        g = _SPECIAL_GROUPS.get(_s(target.get(f)))
        if g and g not in groups:
            groups.append(g)
    obj: list[dict[str, Any]] = []
    for g in groups:
        rows = _rows(c.call(_APPR + "findLtApprRunRegStdCommQuesSel.action", {"SNU": {**base, "strGbn": g}}, PGM_LECTURE_EVAL), "GRD_COUR507_1")
        obj.extend(rows)
    free = _rows(c.call(_APPR + "findLtApprRunRegStdFree.action", {"SNU": target}, PGM_LECTURE_EVAL), "GRD_COUR507_2")
    return obj, free


def _lecture_questions(obj: list[dict[str, Any]], free: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    n = 0
    for r in obj:
        n += 1
        text = _s(r.get("ltApprPrblCtnt"))
        rt = REPLY_TYPES.get(_s(r.get("ltApprReplyTypeFg")), {})
        q: dict[str, Any] = {
            "key": f"q{n}",
            "label": _label(text),
            "group": _s(r.get("cmmnPrblDetaFldFgNm")) or _s(r.get("ltApprPrblTypeNm")),
            "text": text,
        }
        if _s(r.get("persNoYn")) == "Y" and _s(r.get("persNoNm")):
            q["about_instructor"] = _s(r.get("persNoNm"))
        if rt.get("text"):
            q.update(answer_type="text", max_chars=MAX_TEXT, answer=_s(r.get("ltApprSbjtvPrblReplyCtnt")) or None)
        else:
            sc = _int(r.get("ltApprObjtPrblApprScor"))
            q.update(
                answer_type="scale",
                choices={str(k): v for k, v in (rt.get("choices") or TA_SCALE).items()},
                required_nonzero=bool(rt.get("required", True)),
                answer=sc if sc is not None and (sc != 0 or not rt.get("required", True)) else None,
            )
        out.append(q)
    for r in free:
        n += 1
        text = _s(r.get("ltApprPrblCtnt"))
        out.append(
            {
                "key": f"q{n}",
                "label": _label(text),
                "group": "서술형",
                "text": text,
                "answer_type": "text",
                "max_chars": MAX_TEXT,
                "answer": _s(r.get("ltApprSbjtvPrblReplyCtnt")) or None,
            }
        )
    return out


def _ta_sheet(c: Any, target: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    base = {**target, "strSystemFg": "U000100001"}
    obj = _rows(c.call(_APPR + "findLtAssistApprStdCommQuesSel.action", {"SNU": base}, PGM_TA_EVAL), "GRD_COUR631_1")
    free = _rows(c.call(_APPR + "findLtAssistApprStdFree.action", {"SNU": base}, PGM_TA_EVAL), "GRD_COUR631_2")
    return obj, free


def _ta_questions(obj: list[dict[str, Any]], free: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    n = 0
    for r in obj:
        n += 1
        text = _s(r.get("ltAssistApprKorCtnt"))
        sc = _int(r.get("ltAssistApprObjtScor"))
        out.append(
            {
                "key": f"q{n}",
                "label": _label(text) or str(_int(r.get("ltAssistApprPrblSeq")) or n),
                "group": "객관식",
                "text": text,
                "answer_type": "scale",
                "choices": {str(k): v for k, v in TA_SCALE.items()},
                "required_nonzero": True,
                "answer": sc if sc else None,
            }
        )
    for r in free:
        n += 1
        text = _s(r.get("ltAssistApprKorCtnt") or r.get("ltAssistApprPrblCtnt"))
        out.append(
            {
                "key": f"q{n}",
                "label": _label(text) or str(_int(r.get("ltAssistApprPrblSeq")) or n),
                "group": "서술형",
                "text": text,
                "answer_type": "text",
                "max_chars": MAX_TEXT,
                # The TA page checks only the length of these answers, never that they are filled in.
                "optional": True,
                "answer": _s(r.get("ltAssistApprSbjtvCtnt")) or None,
            }
        )
    return out


def _clean(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _clean(x) for k, x in v.items() if k.lower() not in _PRIVATE_KEYS}
    if isinstance(v, list):
        return [_clean(x) for x in v]
    return v


# ---------------------------------------------------------------------------
# Public reads
# ---------------------------------------------------------------------------


def _kind(kind: str) -> str:
    k = _s(kind).lower() or "lecture"
    if k in ("lecture", "강의", "강의평가"):
        return "lecture"
    if k in ("ta", "조교", "강의조교", "조교평가"):
        return "ta"
    raise security.InputValidationError("kind는 lecture(강의평가) 또는 ta(강의조교 평가)야.")


def mysnu_lecture_eval(
    *, kind: str = "lecture", year: int | None = None, term: str = "", course: str = "", client: Any = None
) -> dict[str, Any]:
    """Evaluation round, courses to evaluate, and (with `course`) the question sheet."""
    k = _kind(kind)
    c = _client(client)
    if k == "lecture":
        t = _term_ctx(c, year=year, term=term, buss_cd="F0135", pgm=PGM_LECTURE_EVAL)
        rounds = _rounds(c, t)
        rows = _lecture_targets(c, t, list(EVAL_TYPES))
        targets = [_lecture_target_public(r) for r in rows]
    else:
        t = _term_ctx(c, year=year, term=term, buss_cd="F0149", pgm=PGM_TA_EVAL)
        rounds = []
        rows = _ta_targets(c, t)
        targets = [_ta_target_public(r) for r in rows]
    head = {
        "ok": True,
        "kind": k,
        "kind_label": "강의평가" if k == "lecture" else "강의조교 평가",
        "term": mysnu._term_text(t["year"], t["term"]),
        "rounds": rounds,
    }
    if not _s(course):
        open_ = [x for x in targets if x["open_now"] and not x.get("confirmed") and not x["answered"]]
        msg = ""
        if not targets:
            msg = f"{head['term']}에 {head['kind_label']} 대상 과목이 없어."
        elif not any(x["open_now"] for x in targets):
            msg = "평가 기간이 아니라서 지금은 볼 수만 있어."
        return {**head, "targets": targets, "count": len(targets), "to_do": len(open_), "message": msg}
    pub = _lecture_target_public if k == "lecture" else _ta_target_public
    target = _pick_target(rows, course, pub)
    obj, free = (_lecture_sheet if k == "lecture" else _ta_sheet)(c, target)
    qs = (_lecture_questions if k == "lecture" else _ta_questions)(obj, free)
    tp = pub(target)
    return {
        **head,
        "target": tp,
        "questions": qs,
        "question_count": len(qs),
        "unanswered": [q["key"] for q in qs if q.get("answer") in (None, "")],
        "editable": tp["open_now"] and not tp.get("confirmed"),
        "answer_help": "답은 {문항 key: 점수(0~5) 또는 글} 로 줘. 점수 뜻은 각 문항 choices에 있어.",
    }


# ---------------------------------------------------------------------------
# Submit
# ---------------------------------------------------------------------------


def _coerce_score(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"\s*[0-5]\s*", v):
        return int(v)
    return None


def _eval_fields(kind: str, row: dict[str, Any], free_row: bool) -> str:
    if kind == "lecture":
        if free_row or _s(row.get("ltApprReplyTypeFg")) == "U04A900007":
            return "ltApprSbjtvPrblReplyCtnt"
        return "ltApprObjtPrblApprScor"
    return "ltAssistApprSbjtvCtnt" if free_row else "ltAssistApprObjtScor"


def _eval_norm(v: Any, text: bool) -> str:
    if v is None:
        return ""
    if text:
        return _s(v) if not isinstance(v, str) else v.strip()
    n = _int(v)
    return "" if n is None else str(n)


def _eval_changed(kind: str, obj: list[dict[str, Any]], free: list[dict[str, Any]], values: list[Any]) -> list[bool]:
    out = []
    for i, r in enumerate(list(obj) + list(free)):
        field = _eval_fields(kind, r, i >= len(obj))
        text = field in ("ltApprSbjtvPrblReplyCtnt", "ltAssistApprSbjtvCtnt")
        out.append(values[i] not in (None, "") and _eval_norm(values[i], text) != _eval_norm(r.get(field), text))
    return out


def _eval_save_body(kind: str, obj: list[dict[str, Any]], free: list[dict[str, Any]], values: list[Any]) -> dict[str, Any]:
    """The save body the evaluation page builds (LtApprRunReg / LtAssistAppr btn_save).

    Each grid sends `getChangedAllDataList()`: only the rows the student changed, as read, with the new
    value as a string (a ticked box's value or the textarea text) and `rowStatus: "update"`. A grid with no
    changed row is left out, and with no change at all the page sends nothing ("변경된 데이터가 없습니다").
    """
    changed = _eval_changed(kind, obj, free, values)
    rows1: list[dict[str, Any]] = []
    rows2: list[dict[str, Any]] = []
    for i, r in enumerate(list(obj) + list(free)):
        if not changed[i]:
            continue
        free_row = i >= len(obj)
        row = dict(r)
        row[_eval_fields(kind, r, free_row)] = str(values[i])
        if row.get("rowStatus") != "insert":
            row["rowStatus"] = "update"
        (rows2 if free_row else rows1).append(row)
    names = ("GRD_COUR507_1", "GRD_COUR507_2") if kind == "lecture" else ("GRD_COUR631_1", "GRD_COUR631_2")
    body: dict[str, Any] = {}
    if rows1:
        body[names[0]] = rows1
    if rows2:
        body[names[1]] = rows2
    return body


def mysnu_lecture_eval_submit(
    course: str,
    *,
    answers: dict[str, Any] | None = None,
    default_score: int | None = None,
    confirm: bool = False,
    kind: str = "lecture",
    eval_type: str = "",
    year: int | None = None,
    term: str = "",
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """Answer (save) one course evaluation; `confirm=True` also confirms a regular lecture evaluation."""
    k = _kind(kind)
    c = _client(client)
    if k == "lecture":
        t = _term_ctx(c, year=year, term=term, buss_cd="F0135", pgm=PGM_LECTURE_EVAL)
        codes = list(EVAL_TYPES)
        et = _s(eval_type).lower()
        if et:
            codes = [REGULAR_EVAL] if et in ("regular", "정기", "기말", REGULAR_EVAL.lower()) else ["U040200002"]
        rows = _lecture_targets(c, t, codes)
        target = _pick_target(rows, course, _lecture_target_public)
        tp = _lecture_target_public(target)
        obj, free = _lecture_sheet(c, target)
        qs = _lecture_questions(obj, free)
    else:
        if confirm:
            raise security.InputValidationError("강의조교 평가에는 확정 단계가 없어. 저장하면 끝이야.")
        t = _term_ctx(c, year=year, term=term, buss_cd="F0149", pgm=PGM_TA_EVAL)
        rows = _ta_targets(c, t)
        target = _pick_target(rows, course, _ta_target_public)
        tp = _ta_target_public(target)
        obj, free = _ta_sheet(c, target)
        qs = _ta_questions(obj, free)
    if default_score is not None and (isinstance(default_score, bool) or not isinstance(default_score, int) or not 1 <= default_score <= 5):
        raise security.InputValidationError("default_score는 1~5 사이 숫자야.")
    given = dict(answers or {})
    by_key = {q["key"]: q for q in qs}
    _lc: dict[str, int] = {}
    for q in qs:
        if q.get("label"):
            _lc[q["label"]] = _lc.get(q["label"], 0) + 1
    by_label = {q["label"]: q for q in qs if q.get("label") and _lc[q["label"]] == 1}
    problems: list[str] = []
    filled: dict[str, Any] = {}
    for raw_key, val in given.items():
        kk = _s(raw_key)
        q = by_key.get(kk) or by_label.get(kk)
        if not q:
            problems.append(f"'{kk}' 문항을 찾지 못했어.")
            continue
        if q["answer_type"] == "text":
            txt = _s(val) if not isinstance(val, str) else val.strip()
            if not txt:
                problems.append(f"{q['key']}: 글이 비어 있어.")
            elif _js_len(txt) > MAX_TEXT:
                problems.append(f"{q['key']}: 글은 {MAX_TEXT}자까지야 (지금 {_js_len(txt)}자).")
            filled[q["key"]] = txt
        else:
            sc = _coerce_score(val)
            if sc is None or str(sc) not in q["choices"]:
                problems.append(f"{q['key']}: 점수는 {', '.join(sorted(q['choices'], reverse=True))} 중 하나야.")
            else:
                filled[q["key"]] = sc
    final: dict[str, Any] = {}
    missing: list[str] = []
    for q in qs:
        v = filled.get(q["key"], q.get("answer"))
        if v in (None, "") and q["answer_type"] == "scale" and default_score is not None:
            v = default_score
        if v in (None, "") and q.get("optional"):
            pass
        elif v in (None, "") or (q["answer_type"] == "scale" and v == 0 and q.get("required_nonzero")):
            missing.append(q["key"])
        final[q["key"]] = v
    if not tp["open_now"]:
        problems.append("지금은 평가 기간이 아니야.")
    if tp.get("confirmed"):
        problems.append("이미 확정한 평가라 고칠 수 없어.")
    if missing:
        problems.append("모든 문항에 답해야 저장돼. 빈 문항: " + ", ".join(missing))
    if confirm and not tp.get("regular"):
        problems.append("확정은 정기(기말) 강의평가에만 있어.")
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "kind": k,
        "term": mysnu._term_text(t["year"], t["term"]),
        "target": tp,
        "answers": [
            {"key": q["key"], "label": q.get("label"), "text": q["text"][:80], "answer": final[q["key"]],
             **({"meaning": q["choices"].get(str(final[q["key"]]))} if q["answer_type"] == "scale" and final[q["key"]] is not None else {})}
            for q in qs
        ],
        "confirm": bool(confirm),
        "problems": problems,
    }
    if problems:
        result.update(ok=False, status="not_allowed", message="이대로는 저장할 수 없어. 아무것도 보내지 않았어.")
        return result
    body = _eval_save_body(k, obj, free, [final[q["key"]] for q in qs])
    result["verified"] = False
    result["verify_note"] = UNVERIFIED_NOTE
    result["changed_questions"] = [
        q["key"] for q, changed in zip(qs, _eval_changed(k, obj, free, [final[q["key"]] for q in qs])) if changed
    ]
    if not execute:
        extra = " 그리고 확정해 (확정하면 더는 못 고쳐)" if confirm else ""
        if not body:
            msg = "바뀐 답이 없어서 저장할 건 없어." + (" 확정만 할 수 있어." if confirm else "")
            result.update(status="preview", message=msg + " 아직 아무것도 보내지 않았어.")
            return result
        result.update(
            status="preview",
            message=f"평가를 저장할 준비가 됐어{extra}. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 보내.",
        )
        return result

    # The page sends only the rows whose answer changed, and nothing at all when no answer changed.
    if not body and not confirm:
        result.update(status="unchanged", message="바뀐 답이 없어서 아무것도 보내지 않았어.")
        return result
    if k == "lecture":
        if body:
            c.call(_APPR + "saveLtApprRunRegStd.action", body, PGM_LECTURE_EVAL)
        after = [_lecture_target_public(r) for r in _lecture_targets(c, t, [_s(target.get("ltApprTypeFg"))])]
    else:
        c.call(_APPR + "saveLtAssistApprStd.action", body, PGM_TA_EVAL)
        after = [_ta_target_public(r) for r in _ta_targets(c, t)]
    now = next((x for x in after if x["course_key"] == tp["course_key"]), None)
    result.update(executed=bool(body), status="saved" if body else "unchanged", target=now or tp)
    if now is not None and not now["answered"]:
        result.update(ok=False, status="unverified", message="저장 요청은 보냈는데 다시 읽어 보니 아직 '미평가'로 나와. 마이스누 화면에서 확인해 줘.")
        return result
    if confirm:
        fresh = next(
            (r for r in _lecture_targets(c, t, [REGULAR_EVAL]) if _lecture_target_public(r)["course_key"] == tp["course_key"]),
            None,
        )
        if fresh is None:
            result.update(ok=False, status="saved_not_confirmed", message="저장은 했는데 확정할 과목을 다시 찾지 못해 확정은 안 했어.")
            return result
        # 개별확정 (btn_confirm): the selected list row exactly as the list returned it.
        c.call(_APPR + "fixLtApprRunRegStd.action", {"GRD_COUR504": [fresh]}, PGM_LECTURE_EVAL)
        result["executed"] = True
        done = next(
            (_lecture_target_public(r) for r in _lecture_targets(c, t, [REGULAR_EVAL]) if _lecture_target_public(r)["course_key"] == tp["course_key"]),
            None,
        )
        result["target"] = done or result["target"]
        if not (done and done["confirmed"]):
            result.update(ok=False, status="saved_not_confirmed", message="저장은 했는데 확정은 확인되지 않았어. 마이스누 화면에서 확인해 줘.")
            return result
        result.update(status="confirmed", message="평가를 저장하고 확정했어.")
        return result
    result["message"] = "평가를 저장했어." + (" 정기 강의평가는 확정까지 해야 끝나 (`confirm=true`)." if tp.get("regular") else "")
    return result


# ---------------------------------------------------------------------------
# Course surveys (강좌설문)
# ---------------------------------------------------------------------------

_SURVEY_TYPES = {"U001900001": "single", "U001900003": "multi", "U001900002": "text"}


def _survey_public(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "survey_id": _s(r.get("surveySeq")),
        "title": _s(r.get("surveyKorTtl")),
        "type": _s(r.get("surveyTypeFgNm")),
        "from": f"{_yyyymmdd(r.get('frDt'))} {_s(r.get('frHour'))}".strip(),
        "to": f"{_yyyymmdd(r.get('toDt'))} {_s(r.get('toHour'))}".strip(),
        "open_now": _s(r.get("surveyDtYn")) == "Y",
        "answered": (_int(r.get("surveyCnt")) or 0) > 0,
    }


def _survey_list(c: Any, title: str = "") -> list[dict[str, Any]]:
    return _rows(c.call(_SRVY + "findSrvyListInq.action", {"SNU": {"strSurveyTtl": _s(title)}}, PGM_SURVEY), "GRD_COMM401")


def _survey_sheet(c: Any, seq: str) -> list[dict[str, Any]]:
    """Questions in the order the answer page (SrvyRsch) lays them out: GRD_COMM402 as returned, each
    question's choices in GRD_COMM403 order. `_reply` keeps the first choice's raw replySectNo, which the
    page sends as the choice of a free-text question."""
    d = c.call(_SRVY + "findSrvyRsch.action", {"SNU": {"strSurveySeq": seq}}, PGM_SURVEY)
    choices: dict[str, list[dict[str, Any]]] = {}
    for ch in _rows(d, "GRD_COMM403"):
        choices.setdefault(_s(ch.get("prblNo")), []).append(ch)
    qs = []
    for q in _rows(d, "GRD_COMM402"):
        pn = _s(q.get("prblNo"))
        first = choices.get(pn, [])[:1]
        qs.append(
            {
                "question_no": pn,
                "order": _s(q.get("dispOrd")),
                "_reply": first[0].get("replySectNo") if first else None,
                "text": mysnu._strip_html(q.get("prblCtnt"), 600),
                "type": _SURVEY_TYPES.get(_s(q.get("prblTypeFg")), "single"),
                "required": _s(q.get("neceYn")) == "Y",
                "choices": [
                    {"no": _s(ch.get("replySectNo")), "text": mysnu._strip_html(ch.get("replySectCtnt"), 300), "other_text": _s(ch.get("etcItemYn")) == "Y"}
                    for ch in choices.get(pn, [])
                ],
            }
        )
    return qs


def _pick_survey(rows: list[dict[str, Any]], survey: str) -> dict[str, Any]:
    want = _s(survey)
    pubs = [(r, _survey_public(r)) for r in rows]
    hit = [p for p in pubs if p[1]["survey_id"] == want] or [p for p in pubs if want and want.lower() in p[1]["title"].lower()]
    if len(hit) == 1:
        return hit[0][0]
    if not hit:
        raise security.InputValidationError(f"'{survey}'에 맞는 설문이 없어.")
    raise security.InputValidationError("설문이 여러 개 맞아. survey_id로 지정해 줘: " + ", ".join(f"{p[1]['title']} ({p[1]['survey_id']})" for p in hit[:6]))


def mysnu_surveys(*, survey: str = "", client: Any = None) -> dict[str, Any]:
    """Course surveys on mySNU, or one survey's questions."""
    c = _client(client)
    rows = _survey_list(c)
    if not _s(survey):
        items = [_survey_public(r) for r in rows]
        return {"ok": True, "surveys": items, "count": len(items), "message": "" if items else "지금 마이스누에 올라온 강좌설문이 없어."}
    r = _pick_survey(rows, survey)
    sp = _survey_public(r)
    qs = [{k: v for k, v in q.items() if not k.startswith("_")} for q in _survey_sheet(c, sp["survey_id"])]
    return {"ok": True, "survey": sp, "questions": qs,
            "answer_help": "답은 {문항번호: 보기번호 | [보기번호,...] | 글 | {\"choice\": 보기번호, \"other\": 기타 내용}} 로 줘."}


def mysnu_survey_submit(survey: str, *, answers: dict[str, Any] | None = None, execute: bool = False, client: Any = None) -> dict[str, Any]:
    """Answer a course survey. Preview unless `execute=True`."""
    c = _client(client)
    r = _pick_survey(_survey_list(c), survey)
    sp = _survey_public(r)
    qs = _survey_sheet(c, sp["survey_id"])
    given = {str(k).strip(): v for k, v in (answers or {}).items()}
    problems: list[str] = []
    rows: list[dict[str, Any]] = []
    known = {q["question_no"] for q in qs}
    for k in given:
        if k not in known:
            problems.append(f"'{k}' 문항이 이 설문에 없어.")
    # Built as SrvyRsch.save() does: walk the page in order and take every checked radio/checkbox and
    # EVERY textarea (an unanswered free-text question still goes, with empty text).
    for q in qs:
        v = given.get(q["question_no"])
        label = q.get("order") or q["question_no"]
        if q["type"] == "text":
            txt = "" if v is None else (v.strip() if isinstance(v, str) else _s(v))
            if not txt and q["required"]:
                problems.append(f"{label}번은 꼭 답해야 해.")
            if q["_reply"] is None:
                problems.append(f"{label}번 서술형 문항에 답항 정보가 없어 화면처럼 보낼 수 없어.")
                continue
            rows.append({"prblNo": q["question_no"], "replySectNo": q["_reply"], "stateReplyCtnt": txt, "etcReplyCtnt": ""})
            continue
        if v in (None, "", []):
            if q["required"]:
                problems.append(f"{label}번은 꼭 답해야 해.")
            continue
        choice_nos = {ch["no"]: ch for ch in q["choices"]}
        picks = v if isinstance(v, list) else [v]
        picked: dict[str, str] = {}
        for p in picks:
            other = ""
            if isinstance(p, dict):
                other = _s(p.get("other"))
                p = p.get("choice")
            no = _s(p)
            ch = choice_nos.get(no)
            if not ch:
                problems.append(f"{label}번에 {no}번 보기가 없어.")
                continue
            if other and not ch["other_text"]:
                problems.append(f"{label}번 {no}번 보기는 기타 내용을 받지 않아.")
            picked[no] = other or picked.get(no, "")
        if q["type"] == "single" and len(picked) > 1:
            problems.append(f"{label}번은 하나만 고를 수 있어.")
            continue
        for ch in q["choices"]:  # page order, one row per ticked box
            if ch["no"] in picked:
                etc = picked[ch["no"]] if ch["other_text"] else ""
                rows.append({"prblNo": q["question_no"], "replySectNo": ch["no"], "stateReplyCtnt": "", "etcReplyCtnt": etc})
    if not sp["open_now"]:
        problems.append("지금은 설문 기간이 아니야.")
    if sp["answered"]:
        problems.append("이미 응답한 설문이라 다시 낼 수 없어.")
    result: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "survey": sp,
        "answers": rows,
        "problems": problems,
        "verified": False,
        "verify_note": UNVERIFIED_NOTE,
    }
    if problems:
        result.update(ok=False, status="not_allowed", message="이대로는 낼 수 없어. 아무것도 보내지 않았어.")
        return result
    if not execute:
        result.update(status="preview", message="설문 답을 낼 준비가 됐어. 아직 아무것도 보내지 않았어. \ue000execute=true\ue001로 부르면 실제로 내.")
        return result
    # The page adds rowStatus "insert" to each row, then sets surveySeq on every row as a string.
    body = [{**row, "rowStatus": "insert", "surveySeq": sp["survey_id"]} for row in rows]
    c.call(_SRVY + "saveSrvyRsch.action", {"MSV_COMM404": body}, PGM_SURVEY)
    again = next((_survey_public(x) for x in _survey_list(c) if _s(x.get("surveySeq")) == sp["survey_id"]), None)
    result.update(executed=True, status="submitted", survey=again or sp, message="설문 답을 냈어.")
    if again is not None and not again["answered"]:
        result.update(ok=False, status="unverified", message="답을 보냈는데 다시 읽어 보니 응답 기록이 안 보여. 마이스누 화면에서 확인해 줘.")
    return result


def public_view(data: Any) -> Any:
    """Drop student/staff numbers from any raw SHINE structure (used by tests and debug output)."""
    return _clean(data)
