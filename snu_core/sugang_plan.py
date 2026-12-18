"""
Course planning helpers for 수강신청 (`snu sugang plan`, `snu sugang history`).

- `parse_schedule` / `find_clashes`: read catalog schedule text like `월(09:30~10:45) 수(09:30~10:45)` and
  find overlapping meetings between picked courses.
- `sugang_plan` (public): look up each picked course in the catalog, add up credits against a credit cap,
  list timetable clashes, full sections and prerequisites.
- `sugang_history_check` (personal): compare the picked courses with the student's own mySNU grades to
  flag courses already taken, whether a retake is allowed, and prerequisites not taken yet.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from . import mysnu, security, sugang

DAYS = "월화수목금토일"
_SLOT_RE = re.compile(r"([월화수목금토일])\s*\(\s*(\d{1,2}):(\d{2})\s*~\s*(\d{1,2}):(\d{2})\s*\)")

DEFAULT_CREDIT_CAP = 18
MAX_PLAN_COURSES = 15

# Undergraduate retake rule: only C+ or below (and F) may be retaken; a retake grade is capped at A0.
RETAKE_ALLOWED_GRADES = {"C+", "C0", "C", "C-", "D+", "D0", "D", "D-", "F"}
_PASS_GRADES = {"S", "P"}


def _hhmm(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def parse_schedule(text: str) -> list[dict[str, Any]]:
    """`월(09:30~10:45) 수(09:30~10:45)` -> `[{"day": "월", "start": "09:30", "end": "10:45", ...}, ...]`."""
    slots: list[dict[str, Any]] = []
    for m in _SLOT_RE.finditer(text or ""):
        start = int(m.group(2)) * 60 + int(m.group(3))
        end = int(m.group(4)) * 60 + int(m.group(5))
        if end <= start or end > 24 * 60:
            continue
        slots.append({"day": m.group(1), "start": _hhmm(start), "end": _hhmm(end), "start_min": start, "end_min": end})
    return slots


def find_clashes(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`items`: `[{"label": str, "slots": [...]}, ...]` -> every overlapping pair of meetings."""
    clashes: list[dict[str, Any]] = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            for sa in a.get("slots") or []:
                for sb in b.get("slots") or []:
                    if sa["day"] != sb["day"]:
                        continue
                    lo = max(sa["start_min"], sb["start_min"])
                    hi = min(sa["end_min"], sb["end_min"])
                    if lo < hi:
                        clashes.append({
                            "a": a["label"],
                            "b": b["label"],
                            "day": sa["day"],
                            "overlap": f"{_hhmm(lo)}~{_hhmm(hi)}",
                            "minutes": hi - lo,
                        })
    return clashes


def _clean_specs(courses: Any) -> list[str]:
    if isinstance(courses, str):
        courses = [c for c in re.split(r"[,\n]", courses)]
    if not isinstance(courses, list):
        raise security.InputValidationError("과목 목록(`courses`)은 문자열 목록이어야 해.")
    out: list[str] = []
    for c in courses:
        if not isinstance(c, str):
            raise security.InputValidationError("과목 목록(`courses`)의 항목은 문자열이어야 해.")
        c = c.strip()
        if not c:
            continue
        if len(c) > 120:
            raise security.InputValidationError("과목 하나는 120자 이하로 적어 줘.")
        if c not in out:
            out.append(c)
    if not out:
        raise security.InputValidationError("확인할 과목을 하나 이상 줘 (예: `4190.101(001)`, `M1522.000600`).")
    if len(out) > MAX_PLAN_COURSES:
        raise security.InputValidationError(f"한 번에 {MAX_PLAN_COURSES}과목까지 확인할 수 있어.")
    return out


def _lookup_course(spec: str, *, year: int | None, semester: str) -> dict[str, Any]:
    """Find one section in the catalog. Returns `{"course": row}` or `{"candidates": [...]}` / `{"error": str}`."""
    parsed, section, is_code = sugang._parse_course_spec(spec)
    res = sugang.sugang_search(spec, year=year, semester=semester, limit=30)
    rows = res.get("courses") or []
    if is_code:
        rows = [r for r in rows if r["course_code"].upper() == parsed.upper()]
    if section:
        rows = [r for r in rows if r["section"] == section]
    meta = {"year": res.get("year"), "semester_label": res.get("semester_label")}
    if len(rows) == 1:
        return {"course": rows[0], **meta}
    if not rows:
        return {"error": f"'{spec}' 강좌를 {meta['year']}학년도 {meta['semester_label']} 수강편람에서 못 찾았어.", **meta}
    cands = [
        {
            "spec": f"{r['course_code']}({r['section']})",
            "title": r["title"],
            "professor": r["professor"],
            "schedule": r["schedule"],
        }
        for r in rows[:10]
    ]
    return {"candidates": cands, **meta}


def sugang_plan(
    courses: Any,
    *,
    year: int | None = None,
    semester: str = "",
    credit_cap: int = DEFAULT_CREDIT_CAP,
    with_prerequisites: bool = True,
    _syllabus: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Check a set of picked courses: credits vs cap, timetable clashes, full sections, prerequisites."""
    specs = _clean_specs(courses)
    if isinstance(credit_cap, bool) or not isinstance(credit_cap, int) or not (1 <= credit_cap <= 40):
        raise security.InputValidationError("학점 상한(`credit_cap`)은 1~40 사이의 정수여야 해.")
    syllabus_fn = _syllabus or sugang.sugang_syllabus

    picked: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    terms: set[tuple[Any, Any]] = set()
    for spec in specs:
        hit = _lookup_course(spec, year=year, semester=semester)
        terms.add((hit.get("year"), hit.get("semester_label")))
        if "course" not in hit:
            item = {"spec": spec}
            if "candidates" in hit:
                item["reason"] = "분반이 여러 개라 하나를 골라야 해 (`과목번호(분반)` 형식)."
                item["candidates"] = hit["candidates"]
            else:
                item["reason"] = hit.get("error", "강좌를 찾지 못했어.")
            unresolved.append(item)
            continue
        c = hit["course"]
        entry: dict[str, Any] = {
            "spec": f"{c['course_code']}({c['section']})",
            "title": c["title"],
            "professor": c["professor"],
            "department": c["department"],
            "classification": c["classification"],
            "credits": c["credits"],
            "schedule": c["schedule"],
            "slots": [{k: s[k] for k in ("day", "start", "end")} for s in parse_schedule(c["schedule"])],
            "enrolled": c["enrolled"],
            "quota": c["quota"],
            "remaining_seats": c["remaining_seats"],
            "cart_count": c["cart_count"],
            "is_full": c["is_full"],
            "semester_label": hit.get("semester_label"),
            "year": hit.get("year"),
        }
        if with_prerequisites:
            try:
                syl = syllabus_fn(
                    c["course_code"], section=c["section"], year=hit.get("year"), semester=semester
                )
                pre = ((syl or {}).get("overview") or {}).get("prerequisite") or ""
                if pre:
                    entry["prerequisite"] = pre
            except Exception:
                entry["prerequisite_unknown"] = True
        picked.append(entry)

    clash_items = [{"label": p["spec"], "slots": parse_schedule(p["schedule"])} for p in picked]
    clashes = find_clashes(clash_items)
    total = sum(p["credits"] for p in picked if isinstance(p["credits"], (int, float)))
    total = int(total) if float(total).is_integer() else round(total, 1)

    warnings: list[str] = []
    if total > credit_cap:
        warnings.append(f"학점 합계 {total}학점이 상한 {credit_cap}학점을 넘어.")
    for p in picked:
        if p["is_full"]:
            warnings.append(f"{p['spec']} {p['title']}: 지금 정원이 다 찼어 ({p['enrolled']}/{p['quota']}).")
        if not p["slots"]:
            warnings.append(f"{p['spec']} {p['title']}: 수강편람에 수업 시간이 아직 없어서 시간 겹침을 확인하지 못했어.")
    if len({t for t in terms if t[0] is not None}) > 1:
        warnings.append("과목들이 서로 다른 학기에서 찾아졌어. `year`와 `semester`를 정해서 다시 확인해 줘.")

    out: dict[str, Any] = {
        "ok": True,
        "courses": picked,
        "course_count": len(picked),
        "total_credits": total,
        "credit_cap": credit_cap,
        "over_cap": total > credit_cap,
        "clashes": clashes,
        "has_clash": bool(clashes),
        "warnings": warnings,
        "notes": [
            "학점 상한은 보통 학기당 18학점이고, 직전 두 정규학기 평점이 3.3 이상이면 21학점까지 신청할 수 있어(단과대학마다 기준이 달라). 계절학기 상한은 따로 정해져 있어.",
            "학부 재수강은 C+ 이하(F 포함) 과목만 되고 재수강 성적은 A0까지야. 이미 들은 과목은 \ue000sugang_history_check\ue001(본인 모드)로 확인해.",
        ],
    }
    if picked:
        out["year"] = picked[0]["year"]
        out["semester_label"] = picked[0]["semester_label"]
    if unresolved:
        out["unresolved"] = unresolved
    return out


# ---------------------------------------------------------------------------
# Personal: compare with the student's own grades
# ---------------------------------------------------------------------------


def _norm_title(s: str) -> str:
    return re.sub(r"[\s·・.\-_/(),:]+", "", (s or "")).lower()


def _prereq_taken(name: str, taken_titles: set[str]) -> bool:
    """`Engineering Math 1 (공학수학 1)` matches a passed `공학수학 1`; checks the name and its bracket parts."""
    variants = [name, re.sub(r"\([^()]*\)", "", name)] + re.findall(r"\(([^()]+)\)", name)
    for v in variants:
        nv = _norm_title(v)
        if len(nv) < 2:
            continue
        for t in taken_titles:
            if nv == t or (len(nv) >= 3 and (nv in t or t in nv) and len(t) >= 3):
                return True
    return not any(len(_norm_title(v)) >= 2 for v in variants)


def _retake_verdict(attempts: list[dict[str, Any]]) -> tuple[str, bool | None]:
    grades = [str(a.get("grade") or "").upper() for a in attempts if a.get("grade")]
    if not grades:
        return "이수 기록은 있지만 성적이 아직 없어 (이번 학기 수강 중일 수 있어).", None
    best = grades[-1]
    if all(g in RETAKE_ALLOWED_GRADES for g in grades):
        return f"이미 들었고({', '.join(grades)}) C+ 이하라 재수강할 수 있어. 재수강 성적은 A0까지야.", True
    if best in _PASS_GRADES or any(g in _PASS_GRADES for g in grades):
        return f"이미 이수했어({', '.join(grades)}). S/U 과목은 보통 다시 들을 수 없어.", False
    return f"이미 이수했어({', '.join(grades)}). B- 이상이라 학부 규정상 재수강이 안 돼.", False


def sugang_history_check(
    courses: Any,
    *,
    year: int | None = None,
    semester: str = "",
    _grades: Callable[..., dict[str, Any]] | None = None,
    _plan: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Flag picked courses already taken (retake allowed?) and prerequisites not taken yet (mySNU grades)."""
    specs = _clean_specs(courses)
    grades_fn = _grades or mysnu.mysnu_grades
    plan_fn = _plan or sugang_plan
    plan = plan_fn(specs, year=year, semester=semester)
    g = grades_fn(include_courses=True)
    taken: list[dict[str, Any]] = []
    for t in g.get("terms") or []:
        for co in t.get("courses") or []:
            taken.append({**co, "term": t.get("term") or t.get("label") or ""})
    by_code: dict[str, list[dict[str, Any]]] = {}
    for co in taken:
        by_code.setdefault(str(co.get("code") or "").upper(), []).append(co)
    taken_titles = {_norm_title(co.get("name", "")) for co in taken if co.get("earned")}

    results: list[dict[str, Any]] = []
    for p in plan.get("courses") or []:
        code = p["spec"].split("(")[0].upper()
        attempts = by_code.get(code, [])
        if not attempts:
            same_name = [co for co in taken if _norm_title(co.get("name", "")) == _norm_title(p["title"])]
            attempts = same_name
        item: dict[str, Any] = {"spec": p["spec"], "title": p["title"]}
        if attempts:
            verdict, allowed = _retake_verdict(attempts)
            item["taken_before"] = True
            item["attempts"] = [
                {"term": a.get("term"), "grade": a.get("grade"), "credits": a.get("credits")} for a in attempts
            ]
            item["retake_allowed"] = allowed
            item["verdict"] = verdict
        else:
            item["taken_before"] = False
            item["verdict"] = "들은 기록이 없어."
        pre = p.get("prerequisite") or ""
        if pre:
            names = [n for n in re.split(r"[,;/\n]|\s및\s|\s또는\s", pre) if n.strip()]
            missing = [n.strip() for n in names if not _prereq_taken(n, taken_titles)]
            item["prerequisite"] = pre
            if missing:
                item["prerequisite_not_found"] = missing
        results.append(item)

    out: dict[str, Any] = {
        "ok": True,
        "courses": results,
        "plan": {k: plan.get(k) for k in ("total_credits", "credit_cap", "over_cap", "clashes", "warnings")},
        "notes": [
            "같은 내용의 대체 과목(과목번호가 바뀐 과목)은 이름이 같을 때만 찾아. 학과 대체과목 표는 따로 확인해야 해.",
            "선수과목은 강의계획서 문구와 성적표 과목명을 글자로 비교한 결과라, 표기가 다르면 못 찾았다고 나올 수 있어.",
        ],
    }
    if plan.get("unresolved"):
        out["unresolved"] = plan["unresolved"]
    return out
