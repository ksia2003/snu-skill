"""
Which dedicated tools still match the school's screens (`snu doctor`).

School sites change; a dedicated tool that no longer matches fails. This runs one light, read-only
call per area through the same tool handlers the AI uses, so the check follows the tools as they
change. A broken area is reported with the page to open through `snu web` instead, so the student
can still get it done while the tool waits for a fix. Nothing is sent that changes anything.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from . import auth, registry, security, sso

# (tool, arguments, what it covers, page for `snu web` when it breaks, needs login)
CHECKS: tuple[tuple[str, dict[str, Any], str, str, bool], ...] = (
    ("library_search", {"query": "서울대"}, "중앙도서관 자료 검색", "https://lib.snu.ac.kr/", False),
    ("library_hours", {}, "도서관 운영시간", "https://lib.snu.ac.kr/", False),
    ("etl_public", {}, "eTL 공개 공지·강좌", "https://etl.snu.ac.kr/", False),
    ("portal_calendar", {}, "학사일정", "https://www.snu.ac.kr/academics/resources/calendar", False),
    ("portal_notices", {}, "마이스누·학교 공지", "https://www.snu.ac.kr/snunow/notice/genernal", False),
    ("portal_dept_notices", {"dept": "학생처"}, "학과·기관 공지 게시판", "https://student.snu.ac.kr/", False),
    ("portal_dining", {}, "학식 메뉴", "https://snuco.snu.ac.kr/foodmenu/", False),
    ("campus_shuttle", {}, "셔틀 시간표", "https://www.snu.ac.kr/about/gwanak/shuttles/campus_shuttles", False),
    ("sugang_search", {"query": "글쓰기"}, "수강편람 검색", "https://sugang.snu.ac.kr/", False),
    ("extra_programs", {}, "비교과 프로그램 검색", "https://extra.snu.ac.kr/", False),
    ("career_notices", {}, "경력개발센터 공지", "https://career.snu.ac.kr/", False),
    ("dorm_menu", {}, "기숙사 식단", "https://snudorm.snu.ac.kr/", False),
    ("sports_facilities", {}, "체육시설 안내", "https://athletics.snu.ac.kr/", False),
    ("auth_status", {}, "로그인 상태", "https://my.snu.ac.kr/", True),
    ("library_loans", {}, "도서관 내 대출", "https://lib.snu.ac.kr/", True),
    ("library_seat_status", {}, "도서관 좌석", "https://lib.snu.ac.kr/", True),
    ("etl_courses", {}, "eTL 내 과목", "https://myetl.snu.ac.kr/", True),
    ("mysnu_record", {}, "마이스누 학적", "https://my.snu.ac.kr/", True),
    ("mysnu_tuition", {}, "등록금 고지", "https://my.snu.ac.kr/", True),
    ("mysnu_cert_list", {}, "증명서 발급 목록", "https://my.snu.ac.kr/", True),
    ("mysnu_scholarships", {}, "교내 장학", "https://my.snu.ac.kr/", True),
    ("sugang_my", {"kind": "interest"}, "수강신청 내 목록", "https://sugang.snu.ac.kr/", True),
    ("extra_my_summary", {}, "비교과 내 활동", "https://extra.snu.ac.kr/", True),
    ("career_my", {}, "경력개발센터 내 신청", "https://career.snu.ac.kr/", True),
    ("dorm_status", {}, "기숙사 내 신청·호실", "https://snudorm.snu.ac.kr/", True),
    ("facility_my_reservations", {}, "예약하샤 내 예약", "https://ssims.snu.ac.kr/", True),
)


def _status_of(result: Any) -> str:
    if isinstance(result, dict) and (result.get("auth_required") or result.get("status") == "auth_required"):
        return "login_needed"
    if isinstance(result, dict) and result.get("ok") is False and result.get("error"):
        return "broken"
    return "ok"


def run(
    *, include_login: bool = True, only: list[str] | None = None,
    handlers: dict[str, Callable[[dict[str, Any]], Any]] | None = None,
) -> dict[str, Any]:
    """Run the checks; returns per-area status and, for broken areas, the `snu web` page to use."""
    wanted = {o.strip() for o in (only or []) if o.strip()}
    unknown = wanted - {c[0] for c in CHECKS}
    if unknown:
        raise security.InputValidationError("모르는 점검 이름: " + ", ".join(sorted(unknown)))
    rows = []
    for tool, args, label, page, needs_login in CHECKS:
        if wanted and tool not in wanted:
            continue
        if needs_login and not include_login:
            continue
        row: dict[str, Any] = {"tool": tool, "area": label}
        handler = (handlers or {}).get(tool) or registry.TOOL_MAP[tool].handler
        start = time.monotonic()
        try:
            with sso.Binding.taken_now().active():  # each area is read under one login
                row["status"] = _status_of(handler(dict(args)))
        except (auth.AuthRequiredError, *sso.SESSION_ERRORS) as e:
            flag = (sso.classify(e) or ("", "", 1))[1]
            if flag == "auth_required":
                row["status"] = "login_needed"
            elif flag == "auth_problem":
                row["status"] = "auth_problem"  # a token, account or permission problem, not the SSO
                row["error"] = security.sanitize_error_text(str(e))[:160]
            else:
                # a busy browser, a site refusing an alive login, an SSO that can't be asked, or a
                # login that changed mid-check: says nothing about the tool fitting the site
                row["status"] = "retry"
                row["error"] = security.sanitize_error_text(str(e))[:160]
        except security.InputValidationError as e:
            row["status"] = "broken"
            row["error"] = security.sanitize_error_text(str(e))[:160]
        except Exception as e:  # any failure of a read means the tool no longer fits the site
            row["status"] = "broken"
            row["error"] = f"{type(e).__name__}: " + security.sanitize_error_text(str(e))[:160]
        row["seconds"] = round(time.monotonic() - start, 1)
        if row["status"] == "broken":
            row["use_instead"] = f"snu web open {page}"
        rows.append(row)
    counts = {k: sum(1 for r in rows if r["status"] == k) for k in ("ok", "broken", "login_needed", "auth_problem", "retry")}
    out: dict[str, Any] = {"ok": counts["broken"] == 0, "counts": counts, "checks": rows}
    if counts["broken"]:
        out["note"] = ("깨진 영역은 학교 화면이 바뀌었을 수 있어. 고쳐질 때까지 `use_instead`의 주소를 `snu web`으로 열어 같은 일을 할 수 있어. "
                       "잠깐 학교 서버 문제일 수도 있으니 한 번 더 돌려 봐.")
    if counts["retry"]:
        out["retry"] = "일부 영역을 확인하지 못했어(브라우저가 바쁘거나, 사이트가 잠시 받아 주지 않았거나, 로그인 상태를 확인하지 못했어). 각 영역의 error를 보고 잠시 뒤 다시 점검해."
    if counts["auth_problem"]:
        out["auth_problem"] = "eTL 토큰·계정·권한 문제로 못 본 영역이 있어. 각 영역의 error에 나온 대로 해."
    if counts["login_needed"]:
        out["login"] = "로그인이 필요한 영역은 `snu auth login --mobile` → 폰 승인 → `snu auth save` 뒤 다시 점검해."
    return out
