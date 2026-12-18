"""
SNU dormitory (관악학생생활관) tools (`snu_core.dorm`).

Public (no login):
- `dorm_info(topic)`: the dormitory's own admission / move-out guide pages (신청자격, 입주신청, 선발, 등록, 관리비,
  입실절차, 입주포기, 퇴거절차, 퇴거신청방법, 환불안내) as headed sections, bullet lines and tables.
- `dorm_fees()`: monthly fee / deposit per building and room type (학부·대학원), the proration rule for a
  mid-month move-in, the refund table and the payment rules.
- `dorm_menu(date, meal, query)`: the dorm cafeterias' menus (아워홈 901동, 생협 919동) from
  `snudorm.snu.ac.kr/foodmenu/`, parsed with the same table parser as the campus menu tool.

Own data (personal-read, mySNU SHINE):
- `dorm_status()`: application windows (관악사·LnL), my applications with results (scores, pass, waitlist
  numbers, only once announced), health-document check, room assignment, residence, monthly fees and
  deposit, CMS auto-debit registration (yes/no only), checkout history and the open windows for room
  options, full checkout, temporary checkout and 입주포기.
- `dorm_codes(kind)`: SHINE code tables the acts take (buildings, room types, checkout reasons, banks...).

Acts (full tier; preview unless `execute=True`; request shapes come from the SHINE screens' own scripts
and have never been sent from this tool, so every result says `verified: False`):
- `dorm_apply` 입주신청 (관악사, or LnL with `program="lnl"`), and cancelling a saved application.
- `dorm_room_option` 호실선택사항 신청 (방고정 해지, 룸메이트, 여성전용동, 생활패턴).
- `dorm_abandon` 입주포기 (before move-in, 100% refund).
- `dorm_checkout` 완전퇴거 신청 (and cancelling it while the screen still allows).
- `dorm_temp_checkout` 임시퇴거 신청 (the dormitory says it cannot be cancelled once filed).

Every body is built the way the screen's own script builds it (blank `addRow` rows from the screen snapshots in
`snu_core.shine_screens`, the bound server row for updates, the same load-time and click-time values), and the
tests pin each body to those scripts. 맞춤형 복지 is not offered: the screens keep that row hidden.

Pledges on the application screen (동 선택별 방학 거주 서약) and the temporary-checkout
notice are statements the student makes: they are listed under `needs_confirmation` and the act only sends
when the caller passes each id in `confirmations`.

Refund bank accounts are taken from the call, used only inside the request to the school's form, and never
stored, logged or returned (results show the bank name and the last four digits at most). The site's own
account check (계좌 인증, which returns the account holder's name) runs only inside `execute=True`, right before
the save, and its answer goes only into the request.

외박: 관악학생생활관 has no online overnight-leave form (외박 신고 is handled in the building, not on mySNU).
함춘사 (연건) has a separate 외박 screen on SHINE whose request shape could not be read, so it is not offered.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import html as html_lib
import re
import time
import urllib.parse
import zlib
from html.parser import HTMLParser
from typing import Any, Callable

from . import clock, dept_notices, mysnu, paths, portal, security, sso
from . import shine_forms as sf
from . import shine_screens

_s, _rows, _first, _int, _date = mysnu._s, mysnu._rows, mysnu._first, mysnu._int, mysnu._date

AFF = "/aff/aff/dorm/"
CERTIFY_URL = "/aff/adm/apat/sacm/certifyPsMoveoutAply.action"

PGM_APPLY = "S100101"
PGM_STATUS = "S100102"
PGM_ROOM = "S100103"
PGM_RESIDENCE = "S100104"
PGM_ABANDON = "S100105"
PGM_BILLS = "S100106"
PGM_CHECKOUT = "S100107"
PGM_TEMP = "S100108"
PGM_APPLY_LNL = "S100109"

DORM_GWANAK = "F010900001"
DORM_LNL = "F010900006"
DORM_BOTH = "F010900001','F010900006"  # SHINE's own IN-list trick, sent as one string

SITE = "https://snudorm.snu.ac.kr"
INFO_BASE = SITE + "/생활관-정보/학생생활관/"
MENU_URL = SITE + "/foodmenu/"

UNVERIFIED_NOTE = (
    "이 신청은 학교 화면 코드(SHINE 화면 스크립트)와 대조해 만든 요청이지만 실제 전송으로는 아직 확인하지 않았어. "
    "보낸 뒤 결과 확인이 실패하면 마이스누 화면(학사정보 > 학생생활관 > 관악학생생활관)에서 꼭 다시 확인해 줘."
)
OUTING_NOTE = (
    "관악학생생활관은 온라인 외박 신청 화면이 없어(마이스누에 관악사 외박 메뉴 없음). 외박은 생활관 안내에 따라 동에서 처리해. "
    "함춘사(연건) 외박 화면은 요청 형식을 확인하지 못해서 이 도구는 다루지 않아."
)

# --- code tables (static fallback names; `dorm_codes` reads the live tables) ---------------------------
DORM_NAMES = {
    "F010900001": "관악사", "F010900002": "연건사", "F010900003": "함춘사", "F010900004": "국제회관",
    "F010900005": "가족생활관", "F010900006": "LnL",
}
STD_NAMES = {
    "F010100001": "학부재학생", "F010100002": "대학원생", "F010100003": "연구생", "F010100004": "학부신입생",
    "F010100005": "외부인", "F010100006": "학부재학생(LnL)", "F010100007": "대학원생(LnL)", "F010100008": "학부신입생(LnL)",
}
JOIN_ST_NAMES = {
    "F010200001": "거주", "F010200002": "퇴사", "F010200003": "입사대기", "F010200004": "입사포기",
    "F010200005": "등록포기", "F010200007": "재입사", "F010200009": "임시퇴사",
}
APLY_ST_NAMES = {"F010300001": "신청", "F010300002": "대기", "F010300003": "불합격", "F010300004": "합격", "F010300005": "합격전환"}
LEAVE_ST_NAMES = {"F012100001": "신청", "F012100002": "동조교승인", "F012100003": "운영사승인", "F012100004": "승인완료", "F012100005": "신청취소"}
LEAVE_TYPE_NAMES = {"F012300001": "완전퇴거", "F012300002": "입주포기", "F012300003": "임시퇴거"}
LEAVE_REASONS = {
    "F015000001": "시설물 관련", "F015000002": "룸메이트 관련", "F015000003": "행정 절차 관련",
    "F015000004": "학적 관련", "F015000005": "기타",
}
LEAVE_REASON_DETAILS = {  # code: (name, parent)
    "F015100001": ("냉난방 문제", "F015000001"), "F015100002": ("벌레 및 곰팡이 발생 등", "F015000001"),
    "F015100003": ("시설의 노후화", "F015000001"), "F015100004": ("룸메이트와 불화", "F015000002"),
    "F015100005": ("문화 차이", "F015000002"), "F015100006": ("정기퇴거", "F015000003"),
    "F015100007": ("징계 관련", "F015000003"), "F015100008": ("CMS 관리비 3회 미납 퇴거", "F015000003"),
    "F015100009": ("종강", "F015000004"), "F015100010": ("졸업", "F015000004"),
    "F015100011": ("휴학, 제적", "F015000004"), "F015100012": ("개인사유", "F015000005"),
    "F015100013": ("기타 (단문(20자이내) 작성)", "F015000005"),
}
REASON_TEXT_CODE = "F015100013"

CODE_GROUPS = {
    "dorm": ("F0109", "생활관 구분"),
    "student_type": ("F0101", "입사생 구분"),
    "residence_status": ("F0102", "입사 상태"),
    "application_status": ("F0103", "신청 상태"),
    "building": ("F0104", "동 구분"),
    "room": ("F0112", "인실 구분"),
    "checkout_status": ("F0121", "퇴거 신청 상태"),
    "checkout_type": ("F0123", "퇴거 신청 유형"),
    "checkout_reason": ("F0150", "퇴거 사유"),
    "checkout_reason_detail": ("F0151", "퇴거 상세 사유"),
    "certificate_use": ("F0119", "거주확인서 용도"),
    "bank": ("A0614", "은행"),
    "relation": ("A0169", "관계(비상연락처)"),
    "blood_type": ("A0199", "혈액형"),
    "income_bracket": ("U0710", "소득분위(학자금 지원구간)"),
    "disability_type": ("C0170", "장애 유형"),
    "disability_grade": ("C0192", "장애 정도"),
}

# 입주신청 building radios (value = dormAplyDongFg|dorm1DesireAplyRoomRmmFg) and the pledge each one carries.
PLEDGE_NEW = ("pledge_new_building", "‘신축동(900~901,903동)’을 선택할 경우, 하.동계 방학 중 생활관에 거주할 수 없습니다. 이에 동의하십니까?")
PLEDGE_GENERAL = (
    "pledge_general_building",
    "'일반동(919,925~926동)'에 선발될 경우, 방학 중 거주 할 수 있으며, 방학 중 거주를 원하지 않을 경우 임시퇴거를 해야합니다. 이점 유의하기 바랍니다.",
)
PLEDGE_MULTI = (
    "pledge_multiple_choice",
    "복수지원자가 '신축동(900~901,903동)'에 선발될 경우, 하.동계 방학 중 생활관에 거주 할 수 없습니다. 방학 중 생활관 거주 희망자는 "
    "'일반동(919,925~926동)' 또는 '글로벌동(915~916동)'을 선택해야합니다. 이에 동의하십니까?",
)
PLEDGE_GLOBAL = (
    "pledge_global_building",
    "'글로벌동(915~916동)'에 선발될 경우, 방학 중 거주 할 수 있으며, 방학 중 거주를 원하지 않을 경우 임시퇴거를 해야합니다. 이점 유의하기 바랍니다.",
)
TEMP_CHECKOUT_NOTICE = (
    "temp_checkout_no_cancel",
    "임시퇴거는 신청한 이후에는 취소할 수 없고, 임시퇴거 기간 동안 개인 짐을 호실에 보관할 수 없으며 호실에 출입할 수 없습니다. "
    "임시퇴거한 좌석에는 방학 중 연수생이 입주할 수 있습니다. 이를 확인합니다.",
)

# (id, value, label, pledge, pledge_required, group)
BUILDINGS = [
    ("new_double", "F010400003|F011200002", "신축동 2인1실(900~901,903동)", PLEDGE_NEW, True, "undergrad"),
    ("general_double", "F010400001|F011200002", "일반동 2인1실(919,925~926동)", PLEDGE_GENERAL, True, "undergrad"),
    ("global_double", "F010400009|F011200002", "글로벌동 2인1실(915~916동)", PLEDGE_GLOBAL, False, "undergrad"),
    ("global_quad", "F010400009|F011200006", "글로벌동 4인4실(915~916동)", PLEDGE_GLOBAL, False, "undergrad"),
    ("multiple", "F010400002|F011200004", "복수지원", PLEDGE_MULTI, True, "undergrad"),
    ("general_single", "F010400001|F011200001", "일반동 1인1실(918동)", None, False, "grad"),
    ("new_single", "F010400003|F011200001", "신축동 1인1실(900~905동)", None, False, "grad"),
    ("new_double", "F010400003|F011200002", "신축동 2인1실(902,904~905동)", None, False, "grad"),
    ("global_double", "F010400009|F011200002", "글로벌동 2인1실(917동)", None, False, "grad"),
    ("global_quad", "F010400009|F011200006", "글로벌동 4인4실(917동)", None, False, "grad"),
    ("multiple", "F010400002|F011200004", "복수지원", None, False, "grad"),
    ("lnl_906", "F010400010|F011200007", "LnL 906동", None, False, "lnl"),
    ("lnl_919", "F010400011|F011200007", "LnL 919동", None, False, "lnl"),
]
_BUILDING_ALIASES = {
    "신축동": "new_double", "신축": "new_double", "신축동2인실": "new_double", "신축동1인실": "new_single",
    "일반동": "general_double", "일반": "general_double", "일반동1인실": "general_single", "일반동2인실": "general_double",
    "글로벌동": "global_double", "글로벌": "global_double", "글로벌동2인실": "global_double", "글로벌동4인실": "global_quad",
    "복수지원": "multiple", "복수": "multiple", "906": "lnl_906", "906동": "lnl_906", "919": "lnl_919", "919동": "lnl_919",
}

# Priority selection (우선선발) checkboxes on the application; mutually exclusive on the screen.
PRIORITY = {
    "handicap": ("handicapYn", "장애인"),
    "merit_child": ("meritChildYn", "국가유공자 자녀 등"),
    "basic_livelihood": ("sangboYn", "국민기초생활보장수급권자"),
    "near_poverty": ("carUpTtFlrYn", "차상위계층"),
    "single_parent": ("singleParentHomeYn", "한부모가족"),
    "multicultural": ("multCultHomeYn", "다문화가족"),
    "defector": ("nkdfctrHomeYn", "북한이탈주민"),
    "child_breadwinner": ("childBreadwYn", "소년소녀가정"),
    "welfare": ("scalWelfrStdYn", "맞춤형 복지(한국장학재단 소득 확인)"),
}
_PRIORITY_ALIASES = {
    "장애인": "handicap", "장애": "handicap", "국가유공자": "merit_child", "유공자": "merit_child",
    "기초생활수급": "basic_livelihood", "기초생활수급자": "basic_livelihood", "기초": "basic_livelihood",
    "차상위": "near_poverty", "차상위계층": "near_poverty", "한부모": "single_parent", "한부모가족": "single_parent",
    "다문화": "multicultural", "다문화가족": "multicultural", "북한이탈주민": "defector", "탈북": "defector",
    "소년소녀가정": "child_breadwinner", "맞춤형복지": "welfare", "맞춤형 복지": "welfare", "none": "", "없음": "",
}

ROOM_OPTIONS = {
    "none": "선택 안 함(모두 미신청)",
    "unfix": "방고정 해지",
    "roommate": "룸메이트 지정",
    "female_only": "여성전용동",
    "early_sleeper": "생활패턴(12시 이전 취침)",
}
_ROOM_OPTION_ALIASES = {
    "keep": "none", "없음": "none", "미신청": "none", "방고정해지": "unfix", "방고정 해지": "unfix",
    "룸메이트": "roommate", "여성전용동": "female_only", "여성": "female_only", "생활패턴": "early_sleeper",
    "early": "early_sleeper", "12시": "early_sleeper",
}


def _client(client: Any = None) -> Any:
    return sf.client(client)


def _term(year: Any, shtm: Any, deta: Any = "") -> str:
    y = _s(year)
    label, _ = mysnu._TERM_CODES.get((_s(shtm), _s(deta) or "U000300001"), ("", 0))
    return f"{y}년 {label}".strip() if (y or label) else ""


def _ymd(v: Any) -> str:
    return re.sub(r"[^0-9]", "", _s(v))[:8]


def _dttm(v: Any) -> str:
    s = _s(v)
    d = re.sub(r"[^0-9]", "", s)
    if len(d) >= 12:
        return f"{d[:4]}-{d[4:6]}-{d[6:8]} {d[8:10]}:{d[10:12]}"
    return _date(s) if len(d) >= 8 else s


def _today() -> str:
    return sf.today()


def _plus_days(ymd: str, days: int) -> str:
    d = dt.date(int(ymd[:4]), int(ymd[4:6]), int(ymd[6:8])) + dt.timedelta(days=days)
    return d.strftime("%Y%m%d")


def _yn(v: Any) -> str:
    return "Y" if v is True or _s(v).upper() in ("Y", "YES", "TRUE", "1") else "N"


def _mask_account(acct: str) -> str:
    d = re.sub(r"[^0-9]", "", _s(acct))
    return f"****{d[-4:]}" if len(d) >= 4 else ("입력됨" if d else "")


def _call(c: Any, action: str, snu: dict[str, Any], pgm: str) -> dict[str, Any]:
    return c.call(AFF + action, {"SNU": snu}, pgm) or {}


def _list(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return _rows(data, key) or ([] if key in (data or {}) else sf.first_list(data))


def _row(data: dict[str, Any], key: str) -> dict[str, Any]:
    rows = _list(data, key)
    return rows[0] if rows else {}


def _amount(v: Any) -> int | None:
    return _int(v)


# ---------------------------------------------------------------------------
# Public pages (snudorm.snu.ac.kr)
# ---------------------------------------------------------------------------

INFO_TOPICS: dict[str, tuple[str, str]] = {
    "eligibility": ("신청자격", "입주안내/신청자격/"),
    "apply": ("입주신청", "입주안내/입주신청/"),
    "selection": ("선발", "입주안내/선발/"),
    "registration": ("등록", "입주안내/등록/"),
    "fees": ("관리비", "입주안내/관리비/"),
    "move_in": ("입실절차", "입주안내/입실절차/"),
    "abandon": ("입주포기", "입주안내/입주포기/"),
    "move_out": ("퇴거절차", "퇴거안내/퇴거절차/"),
    "checkout_how": ("퇴거신청방법", "퇴거안내/퇴거신청방법/"),
    "refund": ("환불안내", "퇴거안내/환불안내/"),
}
_INFO_ALIASES = {
    "자격": "eligibility", "신청자격": "eligibility", "입주신청": "apply", "신청": "apply", "선발": "selection",
    "점수": "selection", "등록": "registration", "서류": "registration", "구비서류": "registration", "관리비": "fees",
    "비용": "fees", "fee": "fees", "입실": "move_in", "입실절차": "move_in", "입주포기": "abandon", "포기": "abandon",
    "퇴거": "move_out", "퇴거절차": "move_out", "퇴거신청": "checkout_how", "퇴거신청방법": "checkout_how",
    "임시퇴거": "checkout_how", "완전퇴거": "checkout_how", "환불": "refund", "환불안내": "refund",
}
_NAV_WORDS = {t for t, _ in INFO_TOPICS.values()} | {"입주안내", "퇴거안내", "-->", "인쇄", "목록"}
_SKIP_TAGS = {"script", "style", "noscript", "svg", "template", "iframe"}
_HEAD_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
_BLOCK_TAGS = {"p", "div", "section", "ul", "ol", "br", "dl", "dt", "dd", "article", "header", "blockquote"}


def _span(v: Any) -> int:
    try:
        return max(1, min(int(_s(v) or 1), 30))
    except ValueError:
        return 1


class _PageParser(HTMLParser):
    """Flatten an Elementor page into ("h"|"p"|"li"|"step"|"table", value) blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[tuple[str, Any]] = []
        self.buf: list[str] = []
        self.kind = "p"
        self.skip = 0
        self.table: list[list[dict[str, Any]]] | None = None
        self.cell: dict[str, Any] | None = None
        self.depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP_TAGS:
            self.skip += 1
            return
        if self.skip:
            return
        a = {k: v for k, v in attrs}
        if self.table is not None:
            if tag == "table":
                self.depth += 1
            elif tag == "tr":
                self.table.append([])
            elif tag in ("td", "th"):
                if not self.table:
                    self.table.append([])
                self.cell = {"text": [], "rs": _span(a.get("rowspan")), "cs": _span(a.get("colspan"))}
                self.table[-1].append(self.cell)
            elif tag in ("br", "p", "div", "li") and self.cell is not None:
                self.cell["text"].append("\n")
            return
        if tag == "table":
            self._flush()
            self.table, self.cell, self.depth = [], None, 0
            return
        if tag == "img":
            alt = _s(a.get("alt"))
            if re.match(r"^\d{1,2}\s*[,.]\s*\S", alt):
                self._flush()
                self.blocks.append(("step", alt))
            return
        if tag in _HEAD_TAGS:
            self._flush()
            self.kind = "h"
        elif tag == "li":
            self._flush()
            self.kind = "li"
        elif tag in _BLOCK_TAGS:
            self._flush(keep_kind=True)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip:
            return
        if self.table is not None:
            if tag in ("td", "th"):
                self.cell = None
            elif tag == "table":
                if self.depth:
                    self.depth -= 1
                    return
                self.blocks.append(("table", _grid(self.table)))
                self.table, self.cell = None, None
            return
        if tag in _HEAD_TAGS or tag == "li":
            self._flush()
            self.kind = "p"
        elif tag in _BLOCK_TAGS:
            self._flush(keep_kind=True)

    def handle_data(self, data: str) -> None:
        if self.skip:
            return
        if self.table is not None:
            if self.cell is not None:
                self.cell["text"].append(data)
            return
        self.buf.append(data)

    def _flush(self, keep_kind: bool = False) -> None:
        text = re.sub(r"\s+", " ", "".join(self.buf)).strip()
        self.buf = []
        if text:
            self.blocks.append((self.kind, text))
            if not keep_kind:
                self.kind = "p"

    def close(self) -> None:
        super().close()
        self._flush()


def _cell_text(cell: dict[str, Any]) -> str:
    lines = [re.sub(r"\s+", " ", x).strip() for x in "".join(cell["text"]).split("\n")]
    return " ".join(x for x in lines if x)


def _grid(rows: list[list[dict[str, Any]]]) -> list[list[str]]:
    """Expand rowspan/colspan into a plain grid; drop rows and columns that are entirely empty."""
    out: list[dict[int, str]] = []
    carry: dict[int, list[Any]] = {}
    for r in rows:
        line: dict[int, str] = {}
        col = 0
        for cell in r:
            while col in carry:
                line[col] = carry[col][1]
                carry[col][0] -= 1
                if carry[col][0] <= 0:
                    del carry[col]
                col += 1
            text = _cell_text(cell)
            for _ in range(cell["cs"]):
                line[col] = text
                if cell["rs"] > 1:
                    carry[col] = [cell["rs"] - 1, text]
                col += 1
        for k in sorted(k for k in list(carry) if k >= col and k not in line):
            line[k] = carry[k][1]
            carry[k][0] -= 1
            if carry[k][0] <= 0:
                del carry[k]
        out.append(line)
    width = max((max(line) + 1 for line in out if line), default=0)
    grid = [[line.get(i, "") for i in range(width)] for line in out]
    grid = [row for row in grid if any(row)]
    keep = [i for i in range(width) if any(row[i] for row in grid)]
    return [[row[i] for i in keep] for row in grid]


def _nav_only(text: str) -> bool:
    words = set(text.replace("•", " ").split())
    return bool(words) and words <= _NAV_WORDS


def _main_html(html_text: str) -> str:
    m = re.search(r"<div[^>]*data-elementor-type=\"wp-page\"", html_text)
    start = m.start() if m else 0
    f = re.search(r"<div[^>]*data-elementor-type=\"footer\"", html_text[start:])
    end = start + f.start() if f else len(html_text)
    return html_text[start:end]


def parse_dorm_page(html_text: str, title: str = "") -> list[dict[str, Any]]:
    """Main content of a snudorm guide page as sections: {heading, lines, tables}."""
    p = _PageParser()
    p.feed(_main_html(html_text))
    p.close()
    sections: list[dict[str, Any]] = [{"heading": title, "lines": [], "tables": []}]
    for kind, val in p.blocks:
        if kind == "table":
            if val:
                sections[-1]["tables"].append(val)
            continue
        text = _s(val)
        if not text or text in _NAV_WORDS or text.startswith("<!--") or text == title:
            continue
        if text.lstrip("-").strip() in _NAV_WORDS or _nav_only(text):
            continue
        if kind == "h":
            sections.append({"heading": text, "lines": [], "tables": []})
        elif kind == "li":
            sections[-1]["lines"].append("• " + text)
        elif kind == "step":
            m = re.match(r"^(\d{1,2})\s*[,.]\s*(.+)$", text)
            sections[-1]["lines"].append(f"{int(m.group(1))}단계: {m.group(2)}" if m else text)
        else:
            sections[-1]["lines"].append(text)
    out = []
    for sec in sections:
        if not sec["lines"] and not sec["tables"]:
            continue
        if not sec["tables"]:
            sec.pop("tables")
        out.append(sec)
    return out


def _topic(topic: str) -> list[str]:
    t = _s(topic).lower() or "all"
    if t in ("all", "전체"):
        return list(INFO_TOPICS)
    out: list[str] = []
    for part in [x.strip() for x in re.split(r"[,\s/]+", t) if x.strip()]:
        key = part if part in INFO_TOPICS else _INFO_ALIASES.get(part, "")
        if not key:
            names = ", ".join(f"{k}({v[0]})" for k, v in INFO_TOPICS.items())
            raise security.InputValidationError(f"topic '{part}'를 모르겠어. 고를 수 있는 값: all, {names}")
        if key not in out:
            out.append(key)
    return out


def _fetch(url: str, fetcher: Callable[[str], tuple[str, str]] | None) -> tuple[str, str]:
    return (fetcher or dept_notices._http_get)(url)


# The guide pages change a few times a year, and the dormitory site lets one page through every
# ~1.6 s, so a page read once is kept for half a day (compressed, about 35 KB each).
GUIDE_CACHE_SEC = 12 * 3600


def _guide_cache_file():
    return paths.get_data_dir() / "dorm_guide_cache.json"


def _load_guide_cache() -> dict[str, Any]:
    try:
        cache = paths.read_private_json(_guide_cache_file())
    except Exception:  # noqa: BLE001 - no usable data folder just means no cache
        return {}
    return cache if isinstance(cache, dict) else {}


def _fresh(entry: Any, now: float) -> bool:
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("at"), (int, float))
        and isinstance(entry.get("final"), str)
        and isinstance(entry.get("z"), str)
        and -60 <= now - entry["at"] < GUIDE_CACHE_SEC  # another process's clock may be slightly ahead
    )


def _cached_guide(url: str) -> tuple[str, str] | None:
    entry = _load_guide_cache().get(url)
    if not _fresh(entry, time.time()):
        return None
    try:
        d = zlib.decompressobj()
        raw = d.decompress(base64.b64decode(entry["z"], validate=True), dept_notices.MAX_BYTES + 1)
        if len(raw) > dept_notices.MAX_BYTES or not d.eof:
            return None
        return raw.decode("utf-8"), entry["final"]
    except (ValueError, zlib.error, UnicodeDecodeError):
        return None


def _remember_guide(url: str, text: str, final: str) -> None:
    guide_urls = {INFO_BASE + path for _, path in INFO_TOPICS.values()}
    try:
        # Read, merge and write under a lock so two reads at once keep each other's pages.
        with paths.file_lock(paths.get_data_dir() / "dorm_guide_cache.lock", timeout_sec=5):
            now = time.time()
            kept = {k: v for k, v in _load_guide_cache().items() if k in guide_urls and _fresh(v, now)}
            kept[url] = {"at": now, "final": final, "z": base64.b64encode(zlib.compress(text.encode("utf-8"), 6)).decode("ascii")}
            paths.write_private_json(_guide_cache_file(), kept)
    except Exception:  # noqa: BLE001 - a cache that can't be written only costs the next read
        pass


def _read_guide(
    url: str, fetcher: Callable[[str], tuple[str, str]] | None, parse: Callable[[str], Any], usable: Callable[[str, Any], bool]
) -> tuple[Any, str]:
    """A guide page, parsed. Only a page that parses into real content is kept (not a maintenance page),
    and a kept page that no longer parses is read again."""
    if fetcher is not None:
        text, final = fetcher(url)
        return parse(text), final
    cached = _cached_guide(url)
    if cached is not None:
        parsed = parse(cached[0])
        if usable(cached[0], parsed):
            return parsed, cached[1]
    text, final = dept_notices._http_get(url)
    parsed = parse(text)
    if usable(text, parsed):
        _remember_guide(url, text, final)
    return parsed, final


_PAGE_MARK = 'data-elementor-type="wp-page"'  # the guide pages' content block; error pages lack it


def _guide_page_ok(text: str, sections: list[dict[str, Any]]) -> bool:
    return _PAGE_MARK in text and any(s.get("lines") or s.get("tables") for s in sections)


def dorm_info(*, topic: str = "", fetcher: Callable[[str], tuple[str, str]] | None = None) -> dict[str, Any]:
    """관악학생생활관 guide pages (public). No topic: the list of topics, without reading the site."""
    if not _s(topic).strip():
        return {
            "ok": True,
            "count": 0,
            "pages": [],
            "topics": [{"topic": k, "title": title} for k, (title, _) in INFO_TOPICS.items()],
            "note": "궁금한 주제를 topic으로 골라 다시 불러 줘 (쉼표로 여러 개, 전부는 all). "
                    "생활관 사이트가 한 쪽씩 천천히만 읽게 해서 all은 처음에 20초쯤 걸려.",
            "outing_note": OUTING_NOTE,
        }
    pages = []
    errors = []
    for key in _topic(topic):
        title, path = INFO_TOPICS[key]
        url = INFO_BASE + path
        try:
            sections, final = _read_guide(url, fetcher, lambda text, title=title: parse_dorm_page(text, title), _guide_page_ok)
        except Exception as e:  # noqa: BLE001 - one page failing should not hide the others
            errors.append({"topic": key, "title": title, "error": _s(e)[:200]})
            continue
        pages.append(
            {
                "topic": key,
                "title": title,
                "sections": sections,
                "source_url": security.sanitize_url_for_remote(final or url),
            }
        )
    out: dict[str, Any] = {"ok": bool(pages), "count": len(pages), "pages": pages, "outing_note": OUTING_NOTE}
    if errors:
        out["errors"] = errors
    return out


def _won(v: str) -> int | None:
    d = re.sub(r"[^0-9]", "", _s(v))
    return int(d) if d else None


def _fee_rows(grid: list[list[str]]) -> list[dict[str, Any]]:
    idx = {}
    for i, row in enumerate(grid):
        head = row[0].replace(" ", "") if row else ""
        if head in ("월관리비", "보증금", "납부총액"):
            idx[head] = i
    if "월관리비" not in idx:
        return []
    header = grid[: idx["월관리비"]]
    out = []
    width = len(grid[0])
    for j in range(1, width):
        parts: list[str] = []
        for row in header:
            v = row[j] if j < len(row) else ""
            if v and v != "구분" and v not in parts:
                parts.append(v)
        if not parts:
            continue
        item = {
            "building": parts[0],
            "dongs": parts[1] if len(parts) >= 3 else "",
            "room": parts[-1] if len(parts) >= 2 else "",
            "monthly_fee": _won(grid[idx["월관리비"]][j]),
        }
        if "보증금" in idx:
            item["deposit"] = _won(grid[idx["보증금"]][j])
        if "납부총액" in idx:
            item["first_payment_total"] = _won(grid[idx["납부총액"]][j])
        out.append(item)
    return out


def _records(grid: list[list[str]]) -> list[dict[str, str]]:
    if len(grid) < 2:
        return []
    head = grid[0]
    return [{head[i] or f"col{i}": row[i] for i in range(min(len(head), len(row)))} for row in grid[1:]]


def parse_fee_page(html_text: str) -> dict[str, Any]:
    p = _PageParser()
    p.feed(_main_html(html_text))
    p.close()
    out: dict[str, Any] = {"undergraduate": [], "graduate": [], "proration": [], "refund": [], "payment": [], "notes": []}
    label = ""
    section = ""
    for kind, val in p.blocks:
        if kind == "table":
            fees = _fee_rows(val)
            if fees:
                out["graduate" if "대학원" in label else "undergraduate"].extend(fees)
            elif "징수" in label:
                out["proration"] = _records(val)
            elif "환불" in label:
                out["refund"] = _records(val)
            continue
        text = _s(val)
        if not text or text in _NAV_WORDS or _nav_only(text):
            continue
        if kind == "h":
            section = text
            continue
        if kind == "p" and len(text) <= 30 and ("생활관비" in text or "기준" in text):
            label = text
            continue
        if "납부 체계" in section:
            out["payment"].append(text)
        elif text not in out["notes"] and len(text) > 10:
            out["notes"].append(text)
    return out


def dorm_fees(*, fetcher: Callable[[str], tuple[str, str]] | None = None) -> dict[str, Any]:
    """Fee table per building/room type (public 관리비 page)."""
    url = INFO_BASE + INFO_TOPICS["fees"][1]
    data, final = _read_guide(url, fetcher, parse_fee_page, lambda _text, d: bool(d["undergraduate"] or d["graduate"]))
    data.update(
        ok=bool(data["undergraduate"] or data["graduate"]),
        currency="KRW",
        note="월 관리비 기준. 보증금은 매년 최초 입사 때 1회(관리비 1개월분), 이후는 매월 2일 CMS 자동이체야.",
        source_url=security.sanitize_url_for_remote(final or url),
    )
    if not data["ok"]:
        data["message"] = "관리비 표를 찾지 못했어. 페이지 구성이 바뀌었을 수 있어."
    return data


def dorm_menu(
    *, date: str = "", meal: str = "all", query: str = "", fetcher: Callable[[str], tuple[str, str]] | None = None
) -> dict[str, Any]:
    """Dorm cafeteria menus (아워홈 901동, 생협 기숙사 919동) for a KST date."""
    now = clock.now()
    d = _s(date)
    if not d or d in ("today", "오늘"):
        target = now.date()
    elif d in ("tomorrow", "내일"):
        target = now.date() + dt.timedelta(days=1)
    elif d in ("yesterday", "어제"):
        target = now.date() - dt.timedelta(days=1)
    else:
        m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", d)
        if not m:
            raise security.InputValidationError("날짜(`date`)는 `YYYY-MM-DD` 형식(예: 2026-12-14)이나 today/tomorrow로 줘.")
        try:
            target = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            raise security.InputValidationError(f"없는 날짜야: {d}") from None
    meal_key = portal.MEAL_KR_ALIASES.get((meal or "all").strip().lower(), "")
    if meal_key not in portal.MEAL_FILTERS:
        raise security.InputValidationError("식사 구분(`meal`)은 all, breakfast(아침), lunch(점심), dinner(저녁) 중 하나야.")
    q = _s(query)
    if len(q) > 80:
        raise security.InputValidationError("검색어(`query`)는 80자 이하로 줘.")
    url = f"{MENU_URL}?{urllib.parse.urlencode({'date': target.isoformat()})}"
    text, final = _fetch(url, fetcher)
    cafes = portal.parse_snuco_dining_html(text)
    meals = ("breakfast", "lunch", "dinner") if meal_key == "all" else (meal_key,)
    if q:
        ql = q.lower()
        cafes = [c for c in cafes if ql in c["name"].lower() or any(ql in c[mk]["text"].lower() for mk in meals)]
    out_cafes = []
    for c in cafes:
        item = {"name": c["name"]}
        for mk in meals:
            item[mk] = c[mk]
        item["has_any_menu"] = any(c[mk]["available"] for mk in meals)
        out_cafes.append(item)
    return {
        "ok": True,
        "date": target.isoformat(),
        "day_name": "월화수목금토일"[target.weekday()] + "요일",
        "meal_filter": meal_key,
        "query": q,
        "count": len(out_cafes),
        "open_count": sum(1 for c in out_cafes if c["has_any_menu"]),
        "cafeterias": out_cafes,
        "source_url": security.sanitize_url_for_remote(final or url),
    }


# ---------------------------------------------------------------------------
# Personal reads (SHINE)
# ---------------------------------------------------------------------------


def _dorm_name(row: dict[str, Any]) -> str:
    return _s(row.get("dormFgNm")) or DORM_NAMES.get(_s(row.get("dormFg")), _s(row.get("dormFg")))


def _period(row: dict[str, Any]) -> dict[str, str]:
    out = {}
    for k in ("recvFrDttm", "recvToDttm", "aplyFrDt", "aplyToDt", "aplyFrDttm", "aplyToDttm", "frDt", "toDt"):
        if _s(row.get(k)):
            out["from" if "Fr" in k or k.startswith("fr") else "to"] = _dttm(row.get(k))
    return out


def _year(c: Any, dorm: str, pgm: str) -> dict[str, Any]:
    return _row(_call(c, "gscm/findGwsaYear.action", {"dormFg": dorm}, pgm), "YEAR")


def _apply_window(c: Any, u: dict[str, str], dorm: str) -> dict[str, Any]:
    pgm = PGM_APPLY_LNL if dorm == DORM_LNL else PGM_APPLY
    year = _year(c, dorm, pgm)
    out: dict[str, Any] = {"dorm": DORM_NAMES[dorm], "term": _term(year.get("schyy"), year.get("shtmFg"), year.get("detaShtmFg"))}
    if not year:
        out.update(open=False, message="신청 학기 정보를 읽지 못했어.")
        return out
    params = {
        "stuno": u["user_no"], "schyy": _s(year.get("schyy")), "shtmFg": _s(year.get("shtmFg")),
        "detaShtmFg": _s(year.get("detaShtmFg")), "rpstPersNo": u["user_id"] or u["user_no"], "dormFg": dorm,
    }
    chk = _row(_call(c, "gsam/findGwsaLivinAplyCheck2.action", params, pgm), "DATE_CHECK")
    out["open"] = _s(chk.get("check5")) == "Y"
    per = _period(chk)
    if per:
        out["period"] = per
    return out


def _application_public(c: Any, no: str, row: dict[str, Any]) -> dict[str, Any]:
    std = _s(row.get("dormJoinStdFg"))
    item: dict[str, Any] = {
        "dorm": _dorm_name(row),
        "term": _s(row.get("shtmDetaShtmFgNm")) and f"{_s(row.get('schyy'))}년 {_s(row.get('shtmDetaShtmFgNm'))}"
        or _term(row.get("schyy"), row.get("shtmFg"), row.get("detaShtmFg")),
        "student_type": _s(row.get("dormJoinStdFgNm")) or STD_NAMES.get(std, std),
    }
    key = {k: _s(row.get(k)) for k in ("dormFg", "schyy", "shtmFg", "detaShtmFg")}
    gate = _row(
        _call(
            c,
            "gscm/findGwsaLivinAplyPrsntYearTerm.action",
            dict(key, aplySeq=_s(row.get("aplySeq")), dormJoinStdFg=std),
            PGM_STATUS,
        ),
        "GRD_DORM400",
    )
    gate_seq = _int(gate.get("passSeq"))
    body = dict(key, dormJoinPsnNo=no)
    if std in ("F010100002", "F010100003"):
        action = "gsam/findGwsaLivinAplyPrsnt03.action"
    elif std in ("F010100006", "F010100008"):
        action = "gsam/findGwsaLivinAplyPrsnt06.action"
        body["aplySeq"] = _s(row.get("aplySeq"))
    else:
        action = "gsam/findGwsaLivinAplyPrsnt02.action"
    res = _row(_call(c, action, body, PGM_STATUS), "")
    if res:
        res_seq = _int(res.get("passSeq"))
        announced = (gate_seq is not None and res_seq is not None and gate_seq >= res_seq) or _s(res.get("shtmTransYn")) == "Y"
        item["result_announced"] = announced
        scores = {
            n: _s(res.get(k))
            for k, n in (("sttScor", "주소(지역)"), ("earnScor", "소득"), ("mrksScor", "성적"), ("totalScor", "합계"))
            if _s(res.get(k))
        }
        if scores:
            item["scores"] = scores
        if announced:
            item["status"] = _s(res.get("dormAplyStNm"))
            if _s(res.get("dormPassDongNm")):
                item["passed_building"] = _s(res.get("dormPassDongNm"))
            if _s(res.get("dormPassRoomRmmNm")):
                item["passed_room_type"] = _s(res.get("dormPassRoomRmmNm"))
            waits = {
                n: _s(res.get(k))
                for k, n in (
                    ("existDongIdleNo", "일반동"), ("rmm1IdleNo", "1인실"), ("rmm2IdleNo", "2인실"),
                    ("globalVilIdleNo", "글로벌동"), ("rmm4IdleNo", "4인실"), ("lnlIdleNo1", "LnL 1지망"), ("lnlIdleNo2", "LnL 2지망"),
                )
                if _s(res.get(k)) and _s(res.get(k)) != "0"
            }
            if waits:
                item["waitlist_numbers"] = waits
        else:
            item["status"] = "결과 발표 전"
    else:
        item["status"] = "신청 내역 확인 중(결과 행 없음)"
    seq = _s(row.get("eqpdDocSubmSeq"))
    if seq:
        docs = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt05.action", {"dormJoinPsnNo": no, "eqpdDocSubmSeq": seq}, PGM_STATUS), "")
        if docs:
            item["health_documents"] = [
                {"name": _s(d.get("eqpdDocNm")), "submitted": _s(d.get("submYn")) == "Y", "confirmed_on": _date(d.get("cfmDt"))}
                for d in docs
            ]
    assign = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt04.action", body if "aplySeq" not in body else {k: v for k, v in body.items() if k != "aplySeq"}, PGM_STATUS), "")
    if assign:
        a_seq = _int(assign[0].get("passSeq"))
        if a_seq is None or (gate_seq is not None and gate_seq >= a_seq):
            item["assignment"] = [
                {
                    "building": _s(a.get("dormDongNm")),
                    "room": _s(a.get("dormRoomNm")),
                    "seat": _s(a.get("dormRoomSeatFg")) or _s(a.get("dormRoomSeatNm")),
                    "documents_submitted": _s(a.get("docSubmYn")) == "Y",
                    "fee": _s(a.get("recivNm")),
                }
                for a in assign
            ]
    return item


def _residence(c: Any, no: str, dorm: str) -> dict[str, Any]:
    data = _call(c, "glpm/GwsaLivinPrsntInit.action", {"dormJoinPsnNo": no, "dormFg": dorm}, PGM_RESIDENCE)
    out: dict[str, Any] = {"dorm": DORM_NAMES.get(dorm, dorm)}
    stays = []
    for r in _rows(data, "GRD_DORM300"):
        st = _s(r.get("dormJoinStFg"))
        stays.append(
            {
                "term": " ".join(x for x in (_s(r.get("schyy")) and f"{_s(r.get('schyy'))}년", _s(r.get("shtmNm")), _s(r.get("detaShtmNm"))) if x),
                "building": _s(r.get("dormDongNm")),
                "room": _s(r.get("dormRoomNm")),
                "seat": _s(r.get("dormRoomSeatNm")),
                "status": _s(r.get("dormJoinStFgNm")) or JOIN_ST_NAMES.get(st, st),
                "move_in": _date(r.get("joinFrDt")),
                "move_out": _date(r.get("retiLeavdormDt") or r.get("joinToDt")),
            }
        )
    out["stays"] = stays
    out["fees"] = [
        {
            "term": " ".join(x for x in (_s(r.get("schyy")), _s(r.get("shtmNm")), _s(r.get("detaShtmNm"))) if x),
            "month": _s(r.get("mm")),
            "item": _s(r.get("recivNm")),
            "amount": _amount(r.get("joinAmt")),
            "paid": bool(_s(r.get("recivDt"))) or _s(r.get("recivFg")) in ("Y", "1"),
            "paid_on": _date(r.get("recivDt")),
        }
        for r in _rows(data, "GRD_DORM360")
    ]
    out["deposit"] = [
        {"month": _s(r.get("mm")), "item": _s(r.get("recivNm")), "amount": _amount(r.get("grntAmt")), "date": _date(r.get("dt"))}
        for r in _rows(data, "GRD_DORM350")
    ]
    cms = _rows(data, "GRD_DORM360_CMS")
    out["cms_auto_debit_registered"] = any(_s(r.get("cmsBacctNo")) or _s(r.get("cmsPaidPsnNo")) for r in cms)
    out["checkout_history"] = [
        {
            "term": " ".join(x for x in (_s(r.get("schyy")), _s(r.get("shtmNm")), _s(r.get("detaShtmNm"))) if x),
            "type": LEAVE_TYPE_NAMES.get(_s(r.get("leavdormAplyTypeFg")), _s(r.get("leavdormAplyTypeFgNm"))),
            "status": LEAVE_ST_NAMES.get(_s(r.get("dormLeavdormAplyStFg")), _s(r.get("dormLeavdormAplyStFgNm"))),
            "applied_on": _date(r.get("aplyDt")),
            "checkout_date": _date(r.get("retiLeavdormDt")),
            "processed_on": _date(r.get("tretDt")),
        }
        for r in _rows(data, "GRD_DORM400")
    ]
    return out


def _windows(c: Any, no: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    room = _row(_call(c, "gssm/checkGwsaRoomSelctAplyUser.action", {"dormJoinPsnNo": no, "dormFg": DORM_GWANAK}, PGM_ROOM), "GRD_DORM010")
    out["room_option"] = {"open": bool(room)}
    if room:
        out["room_option"].update(term=_term(room.get("schyy"), room.get("shtmFg"), room.get("detaShtmFg")), period=_period(room))
    chk = _row(
        _call(c, "gscm/findGwsaChkoutAplyGetYearTerm.action", {"dormJoinPsnNo": no, "dormFg": DORM_GWANAK, "joinGvupYn": "N"}, PGM_CHECKOUT),
        "GRD_DORM400",
    )
    out["full_checkout"] = {"open": bool(chk)}
    if chk:
        out["full_checkout"].update(
            term=_term(chk.get("schyy"), chk.get("shtmFg"), chk.get("detaShtmFg")),
            period=_period(chk),
            latest_checkout_date=_date(chk.get("choicePosbLeavdormDt")),
        )
    tmp = _row(_call(c, "gscm/findGwsaTmpChkoutAplyGetYearTerm.action", {"dormJoinPsnNo": no, "dormFg": DORM_GWANAK}, PGM_TEMP), "GRD_DORM400")
    out["temporary_checkout"] = {"open": bool(tmp)}
    if tmp:
        out["temporary_checkout"].update(
            term=_term(tmp.get("schyy"), tmp.get("shtmFg"), tmp.get("detaShtmFg")),
            period=_period(tmp),
            latest_checkout_date=_date(tmp.get("choicePosbLeavdormDt")),
        )
    ab = _row(_call(c, "glpm/findGetYearTerm.action", {"dormJoinPsnNo": no, "dormFg": DORM_GWANAK, "joinGvupYn": "Y"}, PGM_ABANDON), "GRD_DORM400")
    out["abandon"] = {"open": bool(ab)}
    if ab:
        out["abandon"].update(term=_term(ab.get("schyy"), ab.get("shtmFg"), ab.get("detaShtmFg")), period=_period(ab))
    return out


def _guard(errors: list[dict[str, str]], part: str, fn: Callable[[], Any], default: Any) -> Any:
    try:
        return fn()
    except sso.SESSION_ERRORS:
        raise
    except security.InputValidationError:
        raise
    except Exception as e:  # noqa: BLE001 - one section failing should not hide the others
        errors.append({"part": part, "error": _s(e)[:200]})
        return default


def dorm_status(*, client: Any = None) -> dict[str, Any]:
    """My dormitory status across application, result, residence, fees and checkout windows."""
    c = _client(client)
    u = sf.user(c, PGM_STATUS)
    no = u["user_no"]
    errors: list[dict[str, str]] = []
    out: dict[str, Any] = {"ok": True}
    out["apply_windows"] = [w for w in (_guard(errors, f"apply_window_{d}", lambda d=d: _apply_window(c, u, d), None) for d in (DORM_GWANAK, DORM_LNL)) if w]

    def apps() -> list[dict[str, Any]]:
        chk = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt01_1.action", {"dormJoinPsnNo": no}, PGM_STATUS), "GRD_DORM200_CHK")
        fgs = {_s(r.get("dormFg")) for r in chk}
        if not fgs:
            return []
        if DORM_GWANAK in fgs and DORM_LNL in fgs:
            dorm, flag = DORM_BOTH, "3"
        elif DORM_LNL in fgs:
            dorm, flag = DORM_LNL, "2"
        else:
            dorm, flag = DORM_GWANAK, "1"
        rows = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt01_2.action", {"dormJoinPsnNo": no, "dormFg": dorm, "dormFgChk": flag}, PGM_STATUS), "GRD_DORM200_01")
        return [_application_public(c, no, r) for r in rows[:12]]

    out["applications"] = _guard(errors, "applications", apps, [])
    dorms = [DORM_GWANAK] + ([DORM_LNL] if any(a.get("dorm") == "LnL" for a in out["applications"]) else [])
    out["residence"] = [r for r in (_guard(errors, f"residence_{d}", lambda d=d: _residence(c, no, d), None) for d in dorms) if r]

    def bills() -> dict[str, Any]:
        data = _call(c, "glpm/findGwsaLivinPrsntStudPriceFlag.action", {"dormJoinPsnNo": no, "dormFg": DORM_GWANAK}, PGM_BILLS)

        def flag(k: str) -> bool:
            v = (data or {}).get(k)
            return bool(v.get("value")) if isinstance(v, dict) else _yn(v) == "Y"

        return {"bill_printable": flag("FLAG_PRINT_YN"), "note": "고지서·거주확인서·영수증 출력은 마이스누 화면에서 해(출력 기록이 남아서 이 도구는 출력하지 않아)."}

    out["bills"] = _guard(errors, "bills", bills, {})
    out["windows"] = _guard(errors, "windows", lambda: _windows(c, no), {})
    out["outing_note"] = OUTING_NOTE
    if errors:
        out["errors"] = errors
    return out


def dorm_codes(*, kind: str = "all", client: Any = None) -> dict[str, Any]:
    """SHINE code tables used by the dormitory screens."""
    k = _s(kind).lower() or "all"
    if k == "all":
        kinds = list(CODE_GROUPS)
    else:
        kinds = [x.strip() for x in k.split(",") if x.strip()]
        bad = [x for x in kinds if x not in CODE_GROUPS]
        if bad:
            raise security.InputValidationError(f"kind '{bad[0]}'를 모르겠어. 고를 수 있는 값: all, {', '.join(CODE_GROUPS)}")
    c = _client(client)
    groups = "|".join(CODE_GROUPS[x][0] for x in kinds)
    tables = sf.codes(c, groups, PGM_APPLY)
    out: dict[str, Any] = {"ok": True, "tables": {}}
    for x in kinds:
        g, label = CODE_GROUPS[x]
        rows = []
        for r in tables.get(g, []):
            if r.get("use", "Y") != "Y":
                continue
            item = {"code": r["code"], "name": r["name"]}
            if g == "F0151" and r.get("def1"):
                item["reason"] = r["def1"]
            rows.append(item)
        out["tables"][x] = {"group": g, "label": label, "codes": rows}
    return out


# ---------------------------------------------------------------------------
# Acts
# ---------------------------------------------------------------------------


class _Plan:
    def __init__(self, act: str, action: str, label: str) -> None:
        self.act = act
        self.action = action
        self.label = label
        self.summary: dict[str, Any] = {}
        self.blockers: list[str] = []
        self.missing: list[str] = []
        self.warnings: list[str] = []
        self.confirm: list[dict[str, Any]] = []
        self.url = ""
        self.pgm = ""
        self.body: Any = None
        self.shown: dict[str, Any] = {}
        self.certify: tuple[str, str] | None = None  # (bank code, account) to verify right before the save
        self.set_holder: Callable[[str], None] | None = None
        self.verify: Callable[[], tuple[bool, str]] | None = None


def _confirm_items(items: list[tuple[tuple[str, str], bool]]) -> list[dict[str, Any]]:
    out = []
    seen = set()
    for (i, t), req in items:
        if i in seen:
            continue
        seen.add(i)
        out.append({"id": i, "text": t, "required": req})
    return out


def _run(c: Any, plan: _Plan, *, confirmations: Any, execute: bool) -> dict[str, Any]:
    given = sf.norm_confirmations(confirmations)
    out: dict[str, Any] = {
        "ok": True,
        "executed": False,
        "verified": False,
        "act": plan.act,
        "action": plan.action,
        "label": plan.label,
        "summary": plan.summary,
    }
    if plan.warnings:
        out["warnings"] = plan.warnings
    if plan.blockers:
        out.update(ok=False, status="blocked", blockers=plan.blockers, message=f"{plan.label}: 지금은 보낼 수 없어. " + " ".join(plan.blockers))
        return out
    if plan.missing:
        out.update(ok=False, status="needs_input", missing=plan.missing, message=f"{plan.label}: 아래 값을 더 받아야 해.")
        if plan.confirm:
            out["needs_confirmation"] = plan.confirm
        return out
    if plan.confirm:
        out["needs_confirmation"] = plan.confirm
    out["request"] = {"url": plan.url, "program": plan.pgm, "fields": plan.shown, "shape_verified": False}
    if plan.certify:
        out["request"]["account_check"] = "실행할 때 저장 직전에 학교 계좌 인증(certifyPsMoveoutAply)을 먼저 불러서 예금주를 채워."
    lacking = sf.missing_confirmations(plan.confirm, given)
    if not execute:
        msg = f"{plan.label} 준비가 됐어. 아직 아무것도 보내지 않았어."
        if lacking:
            msg += " 학생 본인이 확인해야 하는 항목이 있어: 학생이 직접 읽고 확인한 항목의 id만 confirmations로 넘겨."
        msg += " \ue000execute=true\ue001로 부르면 실제로 보내."
        out.update(status="preview", message=msg, note=UNVERIFIED_NOTE)
        return out
    if lacking:
        out.update(
            ok=False,
            status="needs_confirmation",
            missing_confirmations=[x["id"] for x in lacking],
            message="학생 본인이 확인해야 하는 항목이 남아서 보내지 않았어. 학생에게 문구를 보여 주고, 확인한 항목 id를 confirmations로 넘겨.",
        )
        return out
    if plan.certify:
        bank, acct = plan.certify
        res = sf.first_list(c.call(CERTIFY_URL, {"SNU": {"strBankFg": bank, "strBacctNo": acct}}, plan.pgm))
        holder = _s(res[0].get("depotrNm")) if res else ""
        if not holder:
            out.update(ok=False, status="account_check_failed", message="계좌 인증에 실패했어(은행·계좌번호를 다시 확인해 줘). 신청은 보내지 않았어.")
            return out
        if plan.set_holder:
            plan.set_holder(holder)
        out["account_checked"] = True
    c.call(plan.url, plan.body, plan.pgm)
    out["executed"] = True
    ok, why = (False, "")
    if plan.verify:
        try:
            ok, why = plan.verify()
        except sso.SESSION_ERRORS:
            raise
        except Exception as e:  # noqa: BLE001
            ok, why = False, f"보낸 뒤 확인하다 오류가 났어: {_s(e)[:120]}"
    out["verified"] = ok
    out["status"] = "sent" if ok else "sent_unverified"
    out["message"] = f"{plan.label}을(를) 보냈어. " + (why or "")
    if not ok:
        out["note"] = UNVERIFIED_NOTE
    return out


def _bank_code(c: Any, bank: str, pgm: str) -> tuple[str, str]:
    b = _s(bank)
    if re.fullmatch(r"A0614\d{5}", b):
        return b, ""
    table = sf.codes(c, "A0614", pgm).get("A0614", [])
    code = sf.pick_code(table, b, what="은행")
    return code, sf.code_name(table, code)


def _account(acct: str) -> str:
    a = _s(acct)
    if not re.fullmatch(r"[0-9][0-9-]{5,24}", a) or len(re.sub(r"[^0-9]", "", a)) < 6:
        raise security.InputValidationError("refund_account는 숫자와 '-'로 된 계좌번호로 줘(6자리 이상).")
    if len(a.encode("utf-8")) > 20:
        raise security.InputValidationError("계좌번호가 너무 길어(최대 20바이트). '-'를 빼고 다시 줘.")
    return a


def _refund_account(
    c: Any,
    plan: _Plan,
    on_file: dict[str, Any],
    *,
    bank: str,
    account: str,
    change_reason: str,
    holder: str = "",
    allow_holder: bool = False,
    certify: bool = True,
) -> dict[str, str]:
    """Resolve the refund account fields (bankFg, bacctNo, depotrNm, chgResn) without ever echoing the number."""
    org_bank, org_acct, org_holder = _s(on_file.get("bankFg")), _s(on_file.get("bacctNo")), _s(on_file.get("depotrNm"))
    if not _s(bank) and not _s(account):
        if org_bank and org_acct and org_holder:
            plan.summary["refund_account"] = {"source": "등록된 계좌 그대로", "last4": _mask_account(org_acct)}
            return {}  # nothing typed: the screen sends the bound row as it is
        plan.missing.append("refund_bank, refund_account: 관리비 환불 계좌(은행 이름과 계좌번호)")
        return {}
    if not _s(bank) or not _s(account):
        plan.missing.append("refund_bank와 refund_account는 같이 줘.")
        return {}
    code, name = _bank_code(c, bank, plan.pgm)
    acct = _account(account)
    reason = _s(change_reason)
    if len(reason) > 100:
        raise security.InputValidationError("refund_change_reason은 100자 이하로 줘.")
    changed = code != org_bank or acct != org_acct
    if changed and not reason:
        plan.missing.append(
            "refund_change_reason: 화면이 등록된 계좌와 다르면 '계좌변경사유'를 꼭 받아(예: 환불 계좌 신규 입력). 다른 사람 명의 계좌면 그 사유를 적어."
        )
    fields = {"bankFg": code, "bacctNo": acct, "depotrNm": ""}
    if reason or "chgResn" in on_file:
        fields["chgResn"] = reason  # a text box: the screen writes it into the row only when typed
    plan.summary["refund_account"] = {
        "source": "새로 입력" if changed else "등록된 계좌와 같음",
        "bank": name or sf.code_name([], code) or code,
        "last4": _mask_account(acct),
    }
    if allow_holder and _s(holder):
        if len(_s(holder)) > 40:
            raise security.InputValidationError("refund_holder는 40자 이하로 줘.")
        fields["depotrNm"] = _s(holder)
        plan.summary["refund_account"]["holder"] = "입력됨"
    elif not changed and org_holder:
        fields["depotrNm"] = org_holder
    elif certify:
        plan.certify = (code, acct)
        plan.summary["refund_account"]["holder"] = "실행할 때 학교 계좌 인증으로 채워"
    else:
        plan.missing.append("refund_holder: 예금주 이름(외국인 학생은 화면에서도 직접 입력해)")
    return fields


def _bacct_chg_yn(row: dict[str, Any]) -> str:
    """The screens' own `bacctChgYn` rule.

    GwsaLivinAbanAply.js / GwsaChkoutAply.js compute
    `orgData.bankFg != row.bankFg && orgData.bacctNo != row.bacctNo ? "Y" : "N"`, but `orgData` is an array, so
    `orgData.bankFg` is always undefined: the flag is "Y" whenever both keys hold a value other than null/undefined.
    """
    return "Y" if row.get("bankFg") is not None and row.get("bacctNo") is not None else "N"


def _parse_date(v: str, what: str) -> str:
    s = _s(v)
    m = re.fullmatch(r"(\d{4})-?(\d{2})-?(\d{2})", s)
    if not m:
        raise security.InputValidationError(f"{what}는 YYYY-MM-DD 형식으로 줘.")
    try:
        dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise security.InputValidationError(f"{what}가 없는 날짜야: {s}") from None
    return m.group(1) + m.group(2) + m.group(3)


def _pick_dorm_row(rows: list[dict[str, Any]], dorm: str) -> dict[str, Any]:
    d = _s(dorm).lower()
    want = {"": "", "gwanak": DORM_GWANAK, "관악사": DORM_GWANAK, "관악": DORM_GWANAK, "lnl": DORM_LNL}.get(d, d.upper() if d.startswith("f0109") else None)
    if want is None:
        raise security.InputValidationError("dorm은 gwanak(관악사) 또는 lnl로 줘.")
    if want:
        rows = [r for r in rows if _s(r.get("dormFg")) == want]
    return rows[0] if rows else {}


def _now(c: Any, pgm: str) -> str:
    r = _row(c.call(AFF + "gscm/findDbNowTime.action", {}, pgm) or {}, "GRD_DORM400")
    n = re.sub(r"[^0-9]", "", _s(r.get("nowTime")))
    return n[:8] if len(n) >= 8 else _today()


def _date_rules(c: Any, plan: _Plan, main: dict[str, Any], ymd: str, last: str, pgm: str, what: str) -> None:
    today = _now(c, pgm)
    late_ok = bool(_list(_call(c, "gscm/findleavdormApplyLmtTerm.action", main, pgm), "GRD_DORM400"))
    if ymd < today:
        plan.blockers.append(f"{what}는 오늘 이후여야 해.")
    if last and ymd > last:
        plan.blockers.append(f"{what}는 {_date(last)}까지만 고를 수 있어.")
    if late_ok:
        plan.warnings.append("퇴거 예정일 4일 전까지 신청하지 않으면 벌점이 부여될 예정이라고 화면이 안내해.")
    elif ymd < _plus_days(today, 4):
        plan.blockers.append(f"{what}는 오늘 기준 4일 이후 날짜만 고를 수 있어({_date(_plus_days(today, 4))}부터).")


def _shown(fields: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for k, v in fields.items():
        if k in ("bacctNo", "ebacctNo", "bankCd"):
            out[k] = _mask_account(v)
        elif k in ("depotrNm", "edepotrNm"):
            out[k] = "(실행 때 계좌 인증으로 채움)" if not _s(v) else "(입력됨)"
        elif k in ("rmmateStuno", "handTelno", "email", "addr", "detaAddr", "zipNo", "telno", "eemail", "emergCoctPsnNm", "emergCoctPsnTelno"):
            out[k] = "(입력됨)" if _s(v) else ""
        else:
            out[k] = v
    return out


# --- 입주포기 (GwsaLivinAbanAply) ------------------------------------------------------------------------


def dorm_abandon(
    *,
    reason: str = "",
    dorm: str = "",
    refund_bank: str = "",
    refund_account: str = "",
    refund_change_reason: str = "",
    confirmations: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """입주포기 신청 (selected, not yet moved in). Saved through SHINE's `gscm/saveGwsaChkoutAplyUser` (sic)."""
    c = _client(client)
    plan = _Plan("abandon", "apply", "입주포기 신청")
    plan.pgm = PGM_ABANDON
    u = sf.user(c, PGM_ABANDON)
    no = u["user_no"]
    rows = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt01.action", {"dormJoinPsnNo": no, "dormFg": DORM_BOTH, "dormFgChk": "3"}, PGM_ABANDON), "GRD_DORM200_01")
    row = _pick_dorm_row(rows, dorm)
    if not row:
        plan.blockers.append("입사신청 내역이 없어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    main = {"dormJoinPsnNo": no, "dormFg": _s(row.get("dormFg")), "joinGvupYn": "Y"}
    plan.summary["dorm"] = _dorm_name(row)
    win = _row(_call(c, "glpm/findGetYearTerm.action", main, PGM_ABANDON), "GRD_DORM400")
    if not win:
        plan.blockers.append("입주포기 신청 기간이 아니야.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    main.update(win)
    plan.summary["term"] = _term(win.get("schyy"), win.get("shtmFg"), win.get("detaShtmFg"))
    _call(c, "glpm/checkGwsaLivinAbanAply.action", main, PGM_ABANDON)  # the screen calls it; its block is commented out
    data = _call(c, "glpm/findGwsaLivinAbanAplyUser.action", main, PGM_ABANDON)
    d300, d400 = _row(data, "GRD_DORM300"), _row(data, "GRD_DORM400")
    if not d300:
        plan.blockers.append("입사 내역이 없어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    st = _s(d300.get("dormJoinStFg"))
    if st != "F010200003":
        plan.blockers.append(f"입사대기 상태일 때만 입주포기를 신청할 수 있어(지금: {JOIN_ST_NAMES.get(st, st or '알 수 없음')}).")
    row_status = "insert"
    if d400:
        row_status = "update"
        if any(_s(d400.get(k)) for k in ("accprPersNo", "accpDt", "dongAssistPersNo", "dongAssistAccpDt", "tretPsnPersNo", "tretDt")):
            plan.blockers.append("이미 접수·처리된 입주포기 신청이 있어서 고칠 수 없어.")
        else:
            plan.warnings.append("이미 저장된 입주포기 신청이 있어. 보내면 그 내용을 고쳐 써.")
    merged = dict(d300)
    merged.update(d400)
    plan.summary.update(
        building=_s(merged.get("dormDongNm")),
        move_in_date=_date(merged.get("joinFrDt")),
        abandon_date=_date(merged.get("retiLeavdormDt")),
        refund_rule="지정된 입주일 이전 입주포기는 관리비(보증금 포함) 100% 환불, 입주일 이후는 환불 기준에 따라 줄어.",
    )
    text = _s(reason)
    if not text:
        plan.missing.append("reason: 입주포기 사유")
    elif len(text) > 200:
        raise security.InputValidationError("reason은 200자 이하로 줘.")
    plan.summary["reason"] = text
    acct = _refund_account(c, plan, merged, bank=refund_bank, account=refund_account, change_reason=refund_change_reason)
    plan.warnings.append("입주포기 화면에는 취소 버튼이 없어. 보낸 뒤에는 생활관에 연락해야 해.")
    edits = {"leavdormResn": text, **acct}
    body_row = dict(merged)
    body_row.update(edits)
    body_row.update(
        joinGvupYn="Y",
        bacctChgYn=_bacct_chg_yn(body_row),
        leavdormAplyTypeFg="F012300002",
        rowStatus=row_status,
    )
    plan.url = AFF + "gscm/saveGwsaChkoutAplyUser.action"  # SHINE's 입주포기 screen saves through the checkout action name
    plan.body = {"DORM400Model": [body_row]}
    plan.shown = _shown({**edits, "joinGvupYn": "Y", "leavdormAplyTypeFg": "F012300002", "rowStatus": row_status})

    def set_holder(name: str) -> None:
        body_row["depotrNm"] = name

    plan.set_holder = set_holder

    def verify() -> tuple[bool, str]:
        r = _row(_call(c, "glpm/findGwsaLivinAbanAplyUser.action", main, PGM_ABANDON), "GRD_DORM400")
        ok = _s(r.get("leavdormAplyTypeFg")) == "F012300002"
        return ok, "입주포기 신청이 저장된 걸 확인했어." if ok else "보냈지만 입주포기 신청 내역이 아직 확인되지 않았어."

    plan.verify = verify
    return _run(c, plan, confirmations=confirmations, execute=execute)


# --- 완전퇴거 (GwsaChkoutAply) ---------------------------------------------------------------------------

OVERSEAS_FIELDS = {
    "holder": "edepotrNm", "country": "natiNm", "address": "addr", "phone": "telno", "email": "eemail",
    "bank_name": "ebankNm", "swift": "swiftCd", "iban": "bankCd", "bank_address": "bankAddr",
    "account": "ebacctNo", "country_code": "counCd", "branch": "branNm",
}
_OVERSEAS_REQUIRED = ("holder", "bank_name", "swift", "account", "country")


def _reason_codes(reason: str, detail: str, text: str) -> tuple[str, str, str]:
    r = _s(reason)
    rc = ""
    if r:
        if r in LEAVE_REASONS:
            rc = r
        else:
            hits = [k for k, v in LEAVE_REASONS.items() if r.replace(" ", "") in v.replace(" ", "")]
            if len(hits) != 1:
                raise security.InputValidationError(f"reason '{r}'를 모르겠어. 고를 수 있는 값: {', '.join(LEAVE_REASONS.values())}")
            rc = hits[0]
    dcode = ""
    d = _s(detail)
    if d:
        pool = {k: v for k, v in LEAVE_REASON_DETAILS.items() if not rc or v[1] == rc}
        if d in pool:
            dcode = d
        else:
            hits = [k for k, (n, _) in pool.items() if d.replace(" ", "") in n.replace(" ", "")]
            if len(hits) != 1:
                raise security.InputValidationError(f"reason_detail '{d}'를 모르겠어. 고를 수 있는 값: {', '.join(n for n, _ in pool.values())}")
            dcode = hits[0]
        if not rc:
            rc = LEAVE_REASON_DETAILS[dcode][1]
    t = _s(text)
    if len(t) > 20:
        raise security.InputValidationError("reason_text는 20자 이내로 줘(화면 규칙).")
    return rc, dcode, t


def dorm_checkout(
    *,
    date: str = "",
    reason: str = "",
    reason_detail: str = "",
    reason_text: str = "",
    action: str = "apply",
    dorm: str = "",
    refund_bank: str = "",
    refund_account: str = "",
    refund_change_reason: str = "",
    overseas_account: dict[str, Any] | None = None,
    confirmations: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """완전퇴거 신청 / 취소. Saved through SHINE's `glpm/saveGwsaLivinAbanAplyUser` (sic)."""
    act = _s(action).lower() or "apply"
    if act not in ("apply", "cancel"):
        raise security.InputValidationError("action은 apply 또는 cancel이야.")
    c = _client(client)
    plan = _Plan("checkout", act, "완전퇴거 신청" if act == "apply" else "완전퇴거 신청 취소")
    plan.pgm = PGM_CHECKOUT
    u = sf.user(c, PGM_CHECKOUT)
    no = u["user_no"]
    rows = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt01.action", {"dormJoinPsnNo": no, "dormFg": DORM_BOTH, "dormFgChk": "4"}, PGM_CHECKOUT), "GRD_DORM200_01")
    row = _pick_dorm_row(rows, dorm)
    if not row:
        plan.blockers.append("입사 내역이 없어(퇴거신청 대상이 아니야).")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    main = {"dormJoinPsnNo": no, "dormFg": _s(row.get("dormFg")), "joinGvupYn": "N"}
    plan.summary["dorm"] = _dorm_name(row)
    win = _row(_call(c, "gscm/findGwsaChkoutAplyGetYearTerm.action", main, PGM_CHECKOUT), "GRD_DORM400")
    if not win:
        plan.blockers.append("퇴거신청 기간이 아니야.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    last = _ymd(win.get("choicePosbLeavdormDt"))
    if not last:
        plan.blockers.append("선택 가능한 퇴거 일자가 아직 입력되지 않았어. 관악사에 문의해.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    main.update(win)
    plan.summary.update(term=_term(win.get("schyy"), win.get("shtmFg"), win.get("detaShtmFg")), latest_checkout_date=_date(last))
    res = _call(c, "gscm/checkGwsaChkoutAply.action", main, PGM_CHECKOUT)
    rr = (res or {}).get("RESULT")
    cnt = _int((rr if isinstance(rr, dict) else _row(res, "RESULT")).get("cnt")) if rr is not None else 0
    if cnt and cnt > 0:
        plan.blockers.append("이미 등록한 입사포기 신청 내역이 있어서 퇴거신청을 할 수 없어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    data = _call(c, "gscm/findGwsaChkoutAplyUser.action", main, PGM_CHECKOUT)
    d300, d400 = _row(data, "GRD_DORM300"), _row(data, "GRD_DORM400")
    if not d300:
        plan.blockers.append("입사 내역이 없어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    st = _s(d300.get("dormJoinStFg"))
    if st not in ("F010200001", "F010200009", "F010200007"):
        plan.blockers.append(f"거주(재입사)자나 임시퇴거자만 퇴거신청을 할 수 있어(지금: {JOIN_ST_NAMES.get(st, st or '알 수 없음')}).")
    today = _now(c, PGM_CHECKOUT)
    prev_type, prev_st, prev_date = _s(d400.get("leavdormAplyTypeFg")), _s(d400.get("dormLeavdormAplyStFg")), _ymd(d400.get("retiLeavdormDt"))
    cancel_until = _plus_days(prev_date, -4) if prev_date else ""
    if not d400 or prev_type == "F012300003":
        row_status, can_apply, can_cancel = "insert", True, False
    elif prev_st == "F012100001" and cancel_until and today <= cancel_until:
        row_status, can_apply, can_cancel = "update", False, True
    elif prev_st == "F012100005":
        row_status, can_apply, can_cancel = "update", True, False
    else:
        row_status, can_apply, can_cancel = "update", False, False
    if d400 and prev_type == "F012300001":
        plan.summary["existing_request"] = {
            "status": LEAVE_ST_NAMES.get(prev_st, prev_st),
            "checkout_date": _date(prev_date),
            "cancellable_until": _date(cancel_until) if can_cancel else "",
        }
    merged = dict(d300)
    merged.update(d400)
    plan.url = AFF + "glpm/saveGwsaLivinAbanAplyUser.action"  # SHINE's 완전퇴거 screen saves through the 입주포기 action name
    if act == "cancel":
        if not can_cancel:
            plan.blockers.append("취소할 수 있는 퇴거 신청이 없어(신청 상태이고 퇴거일 4일 전까지만 화면이 취소를 열어 줘).")
            return _run(c, plan, confirmations=confirmations, execute=execute)
        body_row = dict(merged)
        body_row.update(
            dormLeavdormAplyStFg="F012100005", tretDt=today, joinGvupYn="N",
            bacctChgYn=_bacct_chg_yn(body_row),
            leavdormAplyTypeFg="F012300001", rowStatus=row_status, locale="ko",
        )
        plan.body = {"DORM400Model": [body_row]}
        plan.shown = _shown({"dormLeavdormAplyStFg": "F012100005", "tretDt": today, "leavdormAplyTypeFg": "F012300001", "rowStatus": row_status})
    else:
        if not can_apply:
            plan.blockers.append("이미 신청한 퇴거 내역이 있어서 새로 신청할 수 없어(취소는 action=cancel)." if can_cancel else "이미 처리된 퇴거 신청이 있어서 바꿀 수 없어.")
            return _run(c, plan, confirmations=confirmations, execute=execute)
        edits: dict[str, Any] = {}
        if not _s(date):
            plan.missing.append(f"date: 퇴거일자(YYYY-MM-DD, {_date(last)}까지)")
        else:
            ymd = _parse_date(date, "date(퇴거일자)")
            _date_rules(c, plan, main, ymd, last, PGM_CHECKOUT, "퇴거일자")
            edits["retiLeavdormDt"] = ymd
            plan.summary["checkout_date"] = _date(ymd)
        rc, dcode, rtext = _reason_codes(reason, reason_detail, reason_text)
        if not rc:
            plan.missing.append("reason: 퇴거 사유(" + ", ".join(LEAVE_REASONS.values()) + ")")
        if not dcode:
            plan.missing.append("reason_detail: 퇴거 상세 사유(\ue000dorm_codes kind=checkout_reason_detail\ue001 참고)")
        if dcode == REASON_TEXT_CODE and not rtext:
            plan.missing.append("reason_text: '기타'를 골랐으면 사유를 20자 이내로 적어.")
        edits.update(leaveAplyFg=rc, leaveAplyDetaFg=dcode, leaveAplyDetaResn=rtext if dcode == REASON_TEXT_CODE else "")
        plan.summary["reason"] = " / ".join(x for x in (LEAVE_REASONS.get(rc, ""), LEAVE_REASON_DETAILS.get(dcode, ("", ""))[0], rtext) if x)
        if overseas_account:
            if not isinstance(overseas_account, dict):
                raise security.InputValidationError("overseas_account는 객체로 줘.")
            if _s(merged.get("foreignerYn")) != "Y":
                plan.blockers.append("해외 계좌 환불은 외국인 학생만 고를 수 있어.")
            bad = [k for k in overseas_account if k not in OVERSEAS_FIELDS]
            if bad:
                raise security.InputValidationError(f"overseas_account에 모르는 항목이 있어: {', '.join(bad)}")
            for k, v in overseas_account.items():
                if len(_s(v)) > 120:
                    raise security.InputValidationError(f"overseas_account.{k}는 120자 이하로 줘.")
            lack = [k for k in _OVERSEAS_REQUIRED if not _s(overseas_account.get(k))]
            if lack:
                plan.missing.append("overseas_account: " + ", ".join(lack))
            edits["frnBacctYn"] = "Y"  # the 해외계좌여부 checkbox handler
            for k, f in OVERSEAS_FIELDS.items():
                if _s(overseas_account.get(k)) or f in merged:  # text boxes reach the row only when typed
                    edits[f] = _s(overseas_account.get(k))
            # The screen keeps the bound domestic bankFg/bacctNo/depotrNm in the row (it only hides that block).
            if _s(refund_change_reason):
                edits["chgResn"] = _s(refund_change_reason)
            plan.summary["refund_account"] = {"source": "해외 계좌", "last4": _mask_account(edits.get("ebacctNo", ""))}
            plan.warnings.append("해외 계좌를 고르면 등록돼 있던 국내 계좌 정보는 지워진다고 화면이 안내해.")
        else:
            acct = _refund_account(c, plan, merged, bank=refund_bank, account=refund_account, change_reason=refund_change_reason)
            edits.update(acct)
            if _s(merged.get("frnBacctYn")) == "Y":
                edits["frnBacctYn"] = "N"  # unticking the checkbox; untouched otherwise
            if _s(merged.get("foreignerYn")) == "Y":
                plan.warnings.append("국내 계좌를 고르면 등록돼 있던 해외 계좌 정보는 지워진다고 화면이 안내해.")
        plan.warnings += [
            "퇴거 예정일 4일 전까지 신청해야 하고, 어기면 벌점 6점이라고 생활관이 안내해.",
            "생활관 안내문은 퇴거신청 이후 취소·변경이 불가하다고 해(화면은 퇴거일 4일 전까지 취소 버튼을 열어 둬).",
            "퇴거 전에 동조교와 청소 점검 일정을 확정해야 해.",
            "매 학년도 말에는 다음 학년도 계속 거주 여부와 상관없이 보증금 환불을 위해 모든 거주자가 완전퇴거 신청을 해야 해.",
        ]
        body_row = dict(merged)
        body_row.update(edits)
        body_row.update(
            joinGvupYn="N",
            bacctChgYn=_bacct_chg_yn(body_row),
            leavdormAplyTypeFg="F012300001",
            rowStatus=row_status,
            locale="ko",
            dormLeavdormAplyStFg="F012100001",
            tretDt="",
        )
        plan.body = {"DORM400Model": [body_row]}
        plan.shown = _shown({**edits, "leavdormAplyTypeFg": "F012300001", "dormLeavdormAplyStFg": "F012100001", "rowStatus": row_status})

        def set_holder(name: str) -> None:
            body_row["depotrNm"] = name

        plan.set_holder = set_holder

    def verify() -> tuple[bool, str]:
        r = _row(_call(c, "gscm/findGwsaChkoutAplyUser.action", main, PGM_CHECKOUT), "GRD_DORM400")
        want = "F012100005" if act == "cancel" else "F012100001"
        ok = _s(r.get("leavdormAplyTypeFg")) == "F012300001" and _s(r.get("dormLeavdormAplyStFg")) == want
        if act == "cancel":
            return ok, "퇴거 신청이 취소된 걸 확인했어." if ok else "취소를 보냈지만 아직 신청 상태로 보여."
        return ok, "퇴거 신청이 저장된 걸 확인했어." if ok else "보냈지만 퇴거 신청 내역이 아직 확인되지 않았어."

    plan.verify = verify
    return _run(c, plan, confirmations=confirmations, execute=execute)


# --- 임시퇴거 (GwsaTmpChkoutAply) ------------------------------------------------------------------------


def dorm_temp_checkout(
    *,
    date: str = "",
    action: str = "apply",
    dorm: str = "",
    confirmations: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """임시퇴거 신청 (방학 중 한시 퇴거). The dormitory says it cannot be cancelled once filed."""
    act = _s(action).lower() or "apply"
    if act not in ("apply", "cancel"):
        raise security.InputValidationError("action은 apply 또는 cancel이야.")
    c = _client(client)
    plan = _Plan("temp_checkout", act, "임시퇴거 신청" if act == "apply" else "임시퇴거 신청 취소")
    plan.pgm = PGM_TEMP
    u = sf.user(c, PGM_TEMP)
    no = u["user_no"]
    rows = _list(_call(c, "gsam/findGwsaLivinAplyPrsnt01.action", {"dormJoinPsnNo": no, "dormFg": DORM_BOTH, "dormFgChk": "4"}, PGM_TEMP), "GRD_DORM200_01")
    row = _pick_dorm_row(rows, dorm)
    if not row:
        plan.blockers.append("입사 내역이 없어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    main = {"dormJoinPsnNo": no, "dormFg": _s(row.get("dormFg"))}
    plan.summary["dorm"] = _dorm_name(row)
    win = _row(_call(c, "gscm/findGwsaTmpChkoutAplyGetYearTerm.action", main, PGM_TEMP), "GRD_DORM400")
    if not win:
        plan.blockers.append("임시퇴거 신청 기간이 아니야(보통 6월 초에 열려).")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    last = _ymd(win.get("choicePosbLeavdormDt"))
    main.update(win)
    plan.summary.update(term=_term(win.get("schyy"), win.get("shtmFg"), win.get("detaShtmFg")), latest_date=_date(last))
    r = _row(_call(c, "gscm/findGwsaTmpChkoutAplyUser.action", main, PGM_TEMP), "GRD_DORM400")
    if not r:
        plan.blockers.append("임시퇴거 신청 대상이 아니야.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    st = _s(r.get("dormJoinStFg"))
    if st not in ("F010200001", "F010200007"):
        plan.blockers.append(f"거주자(재입사 포함)만 임시퇴거를 신청할 수 있어(지금: {JOIN_ST_NAMES.get(st, st or '알 수 없음')}).")
    if _s(r.get("gubun")) == "F012300001" and _s(r.get("dormLeavdormAplyStFg01")) != "F012100005":
        plan.blockers.append("완전퇴거 신청자는 임시퇴거를 신청할 수 없어.")
    today = _now(c, PGM_TEMP)
    prev_type, prev_st, prev_date = _s(r.get("leavdormAplyTypeFg")), _s(r.get("dormLeavdormAplyStFg")), _ymd(r.get("tmpLeavdormAplyDt"))
    cancel_until = _plus_days(prev_date, -4) if prev_date else ""
    if prev_type != "F012300003":
        row_status, can_apply, can_cancel = "insert", True, False
    elif not prev_date:
        # GwsaTmpChkoutAply.js compares against a cut-off it only computes when tmpLeavdormAplyDt is set:
        # without it every comparison is false and both buttons stay disabled.
        row_status, can_apply, can_cancel = "update", False, False
    elif prev_st == "F012100001" and today <= cancel_until:
        row_status, can_apply, can_cancel = "update", False, True
    elif prev_st == "F012100005":
        row_status, can_apply, can_cancel = "update", True, False
    else:
        row_status, can_apply, can_cancel = "update", False, False
    if prev_type == "F012300003":
        plan.summary["existing_request"] = {"status": LEAVE_ST_NAMES.get(prev_st, prev_st), "date": _date(prev_date)}
    plan.url = AFF + "gscm/updateGwsaTmpChkoutAplyUser.action"
    body_row = dict(r)
    if act == "cancel":
        if not can_cancel:
            plan.blockers.append("취소할 수 있는 임시퇴거 신청이 없어.")
            return _run(c, plan, confirmations=confirmations, execute=execute)
        plan.warnings.append("생활관 안내문은 임시퇴거 신청 후 취소가 불가하다고 해. 화면 코드에는 취소 버튼이 남아 있지만 실제로 받아 줄지는 확인되지 않았어.")
        body_row.update(dormLeavdormAplyStFg="F012100005", tretDt=today, rowStatus=row_status)
        plan.shown = _shown({"dormLeavdormAplyStFg": "F012100005", "tretDt": today, "rowStatus": row_status})
    else:
        if not can_apply:
            plan.blockers.append("이미 신청한 임시퇴거가 있어서 새로 신청할 수 없어." if can_cancel else "이미 처리된 임시퇴거 신청이 있어.")
            return _run(c, plan, confirmations=confirmations, execute=execute)
        if not _s(date):
            plan.missing.append("date: 임시퇴거일자(YYYY-MM-DD)" + (f", {_date(last)}까지" if last else ""))
            ymd = ""
        else:
            ymd = _parse_date(date, "date(임시퇴거일자)")
            _date_rules(c, plan, main, ymd, last, PGM_TEMP, "임시퇴거일자")
            plan.summary["date"] = _date(ymd)
        plan.confirm = _confirm_items([(TEMP_CHECKOUT_NOTICE, True)])
        plan.warnings.append("임시퇴거는 신청한 뒤에 취소할 수 없다고 생활관이 안내해. 날짜를 꼭 다시 확인해.")
        edits = {"tmpLeavdormAplyDt": ymd, "retiLeavdormDt": ymd, "leavdormAplyTypeFg": "F012300003", "dormLeavdormAplyStFg": "F012100001", "tretDt": "", "rowStatus": row_status}
        body_row.update(edits)
        plan.shown = _shown(edits)
    plan.body = {"DORM300Model": body_row}

    def verify() -> tuple[bool, str]:
        v = _row(_call(c, "gscm/findGwsaTmpChkoutAplyUser.action", main, PGM_TEMP), "GRD_DORM400")
        want = "F012100005" if act == "cancel" else "F012100001"
        ok = _s(v.get("leavdormAplyTypeFg")) == "F012300003" and _s(v.get("dormLeavdormAplyStFg")) == want
        return ok, ("임시퇴거 신청 상태가 바뀐 걸 확인했어." if ok else "보냈지만 임시퇴거 신청 상태가 아직 확인되지 않았어.")

    plan.verify = verify
    return _run(c, plan, confirmations=confirmations, execute=execute)


# --- 호실선택사항 (GwsaRoomSelctAply) --------------------------------------------------------------------


def dorm_room_option(
    *,
    option: str = "",
    roommate_student_id: str = "",
    confirmations: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """호실선택사항 신청 for a 관악사 passer: 방고정 해지 / 룸메이트 / 여성전용동 / 생활패턴 (one at a time)."""
    o = _s(option).lower()
    o = o if o in ROOM_OPTIONS else _ROOM_OPTION_ALIASES.get(o, o)
    c = _client(client)
    plan = _Plan("room_option", o or "apply", "호실선택사항 신청")
    plan.pgm = PGM_ROOM
    u = sf.user(c, PGM_ROOM)
    no = u["user_no"]
    main: dict[str, Any] = {"dormJoinPsnNo": no, "dormFg": DORM_GWANAK}
    win = _row(_call(c, "gssm/checkGwsaRoomSelctAplyUser.action", main, PGM_ROOM), "GRD_DORM010")
    if not win:
        plan.blockers.append("호실선택사항 신청 기간이 아니야.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    main.update(win)
    plan.summary.update(term=_term(win.get("schyy"), win.get("shtmFg"), win.get("detaShtmFg")), period=_period(win))
    r = _row(_call(c, "gssm/findGwsaRoomSelctAplyUser.action", main, PGM_ROOM), "GRD_DORM200")
    if not r:
        plan.blockers.append("호실선택사항 신청 대상이 아니야.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    if _s(r.get("dormAplyStFg")) != "F010300004":
        plan.blockers.append("합격생만 호실선택사항을 신청할 수 있어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    if _s(r.get("dormPassChk")) == "Y":
        plan.blockers.append("글로벌동은 내·외국인 비율 고정 및 2학기 운영 제도라 호실선택사항 신청이 안 돼.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    current = [k for k, f in (("unfix", "roomFixTrmnYn"), ("roommate", "rmmateStunoYn"), ("female_only", "femaleDvrsDongYn"), ("early_sleeper", "sleepTmMnightBfYn")) if _s(r.get(f)) == "Y"]
    if not current and _s(r.get("rmmateStuno")):
        current = ["roommate"]
    plan.summary["current"] = [ROOM_OPTIONS[k] for k in current] or ["미신청"]
    room_fixed = _s(r.get("roomYn")) == "Y"
    plan.summary["room_fixed_now"] = room_fixed
    if not o:
        plan.missing.append("option: " + ", ".join(f"{k}({v})" for k, v in ROOM_OPTIONS.items()))
        return _run(c, plan, confirmations=confirmations, execute=execute)
    if o not in ROOM_OPTIONS:
        raise security.InputValidationError("option은 " + ", ".join(ROOM_OPTIONS) + " 중 하나야.")
    plan.summary["new"] = ROOM_OPTIONS[o]
    flags = {"roomFixTrmnYn": "N", "rmmateStunoYn": "N", "femaleDvrsDongYn": "N", "sleepTmMnightBfYn": "N", "rmmateStuno": ""}
    mate = ""
    if o == "unfix":
        if not room_fixed:
            plan.blockers.append("고정된 방이 없어서 방고정 해지를 고를 수 없어.")
        flags["roomFixTrmnYn"] = "Y"
    elif o == "roommate":
        if _s(r.get("singleRoomYn")) == "Y":
            plan.blockers.append("1인실이라 룸메이트를 지정할 수 없어.")
        mate = re.sub(r"\s+", "", _s(roommate_student_id))
        if not mate:
            plan.missing.append("roommate_student_id: 함께 살 학생의 학번(예: 2099-12345)")
        elif not re.fullmatch(r"\d{4}-?\d{5}", mate) or len(mate) > 10:
            raise security.InputValidationError("roommate_student_id는 2099-12345 같은 학번 형식으로 줘.")
        mate = re.sub(r"[^0-9|\-]", "", mate)  # the rmmateStuno blur handler
        flags.update(rmmateStunoYn="Y", rmmateStuno=mate)
        plan.summary["roommate"] = "학번 입력됨"
    elif o == "female_only":
        if not (u.get("gen_fg") == "C010600002" and _s(r.get("dormJoinStdFg")) in ("F010100002", "F010100003")):
            plan.blockers.append("여성전용동은 대학원생·연구생 여학생만 고를 수 있어.")
        flags["femaleDvrsDongYn"] = "Y"
    elif o == "early_sleeper":
        flags["sleepTmMnightBfYn"] = "Y"
    names = {"roommate": "룸메이트", "female_only": "여성전용동", "early_sleeper": "생활패턴"}
    if room_fixed and o in names:
        plan.warnings.append(f"지금 방이 고정돼 있어. {names[o]} 신청으로 방고정 해지 됩니다.")
    plan.warnings.append("LnL생활관 운영동(906동, 919C·D동)은 호실선택사항이 해당 안 돼.")
    if o == "none" and not current or (o != "none" and current == [o] and (o != "roommate" or _s(r.get("rmmateStuno")) == mate)):
        plan.blockers.append("지금 상태와 같아서 바꿀 게 없어(화면에서도 체크를 바꾸지 않으면 보낼 내용이 없어).")
    # The screen binds GRD_DORM200 extended with GRD_DORM010, writes roomInfoNm (a display cell) when the room is
    # fixed, and a checkbox click sets the clicked box, resets the other three and empties rmmateStuno when the
    # roommate box is off. The 신청/미신청 labels are only written into the page, never into the row.
    body_row = dict(r)
    body_row.update(win)
    if room_fixed and "roomInfo" in r:
        body_row["roomInfoNm"] = r["roomInfo"]
    body_row.update(flags)
    body_row["rowStatus"] = "update"
    if o == "roommate" and mate and not plan.blockers:
        # save(): with the roommate box ticked the screen first posts the same row to this read-only check.
        chk = _row(c.call(AFF + "gssm/findRmmateStunoYn.action", {"MSV_DORM200": [body_row]}, PGM_ROOM) or {}, "GRD_DORM200_1")
        if _s(chk.get("cnt")) == "0":
            plan.blockers.append("그 학번은 룸메이트로 신청할 수 있는 대상이 아니야(학부-대학원, 장애인-일반, 2인실-1인실, 신축-기존끼리만 돼).")
    plan.url = AFF + "gssm/saveGwsaRoomSelctAplyUser.action"
    plan.body = {"MSV_DORM200": [body_row]}
    plan.shown = _shown(flags)

    def verify() -> tuple[bool, str]:
        v = _row(_call(c, "gssm/findGwsaRoomSelctAplyUser.action", main, PGM_ROOM), "GRD_DORM200")
        ok = all(_s(v.get(k)) == flags[k] for k in ("roomFixTrmnYn", "rmmateStunoYn", "femaleDvrsDongYn", "sleepTmMnightBfYn"))
        return ok, "호실선택사항이 저장된 걸 확인했어." if ok else "보냈지만 저장된 선택이 아직 확인되지 않았어."

    plan.verify = verify
    return _run(c, plan, confirmations=confirmations, execute=execute)


# --- 입주신청 (GwsaLivinAply / GwsaLivinAplyLnL) ---------------------------------------------------------

GUARDIAN_FIELDS = ("fmNm", "zipNo", "currAddr", "detaAddr", "telno", "handpNo")
_GUARDIAN_KEYS = {
    "name": "fmNm", "zip_code": "zipNo", "address": "currAddr", "address_detail": "detaAddr", "phone": "telno", "mobile": "handpNo",
}
_REL = {"부": "A016900003", "father": "A016900003", "아버지": "A016900003", "모": "A016900004", "mother": "A016900004", "어머니": "A016900004"}


def _radio_tag(dorm: str, group: str) -> str:
    """The third part of a building radio's value on the screen (the 입사생 group the radio belongs to)."""
    if dorm == DORM_LNL:
        return "F010100006"
    return "F010100002" if group == "grad" else "F010100001"


def _building_list(dorm: str, std: str) -> list[tuple[Any, ...]]:
    """The building radios the screen shows for this 입사생 구분 (the others stay in hidden blocks)."""
    if dorm == DORM_LNL:
        group = "lnl" if std in ("F010100006", "F010100008") else ""  # GwsaLivinAplyLnL.js shows #sinbun01 only for these
    elif std in ("F010100002", "F010100003"):
        group = "grad"
    elif std in ("F010100001", "F010100004"):
        group = "undergrad"
    else:
        group = ""
    return [b for b in BUILDINGS if b[5] == group] if group else []


def _pick_building(options: list[tuple[Any, ...]], value: str) -> tuple[Any, ...] | None:
    v = _s(value)
    if not v:
        return None
    key = v.lower().replace(" ", "")
    key = _BUILDING_ALIASES.get(key, key)
    for b in options:
        if key in (b[0], b[1]) or v == b[2]:
            return b
    hits = [b for b in options if v.replace(" ", "") in b[2].replace(" ", "")]
    if len(hits) == 1:
        return hits[0]
    raise security.InputValidationError(
        f"building '{v}'를 고를 수 없어. 고를 수 있는 값: " + ", ".join(f"{b[0]}({b[2]})" for b in options)
    )


FATHER, MOTHER = "A016900003", "A016900004"


def _guardian_grid(screen: str, new: bool, saved_rows: list[dict[str, Any]], ds_guard: dict[str, Any]) -> list[dict[str, Any]]:
    """dGridDorm205 as the screen fills it (GwsaLivinAply.js init + dGridDorm205.find).

    A new application binds one row made from DS_GUARD (every key containing "parent", with "parent" removed);
    otherwise the saved GRD_DORM205 rows. The grid is then padded to two rows with `addRow` (blank insert rows)
    and the relation set: the first row 부 when empty, the added row the other parent, reversed when the one
    bound row was 모.
    """
    if new:
        rows = [{k.replace("parent", ""): v for k, v in (ds_guard or {}).items() if "parent" in k}]
    else:
        rows = [dict(r) for r in saved_rows]
    length = len(rows)
    for i in range(2 - length):
        rows.append(shine_screens.blank_row(screen, "dGridDorm205"))
        if not _s(rows[0].get("fmRelFg")):
            rows[0]["fmRelFg"] = FATHER
        if length == 1:
            if rows[0]["fmRelFg"] == FATHER:
                rows[1]["fmRelFg"] = MOTHER
            else:
                rows[1]["fmRelFg"] = FATHER
                rows.reverse()
        else:
            rows[i]["fmRelFg"] = (FATHER, MOTHER)[i]
    return rows


def _fill_guardians(rows: list[dict[str, Any]], given: Any) -> None:
    if not given:
        return
    if not isinstance(given, list) or len(given) > 2:
        raise security.InputValidationError("guardians는 부·모 두 명까지의 목록으로 줘.")
    for g in given:
        if not isinstance(g, dict):
            raise security.InputValidationError("guardians 항목은 객체로 줘.")
        rel = _REL.get(_s(g.get("relation")).lower(), _s(g.get("relation")))
        if rel not in (FATHER, MOTHER):
            raise security.InputValidationError("guardians[].relation은 부 또는 모야.")
        bad = [k for k in g if k not in _GUARDIAN_KEYS and k != "relation"]
        if bad:
            raise security.InputValidationError(f"guardians[]에 모르는 항목이 있어: {', '.join(bad)}")
        target = next((r for r in rows if _s(r.get("fmRelFg")) == rel), None)
        if target is None:
            raise security.InputValidationError("저장된 보호자 줄에 그 관계(부/모)가 없어. 마이스누 화면에서 확인해 줘.")
        for k, f in _GUARDIAN_KEYS.items():
            if k in g and g[k] is not None:
                v = _s(g[k])
                if k in ("address", "address_detail") and len(v) > 80:
                    raise security.InputValidationError(f"guardians[].{k}는 80자 이하로 줘(화면 규칙).")
                if len(v) > 150:
                    raise security.InputValidationError(f"guardians[].{k}는 150자 이하로 줘.")
                if k == "zip_code" and v and not re.fullmatch(r"\d{5}", v):
                    raise security.InputValidationError("guardians[].zip_code는 5자리 우편번호로 줘.")
                if k in ("phone", "mobile", "zip_code"):
                    v = re.sub(r"[^0-9\-+]", "", v)  # the .rule01 focusout handler
                    if k != "zip_code" and v and not re.fullmatch(r"[0-9-]{7,15}", v):
                        raise security.InputValidationError("guardians[] 전화번호 형식이 이상해.")
                target[f] = v


# `.priority_option` inputs in document order (GwsaLivinAply.html): checkboxes, two selects and two text boxes.
_PRIORITY_INPUTS = (
    ("handicapYn", "N"), ("hindTypeFg", ""), ("hindGrdFg", ""), ("whlchrUseYn", "N"), ("meritChildYn", "N"),
    ("hindDetaCtnt", ""), ("sangboYn", "N"), ("carUpTtFlrYn", "N"), ("singleParentHomeYn", "N"),
    ("multCultHomeYn", "N"), ("nkdfctrHomeYn", "N"), ("childBreadwYn", "N"), ("scalWelfrStdYn", "N"),
    ("parentInsuAmtTtAmt", ""), ("personInforYn", "N"),
)
_PRIORITY_CHECKBOXES = tuple(f for f, d in _PRIORITY_INPUTS if d == "N")
# viewController empties these cells for 대학원생·연구생, so they are neither reset nor counted for them.
_GRAD_REMOVED = ("meritChildYn", "sangboYn", "carUpTtFlrYn", "singleParentHomeYn", "multCultHomeYn", "nkdfctrHomeYn", "childBreadwYn")


def _doc_string(row: dict[str, Any], skip: tuple[str, ...] = ()) -> str:
    """`$(".priority_option input:checkbox:checked").each(name +=)`: names of the ticked boxes, in order."""
    return "".join(f for f in _PRIORITY_CHECKBOXES if f not in skip and _s(row.get(f)) == "Y")


def _set_field(row: dict[str, Any], key: str, value: Any) -> bool:
    """BindFields' `setValue` / focusout on a text or hidden value: the row changes, and a bound server row
    (not an `insert` row) becomes `update` when the value really changed. Returns whether it changed."""
    changed = row.get(key) != value
    row[key] = value
    if changed and row.get("rowStatus") != "insert":
        row["rowStatus"] = "update"
    return changed


def _extend(row: dict[str, Any], values: dict[str, Any]) -> None:
    """`$.extend(row, values)`: undefined values are skipped (here: values missing from the source row)."""
    for k, v in values.items():
        if v is not _MISSING:
            row[k] = v


_MISSING = object()


def _src(row: dict[str, Any], key: str) -> Any:
    return row.get(key, _MISSING)


def dorm_apply(
    *,
    program: str = "gwanak",
    action: str = "apply",
    building: str = "",
    phone: str = "",
    email: str = "",
    zip_code: str = "",
    address: str = "",
    address_detail: str = "",
    guardians: Any = None,
    priority: str = "",
    disability_type: str = "",
    disability_grade: str = "",
    disability_detail: str = "",
    wheelchair: bool = False,
    parent_insurance_total: Any = None,
    income_bracket: str = "",
    blood_type: str = "",
    note: str = "",
    refund_bank: str = "",
    refund_account: str = "",
    refund_change_reason: str = "",
    refund_holder: str = "",
    emergency_relation: str = "",
    emergency_name: str = "",
    emergency_phone: str = "",
    next_term_researcher: bool = False,
    integrated_phd: bool = False,
    confirmations: Any = None,
    execute: bool = False,
    client: Any = None,
) -> dict[str, Any]:
    """입주신청 (관악사 or LnL), or cancel (delete) a saved application while the window is open.

    The body is the one GwsaLivinAply.js / GwsaLivinAplyLnL.js `save` builds: the application row is the
    screen's blank `addRow` row for a new application (every dFrmDorm200 field) or the saved row, with the
    load-time values (blood type, 건강보험료, 외국인 여부), the user's edits and the save-time extend on top; the
    student row is GRD_HURT200 + DATE_CHECK; the guardian grid is padded to 부·모 with blank rows; `SNU` is the
    screen's request parameters (no separate term keys).
    """
    prog = _s(program).lower() or "gwanak"
    if prog in ("관악사", "관악", "gwanak"):
        dorm, pgm, deta_buss, screen = DORM_GWANAK, PGM_APPLY, "F0118", "GwsaLivinAply"
    elif prog == "lnl":
        dorm, pgm, deta_buss, screen = DORM_LNL, PGM_APPLY_LNL, "F0163", "GwsaLivinAplyLnL"
    else:
        raise security.InputValidationError("program은 gwanak(관악사) 또는 lnl이야.")
    act = _s(action).lower() or "apply"
    if act not in ("apply", "cancel"):
        raise security.InputValidationError("action은 apply 또는 cancel이야.")
    pr = _s(priority).lower()
    pr = pr if pr in PRIORITY else _PRIORITY_ALIASES.get(pr, pr)
    if pr == "welfare":
        raise security.InputValidationError(
            "맞춤형 복지(scalWelfrStdYn)는 지금 마이스누 입주신청 화면에서 숨겨져 있어서 고를 수 없어(학교 화면 코드가 그 줄을 표시하지 않아)."
        )
    if pr in ("none",):
        pr = ""
    if pr and pr not in PRIORITY:
        raise security.InputValidationError("priority는 " + ", ".join(k for k in PRIORITY if k != "welfare") + " 중 하나야(없으면 none).")
    c = _client(client)
    label = ("LnL " if dorm == DORM_LNL else "관악사 ") + ("입주신청" if act == "apply" else "입주신청 취소")
    plan = _Plan("apply", act, label)
    plan.pgm = pgm
    u = sf.user(c, pgm)
    stuno = u["user_no"]
    rpst = u["user_id"] or stuno
    if dorm == DORM_LNL:
        now_year = _now(c, pgm)[:4]
        if stuno[:4] != now_year or stuno[:6] != f"{now_year}-1":
            plan.blockers.append("LnL 입주신청은 그해 입학한 학부 신입생만 할 수 있어(신청 권한이 없어).")
            return _run(c, plan, confirmations=confirmations, execute=execute)
    year = _year(c, dorm, pgm)
    if not year:
        plan.blockers.append("신청 학기 정보를 읽지 못했어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    if dorm == DORM_LNL and _s(year.get("schyy")) > stuno[:4]:
        plan.blockers.append("LnL은 신입생만 신청할 수 있어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    term = {k: _s(year.get(k)) for k in ("schyy", "shtmFg", "detaShtmFg")}
    plan.summary.update(dorm=DORM_NAMES[dorm], term=_term(term["schyy"], term["shtmFg"], term["detaShtmFg"]))
    base = {"stuno": stuno, "schyy": term["schyy"], "rpstPersNo": rpst, "dormFg": dorm}
    chk7 = _row(_call(c, "gsam/findGwsaLivinAplyCheck7.action", dict(base, shtmFg="U000200001", detaShtmFg="U000300002"), pgm), "CHECK")
    if term["shtmFg"] == "U000200002" and term["detaShtmFg"] == "U000300001" and (_int(chk7.get("cnt")) or 0) > 0:
        plan.blockers.append("입사 신청 접수가 끝났거나 지금 거주자·임시퇴사자라서 입사신청을 할 수 없어.")
    date_chk = _row(_call(c, "gsam/findGwsaLivinAplyCheck2.action", dict(base, shtmFg=term["shtmFg"], detaShtmFg=term["detaShtmFg"]), pgm), "DATE_CHECK")
    if _s(date_chk.get("check5")) != "Y":
        plan.blockers.append("입사신청 기간이 아니야.")
    # ServiceController.requestParam[0]: the screen's defaults + stuno/examStdYn + the DATE_CHECK row (+ reDocYn at save).
    request = {
        "dormFg": dorm,
        "dormAplyDongFg": "F010400010" if dorm == DORM_LNL else "F010400001",
        "dorm1DesireAplyRoomRmmFg": "F011200007" if dorm == DORM_LNL else "F011200002",
        "detaBussCd": deta_buss,
        "stuno": stuno,
        "examStdYn": "N",
    }
    request.update(date_chk)
    data = c.call(AFF + "gsam/findGwsaLivinAplyUser.action", {"SNU": request}, pgm) or {}
    stud = _row(data, "GRD_HURT200")
    saved = _row(data, "GRD_DORM200")
    if not stud:
        plan.blockers.append("학생 기본 정보를 읽지 못했어.")
        return _run(c, plan, confirmations=confirmations, execute=execute)
    # dFrmHurt200 binds nullToString(GRD_HURT200[0]) extended with the DATE_CHECK row.
    stud_row = {k: ("" if v is None else v) for k, v in stud.items()}
    stud_row.update(date_chk)
    foreigner = _s(stud_row.get("foreignerYn")) == "Y"
    if _s(stud_row.get("aplyYn")) == "N":
        plan.blockers.append("이미 등록한 입사신청 내역이 있어(다른 생활관 신청 포함).")
    if _s(stud_row.get("stdFg")) == "U030500006":
        plan.blockers.append("국내교환(IN) 학생은 입사신청 대상이 아니야.")
    chk6 = (c.call(AFF + "gsam/findGwsaLivinAplyCheck6.action", {"SNU": {"strDormJoinPsnNo": stuno, "examStdYn": "N", "stuno": stuno, "schyy": request.get("schyy"), "shtmFg": request.get("shtmFg")}}, pgm) or {}).get("CHECK")
    if isinstance(chk6, dict) and chk6.get("value") is False:
        plan.blockers.append("연건캠퍼스 학생은 관악사 입사신청을 할 수 없어.")

    # --- the screen's load: dFrmDorm200.find, dFrmHurt200.find, dGridDorm205.find, viewController -------------
    new = not saved
    if new:
        dorm_row = shine_screens.blank_row(screen, "dFrmDorm200")
        dorm_row.pop("personInforYn", None)  # init disables #personInfoYn before makeBind's addRow reads the form
    else:
        dorm_row = dict(saved)
    std = _s(dorm_row.get("dormJoinStdFg")) or _s(stud_row.get("dormJoinStdFg"))
    if dorm == DORM_LNL and std == "F010100007" and stuno[5:6] != "1":
        plan.blockers.append("입사신청 대상이 아니야.")
    grad = std in ("F010100002", "F010100003")

    def researcher_auto() -> str:
        if not new:
            return "Y" if _s(dorm_row.get("dormJoinStdFg")) == "F010100003" else "N"
        return "Y"

    stud_row["thtmStdFg"] = (
        ("Y" if _s(dorm_row.get("dormJoinStdFg")) == "F010100003" else "N")
        if not new
        else ("Y" if _s(stud_row.get("stdFg")) == "U030500002" and _s(stud_row.get("stdYn")) == "Y" else "N")
    )
    stud_row["thtmCptnCorsFg"] = "Y" if _s(dorm_row.get("thtmProgCorsFg")) == "C013300003" and _s(stud_row.get("docYn")) == "Y" else "N"
    if "bldtpFg" in stud_row:
        dorm_row["bldtpFg"] = stud_row["bldtpFg"]  # a select: setValue writes the key only
    if "mediInsuAmt" in stud_row:
        _set_field(dorm_row, "mediInsuAmt", stud_row["mediInsuAmt"])
    if dorm == DORM_GWANAK and std == "F010100003":
        stud_row["thtmStdFg"] = researcher_auto()
    if _s(stud_row.get("recherYn")) == "Y":
        stud_row["thtmStdFg"] = researcher_auto()
    if foreigner:
        _set_field(dorm_row, "foreignerYn", "Y")
    if dorm == DORM_LNL and std in ("F010100008", "F010100006") and _s(dorm_row.get("tempDormAplyDongFg")):
        dorm_row["tempDormAplyDongFg"] = _s(dorm_row["tempDormAplyDongFg"]).split("|")[0]
    old_doc = _doc_string(dorm_row)
    g_rows = _guardian_grid(screen, new, _rows(data, "GRD_DORM205"), _row(data, "DS_GUARD"))

    plan.summary["student_type"] = _s(stud_row.get("dormJoinStdFgNm")) or STD_NAMES.get(std, std)
    if saved:
        plan.summary["saved_application"] = {
            "status": APLY_ST_NAMES.get(_s(saved.get("dormAplyStFg")), _s(saved.get("dormAplyStFg"))),
            "applied_on": _date(saved.get("aplyDt")),
        }
    options = _building_list(dorm, std)
    radios = {f"{b[1]}|{_radio_tag(dorm, b[5])}": b for b in options}
    plan.url = AFF + "gsam/saveGwsaLivinAplyUser.action"

    def finish(row_status_405: str | None) -> None:
        """`save`: room choice, the insert-only extend, the always-on extend, guardian rows, reDocYn."""
        checked = radios.get(_s(dorm_row.get("tempDormAplyDongFg")))
        if checked:
            dong, room = checked[1].split("|")
        else:
            dong, room = request["dormAplyDongFg"], request["dorm1DesireAplyRoomRmmFg"]
        if not dorm_row.get("rowStatus"):
            dorm_row["rowStatus"] = "update"
        if dorm_row["rowStatus"] == "insert":
            _extend(dorm_row, {
                "dormJoinPsnNo": _src(stud_row, "stuno"), "genFg": _src(stud_row, "genFg"), "dormFg": request["dormFg"],
                "schyy": _src(request, "schyy"), "shtmFg": _src(request, "shtmFg"), "detaShtmFg": _src(request, "detaShtmFg"),
                "aplySeq": _src(stud_row, "aplySeq"), "thtmColgCd": _src(stud_row, "colgCd"), "thtmSustCd": _src(stud_row, "sustCd"),
                "thtmAvgMrks": _src(stud_row, "avgMrks"), "parentInsuAmtTtAmt": dorm_row.get("parentInsuAmtTtAmt") or 0,
                "foreignerYn": _src(stud_row, "foreignerYn"),
            })
        _extend(dorm_row, {
            "dormAplyDongFg": dong, "dorm1DesireAplyRoomRmmFg": room,
            "dormJoinStdFg": "F010100003" if stud_row.get("thtmStdFg") == "Y" else _src(stud_row, "dormJoinStdFg"),
            "thtmStdFg": _src(stud_row, "stdFg"),
            "thtmCptnCorsFg": _src(stud_row, "progCorsFg"),
            "thtmProgCorsFg": "C013300003" if stud_row.get("thtmCptnCorsFg") == "Y" else _src(stud_row, "cptnCorsFg"),
        })
        for g in g_rows:
            _extend(g, {
                "rowStatus": row_status_405 or g.get("rowStatus") or "update",
                "schyy": _src(dorm_row, "schyy"), "shtmFg": _src(dorm_row, "shtmFg"), "dormFg": _src(dorm_row, "dormFg"),
                "detaShtmFg": _src(dorm_row, "detaShtmFg"), "dormJoinPsnNo": _src(dorm_row, "dormJoinPsnNo"),
            })
        new_doc = _doc_string(dorm_row, _GRAD_REMOVED if grad and dorm == DORM_GWANAK else ())
        snu = dict(request, reDocYn="N" if old_doc == new_doc else "Y")
        plan.body = {"MSV_STUD200": [stud_row], "MSG_DORM205": g_rows, "MSG_DORM200": [dorm_row], "SNU": snu}

    if act == "cancel":
        if not saved:
            plan.blockers.append("취소할 입사신청이 없어.")
            return _run(c, plan, confirmations=confirmations, execute=execute)
        if _s(saved.get("dormAplyStFg")) not in ("F010300001", "F010300006"):
            plan.blockers.append("신청 상태일 때만 취소(삭제)할 수 있어.")
        dorm_row["rowStatus"] = "delete"
        finish("delete")
        plan.shown = {"MSG_DORM200.rowStatus": "delete", "MSG_DORM205.rowStatus": "delete"}
        plan.warnings.append("취소하면 저장된 신청서가 지워져. 기간 안에 다시 신청할 수 있어.")

        def verify_del() -> tuple[bool, str]:
            v = _row(c.call(AFF + "gsam/findGwsaLivinAplyUser.action", {"SNU": request}, pgm) or {}, "GRD_DORM200")
            return (not v), ("입사신청이 지워진 걸 확인했어." if not v else "취소를 보냈지만 신청서가 아직 남아 있어.")

        plan.verify = verify_del
        return _run(c, plan, confirmations=confirmations, execute=execute)

    if _s(stud_row.get("dormPnshScorYn")) == "N":
        plan.blockers.append("상벌점이 6점 이상이면 입사신청을 할 수 없어.")
    if saved and _s(saved.get("dormAplyStFg")) not in ("", "F010300001", "F010300006"):
        plan.blockers.append("이미 선발 결과가 나온 신청이라 고칠 수 없어.")
    stud_touched = False

    def stud_set(key: str, value: Any) -> None:
        nonlocal stud_touched
        if stud_row.get(key) != value:
            stud_row[key] = value
            stud_touched = True

    # 학적 단계 checkboxes (다음 학기 연구생, 석박통합 박사진입): ticking one is a click on the student form.
    if next_term_researcher:
        if not grad:
            raise security.InputValidationError("next_term_researcher(다음 학기 연구생)는 대학원생만 고를 수 있어.")
        stud_set("thtmStdFg", "Y")
    if integrated_phd:
        if _s(stud_row.get("docYn")) != "Y":
            raise security.InputValidationError("integrated_phd(석박통합 박사진입)는 해당 학생만 고를 수 있어.")
        stud_set("thtmCptnCorsFg", "Y")
    plan.summary["next_term_researcher"] = stud_row.get("thtmStdFg") == "Y"
    plan.summary["integrated_phd"] = stud_row.get("thtmCptnCorsFg") == "Y"
    # 연락처·주소 (dFrmHurt200 text boxes; zipNo/addr are written again from the form at the apply click)
    if _s(phone):
        if not sf.valid_phone(phone):
            raise security.InputValidationError("phone은 010-1234-5678 같은 전화번호로 줘.")
        stud_set("handTelno", _s(phone))
    if _s(email):
        if not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}", _s(email)):
            raise security.InputValidationError("email 형식이 이상해.")
        stud_set("email", _s(email))
    if _s(zip_code):
        if not re.fullmatch(r"\d{5}", _s(zip_code)):
            raise security.InputValidationError("zip_code는 5자리 우편번호로 줘.")
        stud_set("zipNo", _s(zip_code))
    for v, what in ((_s(address), "address"), (_s(address_detail), "address_detail"), (_s(note), "note")):
        if len(v) > 200:
            raise security.InputValidationError(f"{what}는 200자 이하로 줘.")
    if _s(address):
        stud_set("addr", _s(address))
    if _s(address_detail):
        stud_set("detaAddr", _s(address_detail))
    if not foreigner and not _s(stud_row.get("zipNo")):
        plan.missing.append("zip_code: 본인 주소 우편번호")
    if not foreigner and not _s(stud_row.get("detaAddr")):
        plan.missing.append("address_detail: 본인 상세주소")
    plan.summary["contact"] = {
        "phone": "등록됨" if _s(stud_row.get("handTelno")) else "없음",
        "email": "등록됨" if _s(stud_row.get("email")) else "없음",
        "address": "입력됨" if _s(stud_row.get("zipNo")) and _s(stud_row.get("addr")) else "없음",
    }
    # 보호자
    _fill_guardians(g_rows, guardians)
    lacks = []
    for g in g_rows[:2]:
        who = {FATHER: "부", MOTHER: "모"}.get(_s(g.get("fmRelFg")), "보호자")
        miss = [k for k, f in _GUARDIAN_KEYS.items() if not _s(g.get(f))]
        if miss:
            lacks.append(f"{who}({', '.join(miss)})")
    if lacks:
        plan.missing.append("guardians: 보호자(부·모) 정보를 모두 채워야 해 - 빠진 항목: " + "; ".join(lacks))
    plan.summary["guardians"] = [
        {"relation": {FATHER: "부", MOTHER: "모"}.get(_s(g.get("fmRelFg")), ""), "complete": all(_s(g.get(f)) for f in GUARDIAN_FIELDS)}
        for g in g_rows[:2]
    ]
    # 우선선발 (.priority_option): a click on one box resets every other input of the block.
    if pr and foreigner:
        raise security.InputValidationError("외국인 학생은 우선선발 항목을 고를 수 없어.")
    if pr and grad and dorm == DORM_GWANAK and PRIORITY[pr][0] in _GRAD_REMOVED:
        raise security.InputValidationError("대학원생은 우선선발 항목 중 장애인만 고를 수 있어.")
    codes = sf.codes(c, "A0199|A0169|U0710|C0170|C0192", pgm)
    current = [k for k, (f, _) in PRIORITY.items() if _s(dorm_row.get(f)) == "Y"]
    want = pr
    clear_all = _s(priority).lower() in ("none", "없음") and bool(current)
    if (want and want not in current) or clear_all:
        present = [(f, d) for f, d in _PRIORITY_INPUTS if not (grad and dorm == DORM_GWANAK and f in _GRAD_REMOVED)]
        clicked = PRIORITY[want][0] if want else PRIORITY[current[0]][0]
        for f, d in present:
            if f == clicked:
                continue
            if f in ("hindDetaCtnt", "parentInsuAmtTtAmt"):
                _set_field(dorm_row, f, d)  # text box: setValue fires focusout
            else:
                dorm_row[f] = d  # checkbox / select: setValue writes the key only
        _set_field(dorm_row, clicked, "Y" if want else "N")
    handicap = _s(dorm_row.get("handicapYn")) == "Y"
    if handicap:
        if _s(disability_type):
            _set_field(dorm_row, "hindTypeFg", sf.pick_code(codes.get("C0170", []), disability_type, what="장애 유형"))
        if _s(disability_grade):
            _set_field(dorm_row, "hindGrdFg", sf.pick_code(codes.get("C0192", []), disability_grade, what="장애 정도"))
        if _s(disability_detail):
            if len(_s(disability_detail)) > 30:
                raise security.InputValidationError("disability_detail은 30자 이하로 줘(화면 규칙).")
            _set_field(dorm_row, "hindDetaCtnt", _s(disability_detail))
        if wheelchair:
            _set_field(dorm_row, "whlchrUseYn", "Y")
        if not (_s(dorm_row.get("hindTypeFg")) and _s(dorm_row.get("hindGrdFg")) and _s(dorm_row.get("hindDetaCtnt"))):
            plan.missing.append("disability_type, disability_grade, disability_detail: 장애 유형·정도·상세 내용(30자 이내)")
    elif _s(disability_type) or _s(disability_grade) or _s(disability_detail) or wheelchair:
        raise security.InputValidationError("장애 정보는 priority=handicap일 때만 넣을 수 있어.")
    if parent_insurance_total not in (None, ""):
        raise security.InputValidationError("parent_insurance_total은 맞춤형 복지 항목에만 쓰이는데, 그 항목은 지금 화면에서 숨겨져 있어.")
    now_pr = [k for k, (f, _) in PRIORITY.items() if _s(dorm_row.get(f)) == "Y"]
    plan.summary["priority"] = PRIORITY[now_pr[0]][1] if now_pr else "없음"
    if now_pr:
        plan.warnings.append("우선선발 대상은 등록 기간에 증빙 서류를 내야 해(생활관 '등록' 안내 참고).")
    # 소득분위 (.earnstag_option)
    ib = _s(income_bracket)
    if ib.lower() in ("none", "없음"):
        if _s(dorm_row.get("earnStagAplyYn")) == "Y":
            _set_field(dorm_row, "earnStagAplyYn", "N")
            _set_field(dorm_row, "earnStagVal", "")
    elif ib:
        if now_pr:
            raise security.InputValidationError("income_bracket(소득분위)은 우선선발 항목과 같이 고를 수 없어.")
        if foreigner or grad:
            raise security.InputValidationError("소득분위 신청은 내국인 학부생만 할 수 있어.")
        _set_field(dorm_row, "earnStagAplyYn", "Y")
        _set_field(dorm_row, "earnStagVal", sf.pick_code(codes.get("U0710", []), ib, what="소득분위"))
    if _s(dorm_row.get("earnStagAplyYn")) == "Y":
        plan.summary["income_bracket"] = sf.code_name(codes.get("U0710", []), _s(dorm_row.get("earnStagVal"))) or _s(dorm_row.get("earnStagVal"))
        if not _s(dorm_row.get("earnStagVal")):
            plan.missing.append("income_bracket: 소득분위(학자금 지원구간)")
    # 혈액형 (select; its focusout copies the value onto the student row)
    if _s(blood_type):
        bt = sf.pick_code(codes.get("A0199", []), blood_type, what="혈액형")
        _set_field(dorm_row, "bldtpFg", bt)
        stud_set("bldtpFg", bt)
    if not _s(dorm_row.get("bldtpFg")):
        plan.missing.append("blood_type: 혈액형(A형/B형/O형/AB형)")
    plan.summary["blood_type"] = sf.code_name(codes.get("A0199", []), _s(dorm_row.get("bldtpFg"))) or _s(dorm_row.get("bldtpFg"))
    # 비상연락처·건강상특이사항
    if _s(emergency_relation):
        _set_field(dorm_row, "emergCoctPsnRelNm", sf.pick_code(codes.get("A0169", []), emergency_relation, what="비상연락처 관계"))
    if _s(emergency_name):
        if len(_s(emergency_name)) > 50:
            raise security.InputValidationError("emergency_name은 50자 이하로 줘.")
        _set_field(dorm_row, "emergCoctPsnNm", _s(emergency_name))
    if _s(emergency_phone):
        ep = re.sub(r"[^0-9\-+]", "", _s(emergency_phone))
        if not re.fullmatch(r"[0-9-]{7,15}", ep):
            raise security.InputValidationError("emergency_phone 형식이 이상해.")
        _set_field(dorm_row, "emergCoctPsnTelno", ep)
    if _s(note):
        _set_field(dorm_row, "remk", _s(note))
    if not (_s(dorm_row.get("emergCoctPsnRelNm")) and _s(dorm_row.get("emergCoctPsnNm")) and _s(dorm_row.get("emergCoctPsnTelno"))):
        plan.missing.append("emergency_relation, emergency_name, emergency_phone: 비상연락처(관계·이름·전화)")
    plan.summary["emergency_contact"] = {
        "relation": sf.code_name(codes.get("A0169", []), _s(dorm_row.get("emergCoctPsnRelNm"))) or _s(dorm_row.get("emergCoctPsnRelNm")),
        "name_and_phone": "입력됨" if _s(dorm_row.get("emergCoctPsnNm")) and _s(dorm_row.get("emergCoctPsnTelno")) else "없음",
    }
    # 환불 계좌 (bankFg select + bacctNo text; a change empties 예금주 until the 인증 button fills it)
    bank_in, acct_in = _s(refund_bank), _s(refund_account)
    from_stud = False
    if not bank_in and not acct_in and not (_s(dorm_row.get("bankFg")) and _s(dorm_row.get("bacctNo"))):
        if _s(stud_row.get("bankFg")) and _s(stud_row.get("bacctNo")):
            bank_in, acct_in, from_stud = _s(stud_row["bankFg"]), _s(stud_row["bacctNo"]), True
    on_file = {k: _s(dorm_row.get(k)) for k in ("bankFg", "bacctNo", "depotrNm")}
    acct = _refund_account(
        c, plan, on_file, bank=bank_in, account=acct_in, change_reason=refund_change_reason or "입사신청 환불계좌",
        holder=refund_holder or (_s(stud_row.get("depotrNm")) if from_stud and foreigner else ""),
        allow_holder=foreigner, certify=not foreigner,
    )
    acct.pop("chgResn", None)  # the application form has no 계좌변경사유 box
    if from_stud and "refund_account" in plan.summary:
        plan.summary["refund_account"]["source"] = "학적에 등록된 계좌(보낼 때 계좌 인증)"
    for k in ("bankFg", "bacctNo", "depotrNm"):
        if k in acct:
            _set_field(dorm_row, k, acct[k])
    # 신청 동(인실): a click on a radio of the visible block
    chosen = _pick_building(options, building) if options else None
    if options:
        if chosen is not None:
            _set_field(dorm_row, "tempDormAplyDongFg", f"{chosen[1]}|{_radio_tag(dorm, chosen[5])}")
        else:
            chosen = radios.get(_s(dorm_row.get("tempDormAplyDongFg")))
        if chosen is None:
            plan.missing.append("building: 신청 동(인실) - " + ", ".join(f"{b[0]}({b[2]})" for b in options))
    elif _s(building):
        plan.warnings.append("이 입사생 구분은 화면에 동 선택이 없어서 기본값으로 보내.")
    confirm: list[tuple[tuple[str, str], bool]] = []
    if chosen:
        plan.summary["building"] = chosen[2]
        if chosen[3]:
            confirm.append((chosen[3], chosen[4]))
            fld = {PLEDGE_NEW[0]: "chkRd01", PLEDGE_GENERAL[0]: "chkRd02", PLEDGE_MULTI[0]: "chkRd03", PLEDGE_GLOBAL[0]: "chkRd04"}[chosen[3][0]]
            if chosen[3][0] in sf.norm_confirmations(confirmations):
                _set_field(dorm_row, fld, "Y")  # the pledge's 확인 checkbox
    plan.confirm = _confirm_items(confirm)
    if plan.blockers:
        return _run(c, plan, confirmations=confirmations, execute=execute)
    # 서버 확인 (validate: checkZipNo / checkAvgMrks, read-only calls the screen makes before saving)
    if dorm == DORM_GWANAK and not foreigner and not handicap and not lacks:
        zc = _row(
            _call(
                c,
                "gsam/findGwsaLivinAplyCheck3_1.action",
                {
                    "zipNoBu": _s(g_rows[0].get("zipNo")), "zipNoMo": _s(g_rows[1].get("zipNo")),
                    "currAddrNoBu": _s(g_rows[0].get("currAddr")), "currAddrNoMo": _s(g_rows[1].get("currAddr")),
                    "allYn": "Y", "dormJoinStdFg": std, "dormFg": DORM_GWANAK,
                },
                pgm,
            ),
            "CHECK",
        )
        if (_int(zc.get("cnt")) or 0) != 0:
            plan.blockers.append("보호자 주소가 신청할 수 없는 지역(서울·서울 근교)이야.")
    if not handicap:
        gc = _row(
            _call(
                c,
                "gsam/findGwsaLivinAplyCheck3_2.action",
                {"dormFg": dorm, "foreignerYn": _s(stud_row.get("foreignerYn")), "dormJoinStdFg": std, "colgCd": _s(stud_row.get("colgCd")), "avgMrks": _s(stud_row.get("avgMrks"))},
                pgm,
            ),
            "CHECK",
        )
        if (_int(gc.get("cnt")) or 0) != 0:
            plan.blockers.append("입사신청 성적 자격이 미달이야.")
    # 신청 click: aplyDt / dormAplyStFg, then save("insert")
    _set_field(dorm_row, "aplyDt", _now(c, pgm))
    _set_field(dorm_row, "dormAplyStFg", "F010300001")
    if stud_touched and stud_row.get("rowStatus") != "insert":
        stud_row["rowStatus"] = "update"
    finish("insert" if new else None)
    plan.shown = _shown(
        {
            **{k: dorm_row.get(k) for k in (f for f, _ in _PRIORITY_INPUTS) if k in dorm_row and k != "hindDetaCtnt"},
            "earnStagAplyYn": dorm_row.get("earnStagAplyYn"), "earnStagVal": dorm_row.get("earnStagVal"),
            "bldtpFg": dorm_row.get("bldtpFg"), "bankFg": dorm_row.get("bankFg"), "bacctNo": _s(dorm_row.get("bacctNo")),
            "depotrNm": _s(dorm_row.get("depotrNm")), "tempDormAplyDongFg": dorm_row.get("tempDormAplyDongFg"),
            "dormAplyDongFg": dorm_row.get("dormAplyDongFg"), "dorm1DesireAplyRoomRmmFg": dorm_row.get("dorm1DesireAplyRoomRmmFg"),
            "dormJoinStdFg": dorm_row.get("dormJoinStdFg"), "rowStatus": dorm_row.get("rowStatus"),
            "handTelno": stud_row.get("handTelno"), "email": stud_row.get("email"), "zipNo": stud_row.get("zipNo"),
            "addr": stud_row.get("addr"), "detaAddr": stud_row.get("detaAddr"),
            "emergCoctPsnRelNm": dorm_row.get("emergCoctPsnRelNm"), "emergCoctPsnNm": dorm_row.get("emergCoctPsnNm"),
            "emergCoctPsnTelno": dorm_row.get("emergCoctPsnTelno"),
            "guardians": "부·모 2명(내용은 보여주지 않아)",
        }
    )
    plan.warnings.append("신청 후 '입사신청 확인증' 출력은 마이스누 화면에서 해(이 도구는 출력하지 않아).")
    if saved:
        plan.warnings.append("이미 저장된 신청서가 있어. 보내면 마지막으로 보낸 내용으로 바뀌어(기간 안에는 계속 수정 가능).")
    dong = dorm_row.get("dormAplyDongFg")

    def set_holder(name: str) -> None:
        dorm_row["depotrNm"] = name

    plan.set_holder = set_holder

    def verify() -> tuple[bool, str]:
        v = _row(c.call(AFF + "gsam/findGwsaLivinAplyUser.action", {"SNU": request}, pgm) or {}, "GRD_DORM200")
        ok = _s(v.get("dormAplyStFg")) == "F010300001" and _s(v.get("dormAplyDongFg")) == dong
        return ok, "입사신청서가 저장된 걸 확인했어." if ok else "보냈지만 저장된 신청서가 아직 확인되지 않았어."

    plan.verify = verify
    return _run(c, plan, confirmations=confirmations, execute=execute)
