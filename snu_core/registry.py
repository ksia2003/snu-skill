"""
Unified Tool Registry (`snu_core.registry`).

Hardened in Round 2:
- Three-tier access control (`access_tier`: `"public"`, `"personal-read"`, `"full"`):
  - `public`: unauthenticated public catalog/hours/facilities/proxy tools ONLY (zero personal data).
  - `personal-read`: adds personal loan status & authenticated PDF/web viewing (no mutations).
  - `full`: adds interactive auth save/login, loan renewal, hold submission, and request cancellation.
- Removed `out_path` from remote `library_download` schema (no arbitrary remote file writes).
- Remote PDF tools (`library_pdf_toc`, `library_pdf_view`) enforce `allow_arbitrary_local=False`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from . import auth, campus, certificates, dept_notices, etl, etl_acts, lecture_eval, library, library_seats, mysnu, portal, scholarship, student_status, sugang, sugang_account, sugang_plan, tuition

ACCESS_MODES = ("public", "personal-read", "full")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    summary: str
    description: str
    schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    returns_images: bool = False
    read_only: bool = True
    destructive: bool = False
    access_tier: str = "personal-read"  # "public" | "personal-read" | "full"


def is_tool_allowed_in_mode(spec: ToolSpec, access_mode: str) -> bool:
    if access_mode not in ACCESS_MODES:
        raise ValueError(f"알 수 없는 access_mode야: {access_mode!r}")
    if access_mode == "public":
        return spec.access_tier == "public"
    if access_mode == "personal-read":
        return spec.access_tier in ("public", "personal-read")
    return True



ATTACHMENTS_SCHEMA: dict[str, Any] = {
    "type": "array",
    "maxItems": 5,
    "items": {
        "oneOf": [
            {"type": "string", "maxLength": 1000},
            {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "maxLength": 1000},
                    "name": {"type": "string", "maxLength": 200},
                    "content_base64": {"type": "string", "maxLength": 35_000_000},
                },
                "additionalProperties": False,
            },
        ]
    },
    "default": [],
    "description": "증빙 파일: data 폴더의 downloads/ 또는 uploads/ 아래 경로, 또는 {name, content_base64}",
}

TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="auth_status",
        summary="서울대 통합 로그인 상태 확인",
        description="현재 저장된 서울대 통합 로그인(SNU SSO) 및 중앙도서관 세션의 유효 여부를 확인합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda _a: auth.auth_status(),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="auth_login",
        summary="서울대 통합 로그인 창 열기 (비차단)",
        description="서울대 공식 도메인으로 브라우저 로그인 창(또는 원격 로그인 뷰)을 즉시 엽니다. 사용자가 로그인을 마친 뒤 `auth_save` 또는 `auth_status`로 완료를 확인합니다.",
        schema={
            "type": "object",
            "properties": {
                "target_url": {
                    "type": "string",
                    "maxLength": 1024,
                    "description": "로그인 후 이동할 서울대 공식 https URL (생략 시 도서관 내 서재)",
                },
                "user_id": {
                    "type": "string",
                    "maxLength": 64,
                    "description": "원격 서버 모드에서 보안 카드를 받을 사용자 ID (로컬에서는 불필요)",
                },
                "minutes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 30,
                    "default": 15,
                    "description": "로그인 유효 대기 시간(분)",
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: auth.auth_login(
            target_url=a.get("target_url", ""),
            user_id=a.get("user_id", ""),
            minutes=a.get("minutes", 15),
            wait_for_completion=False,
        ),
        read_only=False,
        access_tier="full",
    ),
    ToolSpec(
        name="auth_save",
        summary="브라우저 로그인 세션 저장 및 검증",
        description="열려 있는 브라우저에서 서울대 통합 로그인 완료 상태를 확인하고 서버 검증 후 세션을 저장합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda _a: auth.auth_save(),
        read_only=False,
        access_tier="full",
    ),
    ToolSpec(
        name="library_search",
        summary="서울대 중앙도서관 자료 통합 검색",
        description="소장 종이책(books), 온라인 전자책(ebooks), 학술논문(articles), 서울대 학위논문(thesis), 수업 지정도서(course), 통합검색(all)을 수행합니다. 로그인 없이 즉시 조회됩니다.",
        schema={
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "maxLength": 500, "description": "검색어"},
                "search_type": {
                    "type": "string",
                    "enum": ["books", "ebooks", "articles", "thesis", "course", "all"],
                    "default": "books",
                    "description": "검색 종류",
                },
                "field": {
                    "type": "string",
                    "enum": ["any", "title", "creator", "sub", "course", "prof", "dept"],
                    "default": "any",
                    "description": "검색 필드",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 5},
                "offset": {"type": "integer", "minimum": 0, "maximum": 1000, "default": 0},
                "available_only": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_search(
            a["query"],
            search_type=a.get("search_type", "books"),
            field=a.get("field", "any"),
            limit=a.get("limit", 5),
            offset=a.get("offset", 0),
            available_only=a.get("available_only", False),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_resolve",
        summary="자료 ID에서 원문·전자책 접속 URL 추출",
        description="도서관 record_id 또는 상세 페이지 주소에서 실제 온라인 원문 PDF/전자책 열람기 주소와 서울대 교외접속 주소를 추출합니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "maxLength": 1024, "description": "도서관 record_id 또는 공개 URL"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_resolve(a["target"]),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_domestic",
        summary="국내 전자책 도서관(북큐브·예스24·교보) 통합 검색",
        description="서울대와 연동된 국내 전자책 플랫폼(북큐브, 예스24, 교보문고 전자도서관)의 소장 여부를 조회합니다.",
        schema={
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "maxLength": 300},
                "platform": {
                    "type": "string",
                    "enum": ["all", "bookcube", "yes24", "kyobo"],
                    "default": "all",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_domestic(
            a["query"],
            platform=a.get("platform", "all"),
            limit=a.get("limit", 5),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_hours",
        summary="중앙도서관 및 분관 오늘 실시간 운영시간 조회",
        description="중앙도서관(본관·관정관)과 각 분관의 오늘 자료실·열람실 운영시간과 현재 운영 여부를 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "branch": {"type": "string", "maxLength": 100, "default": ""},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_hours(branch=a.get("branch", "")),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_facilities",
        summary="스터디룸·관정관·열람실 등 시설 예약 안내 및 링크 조회",
        description="중앙도서관 본관·관정관 그룹스터디룸, 관정미디어플렉스 등 시설 예약 진입 경로를 조회합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda _a: library.library_facilities(),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_spaces",
        summary="서울대 모든 도서관의 열람실·스터디룸·캐럴·라운지 안내 (이용 시간·규칙·예약 방법)",
        description="서울대 도서관 시설 안내 목록(중앙도서관 본관·관정관과 사회과학·경영·농학·수의학·음악·의학·국제학·치의학·법학 등 분관)에서 열람실, 그룹스터디룸, 1인 학습실, 노트북존, 캐럴, 라운지 등 39곳 남짓의 위치·층·이용 시간·연락처·이용 규칙·예약 방법(현장, 앱, 신청서, 예약 사이트 링크)을 돌려줍니다. `query`로 이름·규칙 검색, `library`로 도서관을 거릅니다. 로그인 없이 됩니다. 관정관·본관의 실시간 좌석과 예약은 `library_seat_status`·`library_seats_free`·`library_rooms_free`를 쓰세요.",
        schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "maxLength": 100, "default": "", "description": "시설 이름·규칙 검색어 (예: 스터디룸, 24시간, 노트북)"},
                "library": {"type": "string", "maxLength": 60, "default": "", "description": "도서관 이름 일부 (예: 관정관, 경영, 법학)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_spaces(a.get("query", ""), library=a.get("library", "")),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_seat_status",
        summary="관정관·본관 열람실·스터디룸 실시간 좌석 현황과 구역 번호 (본인 로그인)",
        description="중앙도서관 좌석 예약 사이트에서 관정관·본관 모든 구역의 지금 남은 좌석/전체 좌석과 구역 번호(`sector`), 예약 방식(`kind`: seat=좌석 예약, room=그룹스터디룸 등 방 단위 시간 예약, onsite=현장 배정만, not_online=온라인 예약 불가, closed=이용 제한)을 돌려줍니다. 학교 사이트가 로그인한 사람에게만 보여 주므로 본인 로그인이 필요합니다. 다른 분관 시설은 `library_spaces`를 쓰세요.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda _a: library_seats.library_seat_status(),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_seats_free",
        summary="열람실 한 구역의 빈 좌석 번호 (시간대 지정)",
        description="열람실 좌석 구역(`library_seat_status`의 kind=seat) 하나에서 주어진 시간대에 예약할 수 있는 좌석 번호를 돌려줍니다. `sector`는 구역 번호나 이름(예: `17202`, `7A 2구역`, `3B`)입니다. 시작 시각을 생략하면 다음 30분 단위 시각부터, 시간을 생략하면 3시간(마감까지)입니다. 열람실은 당일만, 07:00~23:00, 1~6시간 예약입니다.",
        schema={
            "type": "object",
            "required": ["sector"],
            "properties": {
                "sector": {"type": "string", "maxLength": 60, "description": "구역 번호 또는 이름"},
                "date": {"type": "string", "maxLength": 12, "default": "", "description": "YYYY-MM-DD, today, tomorrow, +2 (생략 시 오늘)"},
                "start": {"type": "string", "maxLength": 8, "default": "", "description": "시작 시각 HH:MM (30분 단위)"},
                "hours": {"type": "number", "minimum": 0.5, "maximum": 6, "description": "이용 시간(시간, 0.5 단위)"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 600, "default": 80},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_seats_free(
            a["sector"], date=a.get("date", ""), start=a.get("start", ""), hours=a.get("hours"), limit=a.get("limit", 80)
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_rooms_free",
        summary="그룹스터디룸·미디어 공간의 날짜별 빈 시간대와 인원 조건",
        description="관정관·본관의 방 단위 예약 공간(그룹스터디룸 20·10·8·6인실, 창의미디어스페이스, 미디어캐럴, XR Experience Center, Creative Media Studio, 본관 미디어 랩) 각 방의 그 날 빈 시간대(30분 단위)와 최소·최대 인원을 돌려줍니다. 오늘부터 3일 뒤까지 조회·예약할 수 있습니다. `people`을 주면 그 인원으로 쓸 수 있는 구역만, `sector`를 주면 그 구역만 봅니다.",
        schema={
            "type": "object",
            "properties": {
                "date": {"type": "string", "maxLength": 12, "default": "", "description": "YYYY-MM-DD, today, tomorrow, +2 (생략 시 오늘)"},
                "sector": {"type": "string", "maxLength": 60, "default": "", "description": "구역 번호 또는 이름 (생략 시 전체)"},
                "people": {"type": "integer", "minimum": 0, "maximum": 30, "default": 0, "description": "본인 포함 인원"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_rooms_free(date=a.get("date", ""), sector=a.get("sector", ""), people=a.get("people", 0)),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_my_bookings",
        summary="내 열람실 좌석·스터디룸 예약 내역과 진행 중인 예약",
        description="좌석 예약 사이트의 내 예약(예약번호 `id`, 상태, 장소, 좌석·방, 시작·종료, 반납 시각)과 지금 취소·반납·연장·좌석 이동이 가능한지(`can_cancel` 등)를 돌려줍니다. 기본 기간은 30일 전부터 7일 뒤까지입니다. `id`로 `library_booking_act`를 부릅니다.",
        schema={
            "type": "object",
            "properties": {
                "since": {"type": "string", "maxLength": 12, "default": "", "description": "YYYY-MM-DD"},
                "until": {"type": "string", "maxLength": 12, "default": "", "description": "YYYY-MM-DD"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_my_bookings(since=a.get("since", ""), until=a.get("until", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_seat_book",
        summary="열람실 좌석 예약 (기본은 미리 보기, 전체 모드)",
        description="열람실 좌석 하나를 예약합니다. `sector`(구역 번호·이름), `seat`(좌석 번호, `library_seats_free`에서 확인), 시작 시각과 이용 시간(1~6시간)을 줍니다. 기본은 미리 보기로 좌석이 그 시간에 비어 있는지 확인만 하고 아무것도 보내지 않습니다. `execute=true`면 실제로 예약합니다. 예약 뒤 30분 안에 열람실 키오스크에서 배정을 확인해야 하며, 안 하면 자동 반납되고 예약 부도로 쌓입니다(5회면 10일간 배정 불가). 이미 다른 예약이 있으면 사이트가 거절하고 그 예약 정보를 돌려줍니다.",
        schema={
            "type": "object",
            "required": ["sector", "seat"],
            "properties": {
                "sector": {"type": "string", "maxLength": 60, "description": "구역 번호 또는 이름"},
                "seat": {"type": "string", "maxLength": 40, "description": "좌석 번호 (예: 3501)"},
                "date": {"type": "string", "maxLength": 12, "default": "", "description": "YYYY-MM-DD, today, tomorrow, +2 (생략 시 오늘)"},
                "start": {"type": "string", "maxLength": 8, "default": "", "description": "시작 시각 HH:MM (생략 시 다음 30분 단위)"},
                "hours": {"type": "number", "minimum": 1, "maximum": 6, "description": "이용 시간(시간, 0.5 단위, 기본 3)"},
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 예약 (기본 false = 미리 보기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_seat_book(
            a["sector"], a["seat"], date=a.get("date", ""), start=a.get("start", ""), hours=a.get("hours"), execute=a.get("execute", False)
        ),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    ToolSpec(
        name="library_room_book",
        summary="그룹스터디룸·미디어 공간 예약 (기본은 미리 보기, 전체 모드)",
        description="방 단위 공간(그룹스터디룸 등)을 날짜·시각·시간(30분~3시간)으로 예약합니다. 본인은 자동으로 들어가고, 최소 인원을 채울 동반 이용자를 `members`에 `{\"name\": \"이름\", \"student_id\": \"학번\"}`로 줍니다(학교가 이름·학번을 확인). 사용 용도 `purpose`(강의·과제·동아리활동·연구·취업·기타)가 필요하고, 연락처·이메일은 학교에 등록된 값을 그대로 씁니다(출력하지 않음, 바꾸려면 `phone`·`email`). 서약서 동의가 필요한 방이면 미리 보기에 서약 내용(`pledge`)을 돌려주니, 학생이 동의하면 `agree_pledge=true`로 부릅니다. 기본은 미리 보기로 빈 시간·인원·동반자 확인만 하고 아무것도 보내지 않습니다. `execute=true`면 실제로 예약합니다. 연장은 안 되고, 시작 전에 `library_booking_act`로 취소할 수 있습니다.",
        schema={
            "type": "object",
            "required": ["sector", "room", "start"],
            "properties": {
                "sector": {"type": "string", "maxLength": 60, "description": "구역 번호 또는 이름 (예: 14103, 4층 6인실)"},
                "room": {"type": "string", "maxLength": 40, "description": "방 이름 (예: G405, STUDIO A)"},
                "date": {"type": "string", "maxLength": 12, "default": "", "description": "YYYY-MM-DD, today, tomorrow, +2 (생략 시 오늘)"},
                "start": {"type": "string", "maxLength": 8, "description": "시작 시각 HH:MM (30분 단위)"},
                "hours": {"type": "number", "minimum": 0.5, "maximum": 3, "default": 2, "description": "이용 시간(시간, 0.5 단위)"},
                "purpose": {"type": "string", "enum": list(library_seats.PURPOSES), "default": "과제"},
                "members": {
                    "type": "array",
                    "maxItems": 30,
                    "items": {
                        "type": "object",
                        "required": ["name", "student_id"],
                        "properties": {"name": {"type": "string", "maxLength": 40}, "student_id": {"type": "string", "maxLength": 20}},
                        "additionalProperties": False,
                    },
                    "default": [],
                    "description": "본인 외 동반 이용자",
                },
                "phone": {"type": "string", "maxLength": 20, "default": "", "description": "연락처 (생략 시 학교 등록값)"},
                "email": {"type": "string", "maxLength": 254, "default": "", "description": "이메일 (생략 시 학교 등록값)"},
                "agree_pledge": {"type": "boolean", "default": False, "description": "방의 서약서 내용에 학생이 동의함"},
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 예약 (기본 false = 미리 보기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_room_book(
            a["sector"], a["room"], date=a.get("date", ""), start=a["start"], hours=a.get("hours", 2), purpose=a.get("purpose", "과제"),
            members=a.get("members") or [], phone=a.get("phone", ""), email=a.get("email", ""),
            agree_pledge=a.get("agree_pledge", False), execute=a.get("execute", False),
        ),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    ToolSpec(
        name="library_booking_act",
        summary="내 좌석·스터디룸 예약 취소·반납·연장·좌석 이동 (기본은 미리 보기, 전체 모드)",
        description="`library_my_bookings`의 예약 `id` 하나에 대해: `cancel`(사용 시작 전 예약 취소), `return`(사용 중인 좌석 반납), `extend`(사용 중인 열람실 좌석 연장, `hours`, 기본 1시간, 뒤 예약·운영 종료 시각까지), `move`(사용 중 같은 구역의 다른 빈 좌석 `seat`로 이동). 기본은 미리 보기로 상태와 가능 여부만 확인하고 아무것도 보내지 않습니다. `execute=true`면 실제로 보내고 바뀐 예약 상태를 다시 읽어 돌려줍니다.",
        schema={
            "type": "object",
            "required": ["action", "id"],
            "properties": {
                "action": {"type": "string", "enum": list(library_seats.ACTIONS)},
                "id": {"type": "integer", "minimum": 1, "description": "예약 번호"},
                "hours": {"type": "number", "minimum": 0.5, "maximum": 6, "description": "연장 시간 (extend)"},
                "seat": {"type": "string", "maxLength": 40, "default": "", "description": "옮길 좌석 번호 (move)"},
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 보냄 (기본 false = 미리 보기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library_seats.library_booking_act(
            a["action"], a["id"], hours=a.get("hours"), seat=a.get("seat", ""), execute=a.get("execute", False)
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="library_status",
        summary="내 도서관 이용 현황 요약 조회",
        description="로그인한 사용자의 현재 대출 권수, 예약·신청 건수, 연체·요금, 제재·알림 및 대출 도서 요약을 조회합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda _a: library.library_status(),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_loans",
        summary="내 대출 도서 목록 및 과거 대출 이력 조회",
        description="현재 대출 중인 도서(남은 반납 일수, 연장 가능 여부) 또는 과거 반납 이력을 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "history": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_loans(
            history=a.get("history", False),
            limit=a.get("limit", 50),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_renew",
        summary="대출 도서 반납 기한 연장",
        description="현재 대출 중인 도서 전체 또는 특정 번호/대출 ID 도서의 반납 기한을 연장합니다(사용자 요청 확인 후 호출).",
        schema={
            "type": "object",
            "properties": {
                "renew_all": {"type": "boolean", "default": False},
                "target": {"type": "string", "maxLength": 100, "default": ""},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_renew(
            renew_all=a.get("renew_all", False),
            target=a.get("target", ""),
        ),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    ToolSpec(
        name="library_requests",
        summary="도서 예약·희망도서·상호대차 내역 조회 및 취소",
        description="진행 중인 예약·신청 내역을 조회하거나, 사용자가 명시적으로 요청한 신청 ID를 취소합니다.",
        schema={
            "type": "object",
            "properties": {
                "cancel_id": {"type": "string", "maxLength": 100, "default": ""},
                "cancel_type": {
                    "type": "string",
                    "enum": ["hold", "acq", "ill", "photocopy", "booking"],
                    "default": "hold",
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_requests(
            cancel_id=a.get("cancel_id", ""),
            cancel_type=a.get("cancel_type", "hold"),
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="library_hold",
        summary="대출 중인 종이책 예약 가능 확인 및 예약 신청",
        description="정확히 일치하는 도서 record_id의 예약 가능 여부를 확인하거나(`submit=false`), 사용자 승인 시 예약을 신청합니다(`submit=true`).",
        schema={
            "type": "object",
            "required": ["record_id"],
            "properties": {
                "record_id": {"type": "string", "maxLength": 120},
                "submit": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_hold(
            a["record_id"], submit=a.get("submit", False)
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="library_proxy",
        summary="외부 학술논문/전자책 URL을 서울대 교외접속 주소로 변환",
        description="외부 학술 사이트 URL을 서울대 중앙도서관 학외접속 프록시 주소로 변환합니다.",
        schema={
            "type": "object",
            "required": ["url"],
            "properties": {"url": {"type": "string", "maxLength": 2000}},
            "additionalProperties": False,
        },
        handler=lambda a: library.library_proxy(a["url"]),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="library_download",
        summary="논문·학위논문·전자책 원문 PDF 다운로드",
        description="도서관 record_id 또는 공개 논문 URL에서 원문 PDF를 격리된 다운로드 폴더로 내려받고 파일 식별자(`pdf_filename`)와 쪽수를 반환합니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "maxLength": 2000, "description": "도서관 record_id 또는 공개 논문 URL"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_download(a["target"]),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_pdf_toc",
        summary="긴 논문·전자책 PDF 목차 추출 및 본문 키워드 쪽수 찾기",
        description="문서(`pdf_filename`, `record_id`, 또는 공개 URL)에서 목차를 뽑거나 특정 키워드가 등장하는 쪽수를 찾습니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {
                    "type": "string",
                    "maxLength": 2000,
                    "description": "다운로드된 pdf_filename, eTL 강의자료(`etl:<file_id>`), 도서관 record_id, 또는 공개 논문 URL",
                },
                "keyword": {"type": "string", "maxLength": 200, "default": ""},
                "scan_pages": {"type": "integer", "minimum": 1, "maximum": 60, "default": 25},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_pdf_toc(
            a["target"],
            keyword=a.get("keyword", ""),
            scan_pages=a.get("scan_pages", 25),
            allow_arbitrary_local=False,
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_pdf_view",
        summary="논문·전자책 PDF 페이지 이미지 렌더링 및 본문 텍스트 추출",
        description="지정한 페이지 범위(예: 1-5, 1,4,6)를 고화질 PNG 이미지와 본문 텍스트로 변환합니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {
                    "type": "string",
                    "maxLength": 2000,
                    "description": "다운로드된 pdf_filename, eTL 강의자료(`etl:<file_id>`), 도서관 record_id, 또는 공개 논문 URL",
                },
                "pages": {"type": "string", "maxLength": 64, "default": "1-3"},
                "dpi": {"type": "integer", "minimum": 72, "maximum": 300, "default": 150},
                "include_images": {"type": "boolean", "default": True},
                "include_text": {"type": "boolean", "default": True},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 50000, "default": 8000},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_pdf_view(
            a["target"],
            pages=a.get("pages", "1-3"),
            dpi=a.get("dpi", 150),
            include_images=a.get("include_images", True),
            include_text=a.get("include_text", True),
            max_chars=a.get("max_chars", 8000),
            allow_arbitrary_local=False,
        ),
        returns_images=True,
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="library_web_view",
        summary="파일 다운로드가 없는 웹 전용 전자책·열람기 연속 묶음 열람",
        description="웹 열람기로만 제공되는 자료를 열어 한 번에 여러 페이지(1~10장) 이미지를 연속 캡처하거나 본문 텍스트를 추출합니다.",
        schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "maxLength": 2000, "default": "current"},
                "action": {
                    "type": "string",
                    "enum": ["open", "next", "prev", "capture", "text"],
                    "default": "open",
                },
                "count": {"type": "integer", "minimum": 1, "maximum": 10, "default": 5},
                "advance": {
                    "type": "string",
                    "enum": ["auto", "right", "pagedown", "scroll", "click-next"],
                    "default": "auto",
                },
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 50000, "default": 8000},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_web_view(
            a.get("target", "current"),
            action=a.get("action", "open"),
            count=a.get("count", 5),
            advance=a.get("advance", "auto"),
            max_chars=a.get("max_chars", 8000),
            allow_arbitrary_local=False,
        ),
        returns_images=True,
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_public",
        summary="서울대 eTL 공개 공지사항·SNUON 공개강좌·e-Class 검색 (비로그인)",
        description="로그인 없이 서울대 New eTL 시스템 공지사항(`notices`), SNUON 공개 강좌(`snuon`), e-Class(`eclass`), 전체 공개 강좌(`all-open`)를 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["notices", "snuon", "eclass", "all-open"],
                    "default": "notices",
                    "description": "조회 범주 (notices: eTL 공지 / snuon: SNUON 강좌 / eclass: e-Class / all-open: 전체 공개강좌)",
                },
                "query": {"type": "string", "maxLength": 300, "default": "", "description": "검색어 (선택)"},
                "post_id": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 10000000,
                    "default": 0,
                    "description": "notices 범주에서 특정 공지글 번호 본문 상세 조회 시 지정 (0이면 목록 조회)",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 10},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_public(
            category=a.get("category", "notices"),
            query=a.get("query", ""),
            post_id=a.get("post_id", 0),
            limit=a.get("limit", 10),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="etl_courses",
        summary="내 서울대 eTL 수강 과목 목록 조회",
        description="로그인한 사용자의 현재 학기 수강 과목(`active`), 종료 과목(`completed`), 또는 전체 과목(`all`) 목록과 교수진·학기·과목 ID를 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "state": {
                    "type": "string",
                    "enum": ["active", "completed", "all"],
                    "default": "active",
                },
                "query": {"type": "string", "maxLength": 200, "default": "", "description": "과목명·교수명 필터"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_courses(
            state=a.get("state", "active"),
            query=a.get("query", ""),
            limit=a.get("limit", 30),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_upcoming",
        summary="내 eTL 수강 과목 전체의 다가오는 과제·퀴즈 마감 일정 통합 조회",
        description="현재 수강 중인 모든 과목(또는 특정 과목)에서 지정한 일수 이내 마감 예정이거나 최근 미제출된 과제·퀴즈 일정을 마감 임박 순으로 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "days": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 90,
                    "default": 14,
                    "description": "앞으로 며칠 이내의 마감을 조회할지 (기본 14일)",
                },
                "include_submitted": {
                    "type": "boolean",
                    "default": False,
                    "description": "이미 제출 완료한 과제도 함께 표시할지 여부",
                },
                "course": {
                    "type": "string",
                    "maxLength": 200,
                    "default": "",
                    "description": "특정 과목명 또는 과목 ID로 좁힐 때 지정 (비우면 전체 수강 과목)",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
                "as_of": {
                    "type": "string",
                    "maxLength": 16,
                    "default": "",
                    "description": (
                        "과거 날짜 기준 재현 (KST, 'YYYY-MM-DD' 또는 'YYYY-MM-DD HH:MM'). 비우면 지금 기준. "
                        "제출 여부는 지금의 마지막 제출 시각으로 되짚은 값이라 결과에 replay_note가 붙습니다."
                    ),
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_upcoming(
            days=a.get("days", 14),
            include_submitted=a.get("include_submitted", False),
            course=a.get("course", ""),
            limit=a.get("limit", 30),
            as_of=a.get("as_of", ""),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_assignments",
        summary="특정 eTL 과목의 과제·퀴즈 목록 및 제출 상태·지시문 조회",
        description="지정한 과목(과목 ID 또는 과목명)의 과제·퀴즈 목록, 마감 시각, 배점, 제출 여부·점수, 과제 본문 안내와 첨부파일 ID를 조회합니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {"type": "string", "maxLength": 200, "description": "과목 ID 또는 과목명"},
                "bucket": {
                    "type": "string",
                    "enum": ["all", "upcoming", "undated", "past", "unsubmitted", "overdue"],
                    "default": "all",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_assignments(
            a["course"],
            bucket=a.get("bucket", "all"),
            limit=a.get("limit", 30),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_notices",
        summary="내 eTL 수강 과목 공지사항 통합 조회",
        description="전체 수강 과목 또는 특정 과목의 교수·조교 공지사항 본문과 첨부파일 목록을 최신순으로 조회합니다(기본 최근 120일).",
        schema={
            "type": "object",
            "properties": {
                "course": {
                    "type": "string",
                    "maxLength": 200,
                    "default": "",
                    "description": "특정 과목 ID 또는 과목명 (비우면 전체 수강 과목 통합 조회)",
                },
                "days": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 365,
                    "default": 120,
                    "description": "최근 며칠 이내의 공지사항을 조회할지 (기본 120일 = 한 학기)",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_notices(
            course=a.get("course", ""),
            days=a.get("days", 120),
            limit=a.get("limit", 15),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_materials",
        summary="특정 eTL 과목의 주차별 모듈(강의·자료) 및 파일 목록 조회",
        description="과목의 주차별 학습 모듈 구성(강의안 파일, 페이지, 동영상, 과제)과 다운로드 가능한 강의자료 `file_id` 목록을 조회합니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {"type": "string", "maxLength": 200, "description": "과목 ID 또는 과목명"},
                "query": {"type": "string", "maxLength": 200, "default": "", "description": "주차명·파일명 검색어"},
                "include_files": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": 150, "default": 60},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_materials(
            a["course"],
            query=a.get("query", ""),
            include_files=a.get("include_files", True),
            limit=a.get("limit", 60),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_download",
        summary="eTL 강의자료·첨부파일 다운로드 (PDF는 즉시 목차·페이지 열람 연동)",
        description="eTL `file_id`, `myetl.snu.ac.kr/.../files/<id>` URL, 또는 과목 내 파일 검색어로 강의자료를 격리된 다운로드 폴더에 내려받습니다. PDF 강의안은 반환된 `pdf_filename` 또는 `etl:<file_id>`로 `library_pdf_toc`·`library_pdf_view` 열람이 바로 가능합니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {
                    "type": "string",
                    "maxLength": 1000,
                    "description": "eTL file_id(숫자 또는 etl:숫자), myetl 파일 URL, 또는 파일명 검색어",
                },
                "course": {
                    "type": "string",
                    "maxLength": 200,
                    "default": "",
                    "description": "파일명 검색어로 찾을 때 과목 ID 또는 과목명",
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_download(
            a["target"],
            course=a.get("course", ""),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="portal_calendar",
        summary="서울대학교 공식 학사일정 조회 (비로그인)",
        description="학년도(`year`, 3월~익년 2월), 월(`month`), 또는 검색어(`query`, 예: 수강신청·휴학·등록)로 서울대 학사일정을 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "year": {
                    "type": "integer",
                    "minimum": 2015,
                    "maximum": 2100,
                    "description": "학년도 (예: 2026 → 2026년 3월~2027년 2월, 생략 시 현재 학년도)",
                },
                "month": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 12,
                    "description": "특정 월(1~12) 일정만 볼 때 지정",
                },
                "query": {
                    "type": "string",
                    "maxLength": 200,
                    "default": "",
                    "description": "일정 키워드 필터 (예: 수강신청, 등록, 졸업)",
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: portal.portal_calendar(
            year=a.get("year"),
            month=a.get("month"),
            query=a.get("query", ""),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="portal_notices",
        summary="서울대·마이스누 포털·수강신청 공지사항 통합 조회 및 본문 열람 (비로그인)",
        description="마이스누 공지(`mysnu`: 검색어가 없으면 긴급·작업 공지, 검색어가 있으면 마이스누 전체공지 게시판 전체를 제목으로 검색해 최신순으로 주고 `mysnu_board_total`에 전체 건수를 담음), 학교 대표 일반·채용·입찰 공지(`general`·`jobs`·`bidding`), 수강신청 시스템 공지(`sugang`) 목록을 검색하거나 특정 `notice_id`(예: `general:179510`, `mysnu:27083`, `sugang:6551`)의 상세 본문과 첨부 링크를 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["all", "mysnu", "general", "jobs", "bidding", "sugang"],
                    "default": "all",
                    "description": "공지 출처 분류 (all: 마이스누+일반+수강신청 통합)",
                },
                "query": {
                    "type": "string",
                    "maxLength": 200,
                    "default": "",
                    "description": "제목·본문 검색어 (선택)",
                },
                "notice_id": {
                    "type": "string",
                    "maxLength": 40,
                    "default": "",
                    "description": "특정 공지 상세 본문 조회 시 공지 ID 지정 (예: `general:179510`, `mysnu:27083`, `sugang:6551`)",
                },
                "page": {"type": "integer", "minimum": 1, "maximum": 200, "default": 1},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
            },
            "additionalProperties": False,
        },
        handler=lambda a: portal.portal_notices(
            category=a.get("category", "all"),
            query=a.get("query", ""),
            page=a.get("page", 1),
            limit=a.get("limit", 15),
            notice_id=a.get("notice_id", ""),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="portal_dept_notices",
        summary="학과·단과대·대학원·기숙사·학생처·경력개발센터·국제협력본부 공지 모아 보기 및 여러 게시판 제목 검색 (비로그인)",
        description="서울대 학과·단과대·대학원·연합전공·관악학생생활관(기숙사)·학생처·경력개발센터·국제협력본부 공지 게시판(`portal_dept_boards`로 목록 확인)에서 최신 글을 날짜 최신순으로 모아 줍니다. `dept`로 학과·단과대 이름 일부를 주면 그 단위의 게시판(학과 게시판이 없거나 읽을 수 없는 학과는 단과대 게시판, 이때 `proxied_for`에 학과와 이유를 담음)을, `query`를 주면 제목에 그 말이 들어간 글을 찾습니다. `dept` 없이 `query`만 주면 등록된 모든 게시판에서 찾습니다(예: 복학, 장학, 졸업). 결과는 날짜·제목·링크·게시판만 담고 작성자 이름은 담지 않으며, 응답하지 않은 게시판은 `failed_boards`로 알려 줍니다.",
        schema={
            "type": "object",
            "properties": {
                "dept": {"type": "string", "maxLength": 60, "default": "", "description": "학과·단과대·기관 이름 일부 (예: 화학생물공학부, 공과대학, 학생처)"},
                "query": {"type": "string", "maxLength": 100, "default": "", "description": "제목 검색어 (예: 복학)"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
                "pages": {"type": "integer", "minimum": 1, "maximum": 5, "default": 1, "description": "게시판마다 읽을 쪽 수"},
                "all_boards": {"type": "boolean", "default": False, "description": "dept·query 없이 모든 게시판 최신 글을 볼 때 true"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: dept_notices.dept_notices(
            dept=a.get("dept", ""),
            query=a.get("query", ""),
            limit=a.get("limit", 20),
            pages=a.get("pages", 1),
            all_boards=a.get("all_boards", False),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="portal_dept_boards",
        summary="공지 모아 보기에 등록된 학과·단과대·기관 게시판 목록 (비로그인)",
        description="`portal_dept_notices`가 읽는 게시판 목록(단과대, 학과, 게시판 이름, 주소, 함께 쓰는 학과)을 돌려줍니다. `dept`로 이름 일부를 주면 좁혀 줍니다.",
        schema={
            "type": "object",
            "properties": {"dept": {"type": "string", "maxLength": 60, "default": ""}},
            "additionalProperties": False,
        },
        handler=lambda a: dept_notices.list_boards(a.get("dept", "")),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="campus_shuttle",
        summary="관악캠퍼스 셔틀 노선·정류장·다음 차 시간, 시흥캠퍼스 셔틀, 캠퍼스 경유 시내·마을버스 (비로그인)",
        description="학교 홈페이지 셔틀 안내를 읽어 통학셔틀(행정관↔서울대입구역·대학동, 사당역·낙성대·서울대입구역 출발), 교내순환(순환도로, 호암경유 역방향), 야간 도서관셔틀, 심야셔틀, 시흥캠퍼스 셔틀의 정류장과 배차를 돌려주고, `at` 시각(기본 지금, 한국시간) 기준 다음 차 또는 운행 중 간격을 계산합니다. 학기·계절학기·방학은 공식 학사일정으로 판단합니다(`period`로 직접 지정 가능). `query`로 노선·정류장(예: 대학동, 2공, 심야, 시흥)을 좁히면 그 정류장을 지나는 시내·마을버스도 함께 줍니다. '장애', '휠체어'로 찾으면 장애학생 지원 차량 안내를 줍니다. 학교 안내에 주말·공휴일 운행이 적혀 있지 않다는 점은 `notes`에 담깁니다.",
        schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "maxLength": 60, "default": "", "description": "노선·정류장·버스 번호 (예: 대학동, 서울대입구역, 302동, 심야, 시흥, 5511)"},
                "at": {"type": "string", "maxLength": 40, "default": "", "description": "기준 시각 (`YYYY-MM-DD HH:MM`, `YYYY-MM-DD`, `HH:MM`; 생략 시 지금)"},
                "period": {"type": "string", "enum": ["", "학기", "계절학기", "방학"], "default": "", "description": "시간표 기간 직접 지정 (생략 시 학사일정으로 판단)"},
                "include_staff": {"type": "boolean", "default": False, "description": "교직원 출퇴근 버스도 포함"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: campus.campus_shuttle(
            query=a.get("query", ""),
            at=a.get("at", ""),
            period=a.get("period", ""),
            include_staff=a.get("include_staff", False),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="campus_building",
        summary="관악캠퍼스 건물을 번호·이름·별명·강의실 번호·안에 있는 편의시설로 찾기, 지도 링크 (비로그인)",
        description="건물 번호(예: 301, 75-1), 강의실 번호(예: 301-118, 26-B101, 43-1-101), 이름·별명(예: 학관, 중도, 신공, 경영대, 로스쿨), 편의시설(예: 약국, 편의점, 투썸)로 관악캠퍼스 건물을 찾아 공식 이름, 영문 이름, 공식 캠퍼스맵 구역, 강의실 층 짐작, 건물 안 식당·카페·편의점·매장(학교 편의시설 안내에서 실시간), 카카오맵·네이버지도 검색 링크를 돌려줍니다. 건물 목록은 학교 공식 캠퍼스맵 색인에서 가져왔고 이름마다 출처(`name_source`)가 붙습니다.",
        schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 60, "description": "건물 번호·강의실·이름·별명·편의시설 (예: 301, 26-B101, 학관, 약국)"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        handler=lambda a: campus.campus_building(a.get("query", "")),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="mysnu_grades",
        summary="내 성적: 전체·학기별 평점, 이수학점, 과목별 성적, 이수구분별 학점 (마이스누, 본인 모드)",
        description="마이스누 나의성적을 읽어 전체 평점(4.3 만점)·백분율·총 이수학점, 전공별 학점·평점, 학기별(정규·여름·겨울) 이수학점·평점(4.0/4.5 환산 포함)과 과목별 학점·등급·이수구분(교양/전필/전선)·재수강 여부, F·U를 뺀 이수구분별 학점 합계, 교류·학점인정 학점을 돌려줍니다. `year`, `term`(1, 2, 여름, 겨울), `course`(과목명·코드 일부)로 좁힐 수 있고 `include_courses=false`면 학기 요약만 줍니다. 저장된 서울대 통합 로그인 세션이 필요하고, 만료되면 재로그인 안내를 돌려줍니다. 읽기만 합니다.",
        schema={
            "type": "object",
            "properties": {
                "year": {"type": "integer", "minimum": 0, "maximum": 2100, "default": 0, "description": "학년도 (예: 2025; 0이면 전체)"},
                "term": {"type": "string", "enum": ["", "1", "2", "여름", "겨울"], "default": "", "description": "학기 (생략하면 전체)"},
                "course": {"type": "string", "maxLength": 60, "default": "", "description": "과목명·과목 코드 일부"},
                "include_courses": {"type": "boolean", "default": True, "description": "false면 학기별 요약만"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: mysnu.mysnu_grades(
            year=a.get("year", 0),
            term=a.get("term", ""),
            course=a.get("course", ""),
            include_courses=a.get("include_courses", True),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_graduation",
        summary="내 졸업요건 충족 현황: 기준·취득 학점, 영역별 학점, 전공 필수/선택, 못 채운 조건 (마이스누, 본인 모드)",
        description="마이스누 졸업시뮬레이션 결과를 읽어 졸업 기준학점과 취득학점, 부족 학점, 교양·전공필수·전공선택·일반선택 등 영역별 학점, 전공별 필수/선택 기준과 이수 학점·전공 평점·판정, 아직 못 채운 졸업 조건 목록(조건, 영역, 부족 내용)을 돌려줍니다. 결과는 학생이 마이스누에서 시뮬레이션을 마지막으로 실행한 시점의 기록이므로, 지금 성적표 학점과 비교해 오래됐으면 `stale`과 이유를 함께 줍니다. 시뮬레이션을 새로 실행하지는 않습니다(마이스누 기록을 바꾸는 동작). 읽기만 합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda a: mysnu.mysnu_graduation(),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_record",
        summary="내 학적: 재학/휴학 상태, 학년, 등록 학기 수, 소속·전공, 지도교수, 휴학·복학 신청 내역, 지금 열린 학적 신청, 학사경고 (마이스누, 본인 모드)",
        description="마이스누 기본정보·휴학/복학 신청·학사경고 화면을 읽어 이름·학번·단과대·학과·전공·과정, 학적 상태(재학/휴학과 휴학 종류), 학년, 등록 학기 수, 휴학 횟수, 재학연한, 전공 목록(복수·부전공 포함), 지도교수 이름, 휴학·복학 등 학적 변동 신청 내역과 처리 상태, 지금 신청 창이 열려 있는 학적 변동(휴학·복학·자퇴 등)과 안내문, 학사경고 내역을 돌려줍니다. 주민등록번호·생년월일·성별·국적은 돌려주지 않습니다. 읽기만 합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda a: mysnu.mysnu_record(),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="portal_dining",
        summary="서울대 캠퍼스 학식(생활협동조합 식당) 메뉴·가격·운영시간 조회 (비로그인)",
        description="학생회관·자하연·기숙사·두레미담·301동·302동·동원관·예술계 등 캠퍼스 전체 식당의 날짜별(`YYYY-MM-DD`, `today`, `tomorrow`) 아침·점심·저녁 메뉴, 가격, 운영시간, 혼잡시간을 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "date": {
                    "type": "string",
                    "maxLength": 20,
                    "default": "",
                    "description": "조회 날짜 (`YYYY-MM-DD`, `today`, `tomorrow`; 생략 시 한국시간 오늘)",
                },
                "query": {
                    "type": "string",
                    "maxLength": 120,
                    "default": "",
                    "description": "식당 이름 또는 메뉴 키워드 필터 (예: 학생회관, 기숙사, 301동, 돈까스)",
                },
                "meal": {
                    "type": "string",
                    "enum": ["all", "breakfast", "lunch", "dinner"],
                    "default": "all",
                    "description": "식사 시간대 필터",
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: portal.portal_dining(
            date=a.get("date", ""),
            query=a.get("query", ""),
            meal=a.get("meal", "all"),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="sugang_search",
        summary="서울대 수강편람 강좌 검색 및 신청인원·정원·장바구니 인원 조회 (비로그인)",
        description="서울대 수강신청 시스템(`sugang.snu.ac.kr`)에서 과목명·교과목번호(예: `4190.408`)·교수명·학년도·학기(`1`, `summer`, `2`, `winter`)·과정(`undergrad`/`grad`)·개설 학과/단과대학(`department`, 예: `화학생물공학부`, `화생공`)·교과구분(`classification`, 예: `전공`, `전필`, `교양`)·여석 유무로 개설 강좌를 검색합니다. `department`나 `classification`을 주면 `query`는 비워도 됩니다 (예: 학과 전공 강좌 전체 목록). 학과 이름이 여러 곳에 맞으면 후보 목록과 함께 오류를 돌려주니 그중 하나로 다시 호출하세요. 겨울·여름 계절학기에 결과가 없으면 다음 정규학기로 자동 전환합니다(`auto_fallback_from_seasonal`).",
        schema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "maxLength": 200,
                    "default": "",
                    "description": "과목명 키워드 또는 교과목번호 (예: `인공지능`, `4190.408`, `4190.408(001)`)",
                },
                "professor": {
                    "type": "string",
                    "maxLength": 100,
                    "default": "",
                    "description": "담당 교수명 필터",
                },
                "department": {
                    "type": "string",
                    "maxLength": 60,
                    "default": "",
                    "description": "개설 학과(부) 또는 단과대학 이름·줄임말·코드 (예: `화학생물공학부`, `화생공`, `컴공`, `공과대학`, `458`)",
                },
                "major": {
                    "type": "string",
                    "maxLength": 60,
                    "default": "",
                    "description": "학과 안 세부전공 또는 연합·연계전공 이름·코드 (예: `인공지능반도체` + department `전기정보공학부`, `계산과학`). 목록은 `sugang_majors`",
                },
                "classification": {
                    "type": "string",
                    "maxLength": 60,
                    "default": "",
                    "description": "교과구분, 쉼표로 여러 개 (`교양`, `전필`, `전선`, `전공`(=전필+전선), `일선`, `교직`, `논문`, `대학원`, `공통`, `학사`)",
                },
                "year": {
                    "type": "integer",
                    "minimum": 2015,
                    "maximum": 2100,
                    "description": "개설 학년도 (생략 시 현재 수강편람 학년도 자동 적용)",
                },
                "semester": {
                    "type": "string",
                    "enum": ["", "1", "summer", "2", "winter"],
                    "default": "",
                    "description": "학기 (`1`: 1학기, `summer`: 여름학기, `2`: 2학기, `winter`: 겨울학기; 생략 시 현재 학기 자동 판별)",
                },
                "course_type": {
                    "type": "string",
                    "enum": ["", "all", "undergrad", "grad"],
                    "default": "",
                    "description": "과정 구분 (`undergrad`: 학사, `grad`: 대학원)",
                },
                "grade_year": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 5,
                    "description": "개설 학년 필터 (1~5)",
                },
                "available_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "현재 남은 여석이 있는 강좌만 조회할지 여부",
                },
                "page": {"type": "integer", "minimum": 1, "maximum": 500, "default": 1},
                "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 10},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang.sugang_search(
            a.get("query", ""),
            year=a.get("year"),
            semester=a.get("semester", ""),
            professor=a.get("professor", ""),
            course_type=a.get("course_type", ""),
            grade_year=a.get("grade_year"),
            available_only=a.get("available_only", False),
            page=a.get("page", 1),
            limit=a.get("limit", 10),
            department=a.get("department", ""),
            classification=a.get("classification", ""),
            major=a.get("major", ""),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="sugang_syllabus",
        summary="서울대 강좌 상세 정보 및 강의계획서·성적비중·주차계획·교재·AI 방침 조회 (비로그인)",
        description="교과목번호(예: `4190.408`, `4190.408(001)`) 또는 과목명으로 강좌 상세 정보, 수강반 제한 규정, 강의 개요, 성적 평가 비중, 생성형 AI 활용 방침, 주차별 수업 계획, 도서관 연동 교재(`library_record_id`), 첨부 강의계획서 파일 링크를 조회합니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "교과목번호(예: `4190.408`, `4190.408(001)`) 또는 과목명",
                },
                "section": {
                    "type": "string",
                    "maxLength": 10,
                    "default": "",
                    "description": "분반 번호 (예: `001`, 생략 시 `001` 또는 검색 일치 분반)",
                },
                "year": {"type": "integer", "minimum": 2015, "maximum": 2100},
                "semester": {
                    "type": "string",
                    "enum": ["", "1", "summer", "2", "winter"],
                    "default": "",
                },
                "professor": {"type": "string", "maxLength": 100, "default": ""},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang.sugang_syllabus(
            a["course"],
            section=a.get("section", ""),
            year=a.get("year"),
            semester=a.get("semester", ""),
            professor=a.get("professor", ""),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="sugang_seats",
        summary="서울대 강좌 분반별 실시간 수강여석·정원·장바구니 경쟁률·수강제한 확인 (비로그인)",
        description="교과목번호 또는 과목명의 모든 분반(또는 특정 분반)에 대해 현재 수강신청 인원, 정원, 재학생 정원, 남은 여석, 장바구니 인원·경쟁률, 일차별 수강신청 제한 규정을 실시간 조회합니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "교과목번호(예: `4190.408`) 또는 과목명",
                },
                "section": {
                    "type": "string",
                    "maxLength": 10,
                    "default": "",
                    "description": "특정 분반 번호만 조회할 때 지정 (예: `001`)",
                },
                "year": {"type": "integer", "minimum": 2015, "maximum": 2100},
                "semester": {
                    "type": "string",
                    "enum": ["", "1", "summer", "2", "winter"],
                    "default": "",
                },
                "professor": {"type": "string", "maxLength": 100, "default": ""},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang.sugang_seats(
            a["course"],
            section=a.get("section", ""),
            year=a.get("year"),
            semester=a.get("semester", ""),
            professor=a.get("professor", ""),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="sugang_download",
        summary="수강편람 첨부 강의계획서 파일 다운로드 (PDF는 즉시 목차·페이지 열람 연동)",
        description="강좌에 첨부된 강의계획서 파일(`.pdf`, `.docx`, `.hwp`, `.hwpx` 등)을 격리된 다운로드 폴더에 내려받습니다. PDF 계획서는 반환된 `pdf_filename`으로 `library_pdf_toc`·`library_pdf_view` 열람이 바로 가능합니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {
                    "type": "string",
                    "maxLength": 200,
                    "description": "교과목번호(예: `4190.408`, `4190.408(001)`) 또는 과목명",
                },
                "section": {"type": "string", "maxLength": 10, "default": ""},
                "year": {"type": "integer", "minimum": 2015, "maximum": 2100},
                "semester": {
                    "type": "string",
                    "enum": ["", "1", "summer", "2", "winter"],
                    "default": "",
                },
                "professor": {"type": "string", "maxLength": 100, "default": ""},
                "lang": {
                    "type": "string",
                    "enum": ["auto", "ko", "en"],
                    "default": "auto",
                    "description": "첨부 계획서 언어 선택 (auto: 국문 우선, 없으면 영문)",
                },
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang.sugang_download(
            a["course"],
            section=a.get("section", ""),
            year=a.get("year"),
            semester=a.get("semester", ""),
            professor=a.get("professor", ""),
            lang=a.get("lang", "auto"),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="sugang_majors",
        summary="학과 세부전공·연합/연계전공 목록 (강좌 검색 `major` 필터용, 비로그인)",
        description="수강편람에서 학과(부) 안의 세부전공(예: 전기정보공학부 → 융합전공 인공지능반도체)과 그 학기에 열린 연합·연계전공 목록을 코드와 함께 돌려줍니다. 학과를 생략하면 연합·연계전공만 줍니다. 결과의 이름이나 코드를 `sugang_search`의 `major`에 넣으면 그 전공 강좌만 검색됩니다.",
        schema={
            "type": "object",
            "properties": {
                "department": {"type": "string", "maxLength": 60, "default": "", "description": "학과(부) 이름·줄임말·코드"},
                "year": {"type": "integer", "minimum": 2015, "maximum": 2100, "description": "개설 학년도 (생략 시 현재 수강편람 학년도)"},
                "semester": {"type": "string", "enum": ["", "1", "summer", "2", "winter"], "default": "", "description": "학기 (`1`, `summer`, `2`, `winter`; 생략 시 현재 수강편람 학기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang.sugang_majors(a.get("department", ""), year=a.get("year"), semester=a.get("semester", "")),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="sugang_plan",
        summary="수강 계획 확인: 고른 과목들의 학점 합계·상한, 시간 겹침, 정원 마감, 선수과목 (비로그인)",
        description="고른 강좌(교과목번호와 분반)를 수강편람에서 찾아 학점 합계와 상한(`credit_cap`, 기본 18학점) 초과 여부, 요일·시간이 겹치는 과목 쌍과 겹치는 시간, 지금 정원이 찬 강좌, 강의계획서의 선수과목을 돌려줍니다. 분반이 여러 개인 과목은 후보 분반 목록을 `unresolved`로 줍니다. 계절학기는 `semester`에 `summer`/`winter`. 이미 들은 과목·재수강 가능 여부는 `sugang_history_check`(본인 모드)로 확인합니다. 읽기만 합니다.",
        schema={
            "type": "object",
            "required": ["courses"],
            "properties": {
                "courses": {"type": "array", "maxItems": 15, "items": {"type": "string", "maxLength": 120}, "description": "과목 목록, `교과목번호(분반)` 권장 (예: [`4190.101(001)`, `4190.210(001)`])"},
                "year": {"type": "integer", "minimum": 2015, "maximum": 2100, "description": "개설 학년도 (생략 시 현재 수강편람 학년도)"},
                "semester": {"type": "string", "enum": ["", "1", "summer", "2", "winter"], "default": "", "description": "학기 (`1`, `summer`, `2`, `winter`; 생략 시 현재 수강편람 학기)"},
                "credit_cap": {"type": "integer", "minimum": 1, "maximum": 40, "default": 18, "description": "학기 학점 상한 (보통 18, 직전 두 학기 평점 3.3 이상이면 21)"},
                "with_prerequisites": {"type": "boolean", "default": True, "description": "강의계획서에서 선수과목을 읽을지 (과목마다 요청 1번 더)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang_plan.sugang_plan(
            a["courses"], year=a.get("year"), semester=a.get("semester", ""),
            credit_cap=a.get("credit_cap", 18), with_prerequisites=a.get("with_prerequisites", True),
        ),
        read_only=True,
        access_tier="public",
    ),
    ToolSpec(
        name="sugang_history_check",
        summary="고른 과목을 내 성적과 비교: 이미 들은 과목, 재수강 가능 여부, 안 들은 선수과목 (마이스누, 본인 모드)",
        description="`sugang_plan` 결과에 마이스누 성적을 맞대어, 고른 과목 중 이미 들은 과목과 그때 성적, 학부 규정상 재수강 가능 여부(C+ 이하·F만, 재수강 성적은 A0까지), 강의계획서 선수과목 중 성적표에서 찾지 못한 과목을 돌려줍니다. 학점 합계·시간 겹침 결과도 함께 줍니다. 저장된 서울대 통합 로그인 세션이 필요하고, 읽기만 합니다.",
        schema={
            "type": "object",
            "required": ["courses"],
            "properties": {"courses": {"type": "array", "maxItems": 15, "items": {"type": "string", "maxLength": 120}, "description": "과목 목록, `교과목번호(분반)` 권장 (예: [`4190.101(001)`, `4190.210(001)`])"}, "year": {"type": "integer", "minimum": 2015, "maximum": 2100, "description": "개설 학년도 (생략 시 현재 수강편람 학년도)"}, "semester": {"type": "string", "enum": ["", "1", "summer", "2", "winter"], "default": "", "description": "학기 (`1`, `summer`, `2`, `winter`; 생략 시 현재 수강편람 학기)"}},
            "additionalProperties": False,
        },
        handler=lambda a: sugang_plan.sugang_history_check(a["courses"], year=a.get("year"), semester=a.get("semester", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="sugang_my",
        summary="내 관심강좌·장바구니·예비장바구니·수강신청내역·예비수강신청내역 조회 (수강신청 사이트, 본인 모드)",
        description="저장된 서울대 통합 로그인으로 수강신청 사이트(`sugang.snu.ac.kr`)에 들어가 `kind`에 맞는 본인 목록(관심강좌 `interest`, 장바구니 `cart`, 예비장바구니 `precart`, 수강신청내역 `registered`, 예비수강신청내역 `preregistered`)의 과목번호·분반·과목명 등을 돌려줍니다. 수강신청 사이트는 한 계정에 한 세션만 허용해서, 이 도구가 새로 로그인하면 브라우저에 열린 수강신청 사이트는 로그아웃됩니다(`session_note`). 읽기만 합니다.",
        schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["interest", "cart", "precart", "registered", "preregistered"], "default": "cart"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang_account.sugang_my(a.get("kind", "cart")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="sugang_act",
        summary="수강신청·취소, 예비수강신청, 장바구니·예비장바구니·관심강좌 담기/빼기 (기본은 미리 보기, 전체 모드)",
        description="한 강좌(교과목번호와 분반)에 대해 수강신청 사이트 동작을 합니다: `interest_add`/`interest_remove`(관심강좌), `cart_add`/`cart_remove`(장바구니), `precart_add`/`precart_remove`(예비장바구니), `register`/`cancel`(수강신청·취소), `preregister`/`precancel`(예비수강신청·취소). 기본은 미리 보기로, 강좌를 수강편람에서 확인하고 보낼 요청을 보여 줄 뿐 아무것도 보내지 않습니다. `execute=true`면 실제로 보냅니다. `register`·`preregister`는 사이트 보안숫자가 필요해서, 처음 실행하면 보안숫자 그림(`security_code_image`, 그림 첨부)을 돌려주니 숫자를 읽어 `security_code`로 다시 부르세요(같은 세션 10분 안). 사이트가 재이수(재수강) 확인을 물으면 `status=needs_retake_confirmation`을 돌려주고, 학생이 동의하면 `confirm_retake=true`로 다시 부릅니다. 빼기·취소 요청 모양은 아직 실제 화면으로 확인하지 않은 추정(`request_verified=false`)입니다. 이 도구가 로그인하면 브라우저의 수강신청 사이트 세션은 로그아웃됩니다.",
        schema={
            "type": "object",
            "required": ["action", "course"],
            "properties": {
                "action": {"type": "string", "enum": list(sugang_account.ACTIONS), "description": "동작"},
                "course": {"type": "string", "maxLength": 60, "description": "교과목번호(분반), 예: `4190.101(001)`"},
                "year": {"type": "integer", "minimum": 2015, "maximum": 2100, "description": "개설 학년도 (생략 시 현재 수강편람 학년도)"},
                "semester": {"type": "string", "enum": ["", "1", "summer", "2", "winter"], "default": "", "description": "학기 (`1`, `summer`, `2`, `winter`; 생략 시 현재 수강편람 학기)"},
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 보냄 (기본 false = 미리 보기)"},
                "security_code": {"type": "string", "maxLength": 8, "default": "", "description": "보안숫자 그림에 보이는 숫자 (수강신청·예비수강신청)"},
                "confirm_retake": {"type": "boolean", "default": False, "description": "사이트의 재이수(재수강) 확인에 동의"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: sugang_account.sugang_act(
            a["action"], a["course"], year=a.get("year"), semester=a.get("semester", ""),
            execute=a.get("execute", False), security_code=a.get("security_code", ""),
            confirm_retake=a.get("confirm_retake", False),
        ),
        returns_images=True,
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="mysnu_tuition",
        summary="내 등록금 고지서: 학기별 등록금·장학금 감면·낼 돈, 본인 가상계좌, 납부 상태, 분납 가능 여부, 지난 학기 납부 내역 (마이스누, 본인 모드)",
        description="마이스누 등록금고지서·등록내역조회·계절학기고지서 화면을 읽어 한 학기(기본: 지금 등록 학기)의 입학금·수업료·합계의 고지액, 장학금 감면액, 이미 낸 돈, 실제 낼 돈(`to_pay`), 선택 납부인 학생회비, 계약학과 여부, 본인 가상계좌(농협·신한·우리), 학교 화면 기준 고지서 출력 가능 여부(휴학 신청자·출력 기간), 납부 상태(등록/미등록, 수납일, 분납 회차), 분납 신청 가능 여부와 이유, 학기별 납부 내역을 돌려줍니다. 고지서가 없으면 `has_bill=false`와 이유를 줍니다. 납부는 학생이 은행 이체로 직접 하며 이 도구는 돈을 보내지 않습니다. 고지서 PDF는 내려받지 않습니다(학교 OZ 뷰어가 저장 사유를 기록해야 저장됨). 읽기만 합니다.",
        schema={
            "type": "object",
            "properties": {
                "year": {"type": "integer", "minimum": 0, "maximum": 2100, "default": 0, "description": "학년도 (0이면 지금 등록 학기)"},
                "term": {"type": "string", "enum": ["", "1", "2", "여름", "겨울"], "default": "", "description": "학기 (`여름`·`겨울`은 계절학기 고지서)"},
                "include_history": {"type": "boolean", "default": True, "description": "학기별 납부 내역도 함께"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: tuition.tuition_bill(year=a.get("year", 0), term=a.get("term", ""), include_history=a.get("include_history", True)),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_tuition_installment",
        summary="등록금 분납 신청·신청 취소 (지금 등록 학기, 기본은 미리 보기, 전체 모드)",
        description="마이스누 분납신청 화면과 같은 요청을 만듭니다. `apply`는 학교가 정한 분납 횟수로 낼 돈을 나눈 회차별 금액(`plan`)을 보여 주고, 신청 사유(`reason`)와 학생의 보호자 동의 확인(`guardian_consent=true`)이 있어야 합니다. `cancel`은 이미 낸 분납 신청을 취소합니다. 전액 장학생·재입학생·휴학 신청자·등록 대상이 아닌 학생은 학교 규칙대로 막습니다. 기본은 미리 보기로 아무것도 보내지 않고, `execute=true`면 실제로 보낸 뒤 신청 내역에서 결과를 확인합니다. 요청 모양은 학교 화면 코드에서 읽은 것이고 실제 전송으로는 아직 확인하지 않았습니다(`request_verified=false`).",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["apply", "cancel"], "default": "apply"},
                "reason": {"type": "string", "maxLength": 200, "default": "", "description": "분납 신청 사유"},
                "guardian_consent": {"type": "boolean", "default": False, "description": "학생이 보호자 동의를 받았음 (학교 화면의 보호자 동의 확인)"},
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 보냄 (기본 false = 미리 보기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: tuition.tuition_installment(
            a.get("action", "apply"), reason=a.get("reason", ""), guardian_consent=a.get("guardian_consent", False), execute=a.get("execute", False)
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="mysnu_cert_list",
        summary="지금 발급할 수 있는 전자증명서 종류·국문/영문·수수료·발급 부서·출력 옵션, 발급 제한 여부 (마이스누, 본인 모드)",
        description="마이스누 전자증명서 발급 화면을 읽어 학생의 신분(학적)별로 지금 전자 발급할 수 있는 증명서(코드, 이름, 영문 가능 여부, 국문·영문 수수료, 발급 부서, 석차 표시 같은 출력 옵션, 등록금납부확인서 같은 증명서의 연도 선택지)를 돌려주고, 도서 장기 미반납·대여장학금 미납 같은 발급 제한이 있으면 `blocked_reasons`로 알려 줍니다. 영문 증명서 사용처 코드 목록도 줍니다. 읽기만 합니다.",
        schema={
            "type": "object",
            "properties": {"identity": {"type": "integer", "minimum": 0, "maximum": 9, "default": 0, "description": "신분 번호 (학적이 여럿일 때, 기본 0)"}},
            "additionalProperties": False,
        },
        handler=lambda a: certificates.cert_list(identity=a.get("identity", 0)),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_cert_history",
        summary="내 증명서 신청·발급 내역: 전자증명서 유효기간·내려받기 가능 여부, 인터넷 출력, 우편 신청 (마이스누, 본인 모드)",
        description="마이스누 증명발급 신청내역 조회 화면을 읽어 `kind`(전자증명서 `electronic`, 인터넷 출력 `internet`, 우편 `postal`)별로 증명서 이름, 국문/영문, 신청일, 발급일, 처리 상태, 부수, 수수료를 최신순으로 돌려줍니다. 전자증명서는 유효기간과 지금 내려받을 수 있는지(`downloadable`), 내려받을 때 쓸 `id`를 함께 줍니다. 기간은 기본 최근 3년입니다. 읽기만 합니다.",
        schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["electronic", "internet", "postal"], "default": "electronic"},
                "since": {"type": "string", "maxLength": 10, "default": "", "description": "YYYY-MM-DD (기본 3년 전)"},
                "until": {"type": "string", "maxLength": 10, "default": "", "description": "YYYY-MM-DD (기본 오늘)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: certificates.cert_history(kind=a.get("kind", "electronic"), since=a.get("since", ""), until=a.get("until", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_cert_download",
        summary="발급된 전자증명서 PDF 내려받기 (유효기간 안, 마이스누, 본인 모드)",
        description="`mysnu_cert_history`가 준 전자증명서 `id`로, 발급이 끝났고 유효기간(발급 후 30일) 안인 원본 전자증명서 PDF를 격리된 다운로드 폴더에 저장하고 경로를 돌려줍니다. 유효기간이 지난 증명서는 학교가 내려받기를 막아 두므로 받지 않습니다. 전자서명이 들어 있는 원본이라 내용을 고치면 진본 확인이 깨집니다.",
        schema={
            "type": "object",
            "required": ["id"],
            "properties": {"id": {"type": "string", "maxLength": 30, "description": "`mysnu_cert_history` 항목의 id"}},
            "additionalProperties": False,
        },
        handler=lambda a: certificates.cert_download(a["id"]),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_cert_issue",
        summary="전자증명서 발급 신청 (무료, 국문·영문 부수, 기본은 미리 보기, 전체 모드)",
        description="마이스누 전자증명서 발급 화면과 같은 순서(신청 목록 비우기 → 담기 → 신청)로 전자증명서를 신청합니다. `certs`는 `[{\"code\": \"03\", \"korean\": 1, \"english\": 0}]`처럼 `mysnu_cert_list`의 코드와 국문·영문 부수(각 0~5부)입니다. 영문이 있으면 사용처 `purpose`(목록의 코드)가 필요하고, 등록금납부확인서처럼 연도를 고르는 증명서는 `options`에 해당 `optVal` 값을 줍니다(없으면 선택지를 돌려줌). 석차 표시 같은 출력 옵션도 `options`로 넘길 수 있습니다. 전자증명서는 무료이며, 수수료가 붙은 증명서는 신청하지 않습니다. 기본은 미리 보기로 아무것도 보내지 않고, `execute=true`면 실제로 신청한 뒤 발급 내역에서 새 항목을 확인합니다. 신청 뒤 `mysnu_cert_download`로 PDF를 받습니다. 요청 모양은 학교 화면 코드에서 읽은 것이고 실제 신청으로는 아직 확인하지 않았습니다(`request_verified=false`).",
        schema={
            "type": "object",
            "required": ["certs"],
            "properties": {
                "certs": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "required": ["code"],
                        "properties": {
                            "code": {"type": "string", "maxLength": 4},
                            "korean": {"type": "integer", "minimum": 0, "maximum": 5, "default": 1},
                            "english": {"type": "integer", "minimum": 0, "maximum": 5, "default": 0},
                        },
                        "additionalProperties": False,
                    },
                },
                "identity": {"type": "integer", "minimum": 0, "maximum": 9, "default": 0},
                "purpose": {"type": "string", "enum": [""] + list(certificates.PURPOSES), "default": "", "description": "영문 증명서 사용처 코드"},
                "options": {
                    "type": "object",
                    "maxProperties": 17,
                    "additionalProperties": {"type": "string", "maxLength": 80},
                    "description": "학교 화면 옵션 값 (`optVal1`~`optVal16`), 예: {\"optVal4\": \"2025\"}",
                },
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 신청 (기본 false = 미리 보기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: certificates.cert_issue(
            a["certs"], identity=a.get("identity", 0), purpose=a.get("purpose", ""), options=a.get("options") or {}, execute=a.get("execute", False)
        ),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    # ---- eTL acts (stage 7) -------------------------------------------------
    ToolSpec(
        name="etl_assignment",
        summary="eTL 과제 하나 자세히 (제출 방식·허용 파일·남은 횟수·내 제출 기록·댓글)",
        description="eTL 과제 하나를 자세히 봅니다: 설명, 마감·잠금, 받는 제출 방식(파일·텍스트·주소), 허용 확장자, 제출 가능 횟수와 남은 횟수, 표절 검사 여부, 내 제출과 이전 시도, 채점자 댓글, 루브릭. `course`는 과목명·과목 ID, `assignment`는 과제 이름 일부나 과제 ID입니다.",
        schema={
            "type": "object",
            "required": ["course", "assignment"],
            "properties": {
                "course": {"type": "string", "maxLength": 120, "description": "과목명 일부 또는 과목 ID"},
                "assignment": {"type": "string", "maxLength": 200, "description": "과제 이름 일부 또는 과제 ID"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_assignment(a["course"], a["assignment"]),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_submit",
        summary="eTL 과제 제출·재제출 (파일·텍스트·주소, 기본은 미리 보기, 전체 모드)",
        description="eTL 과제를 제출하거나 다시 제출합니다. `files`(파일), `text`(텍스트 입력), `url`(웹사이트 주소) 중 과제가 받는 하나를 주고, 채점자에게 남길 `comment`를 함께 줄 수 있습니다. 파일은 이 도구의 데이터 폴더(downloads/·uploads/) 안 경로나 `{name, content_base64}`(25MB까지)로 줍니다. 기본은 미리 보기로 제출 방식·잠금·남은 횟수·확장자·마감을 확인만 하고 아무것도 보내지 않습니다. `execute=true`면 실제로 제출합니다. 다시 내면 새 시도로 기록되고, 학생이 제출을 지우는 기능은 eTL에 없습니다. 표절 검사를 하는 과제는 학교 화면의 약관 동의를 학생이 했을 때 `agree_eula=true`로 부릅니다.",
        schema={
            "type": "object",
            "required": ["course", "assignment"],
            "properties": {
                "course": {"type": "string", "maxLength": 120},
                "assignment": {"type": "string", "maxLength": 200},
                "files": {
                    "type": "array",
                    "maxItems": 10,
                    "items": {
                        "oneOf": [
                            {"type": "string", "maxLength": 1000},
                            {
                                "type": "object",
                                "properties": {
                                    "path": {"type": "string", "maxLength": 1000},
                                    "name": {"type": "string", "maxLength": 200},
                                    "content_base64": {"type": "string", "maxLength": 35_000_000},
                                },
                                "additionalProperties": False,
                            },
                        ]
                    },
                    "default": [],
                },
                "text": {"type": "string", "maxLength": 200000, "default": "", "description": "텍스트 입력 과제 본문 (일반 글이면 문단으로 바꿔 보냄)"},
                "url": {"type": "string", "maxLength": 2000, "default": "", "description": "웹사이트 주소 제출"},
                "comment": {"type": "string", "maxLength": 8000, "default": "", "description": "제출과 함께 남길 댓글"},
                "agree_eula": {"type": "boolean", "default": False, "description": "표절 검사 도구 약관에 학생이 동의함"},
                "execute": {"type": "boolean", "default": False, "description": "true면 실제로 제출 (기본 false = 미리 보기)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_submit(
            a["course"], a["assignment"], text=a.get("text", ""), url=a.get("url", ""), files=a.get("files") or [],
            comment=a.get("comment", ""), agree_eula=a.get("agree_eula", False), execute=a.get("execute", False),
            allow_arbitrary_local=False,
        ),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    ToolSpec(
        name="etl_submission_comment",
        summary="내 과제 제출에 댓글 남기기 (기본은 미리 보기, 전체 모드)",
        description="eTL 과제의 내 제출물에 댓글(채점자·교수에게 남기는 말)을 남깁니다. 기본은 미리 보기, `execute=true`면 실제로 남깁니다.",
        schema={
            "type": "object",
            "required": ["course", "assignment", "text"],
            "properties": {
                "course": {"type": "string", "maxLength": 120},
                "assignment": {"type": "string", "maxLength": 200},
                "text": {"type": "string", "maxLength": 8000},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_submission_comment(a["course"], a["assignment"], a["text"], execute=a.get("execute", False)),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    ToolSpec(
        name="etl_discussions",
        summary="eTL 토론 목록·토론 글 읽기",
        description="과목의 토론 주제 목록(잠금·마감·글 수·내가 써야 보이는지)을 보거나, `topic`(제목 일부 또는 ID)을 주면 본문과 모든 글·답글(글 번호 포함)을 읽습니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {"type": "string", "maxLength": 120},
                "topic": {"type": "string", "maxLength": 200, "default": ""},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_discussions(a["course"], topic=a.get("topic", ""), limit=a.get("limit", 30)),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_discussion_post",
        summary="eTL 토론 글 쓰기·답글·수정·삭제 (기본은 미리 보기, 전체 모드)",
        description="eTL 토론에 `action`=`post`(새 글), `reply`(글 `entry_id`에 답글), `edit`(내 글 수정), `delete`(내 글 삭제)를 합니다. 글 번호는 `etl_discussions`에서 봅니다. 기본은 미리 보기로 잠금·권한만 확인하고 아무것도 보내지 않습니다. `execute=true`면 실제로 보냅니다.",
        schema={
            "type": "object",
            "required": ["course", "topic"],
            "properties": {
                "course": {"type": "string", "maxLength": 120},
                "topic": {"type": "string", "maxLength": 200},
                "action": {"type": "string", "enum": list(etl_acts.DISCUSSION_ACTIONS), "default": "post"},
                "message": {"type": "string", "maxLength": 200000, "default": ""},
                "entry_id": {"type": "integer", "minimum": 1, "description": "답글·수정·삭제할 글 번호"},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_discussion_post(
            a["course"], a["topic"], a.get("message", ""), action=a.get("action", "post"), entry_id=a.get("entry_id"), execute=a.get("execute", False)
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="etl_quizzes",
        summary="eTL 퀴즈 목록·퀴즈 정보와 내 응시 기록",
        description="과목의 eTL 기본 퀴즈 목록(마감·시간 제한·응시 횟수·잠금)을 보거나, `quiz`를 주면 설명과 내 응시 기록·진행 중인 응시를 봅니다. 퀴즈 메뉴를 끈 과목은 그렇다고 알려 줍니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {"course": {"type": "string", "maxLength": 120}, "quiz": {"type": "string", "maxLength": 200, "default": ""}},
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_quizzes(a["course"], quiz=a.get("quiz", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_quiz_act",
        summary="eTL 퀴즈 응시: 시작·문항 보기·답 저장·제출 (기본은 미리 보기, 전체 모드)",
        description="eTL 퀴즈를 봅니다. `action`=`start`(응시 시작, 응시 횟수를 쓰고 시간 제한이 흐름), `questions`(진행 중 응시의 문항과 보기, 저장된 답), `answer`(`answers`로 답 저장, 제출은 아님), `submit`(응시 제출·종료). `start`·`answer`·`submit`은 기본이 미리 보기이고 `execute=true`면 실제로 보냅니다. 답 형식은 `questions` 결과의 `answer_formats`에 있습니다.",
        schema={
            "type": "object",
            "required": ["course", "quiz", "action"],
            "properties": {
                "course": {"type": "string", "maxLength": 120},
                "quiz": {"type": "string", "maxLength": 200},
                "action": {"type": "string", "enum": list(etl_acts.QUIZ_ACTIONS)},
                "answers": {
                    "description": "[{question_id, answer}] 또는 {question_id: answer}",
                    "oneOf": [
                        {"type": "array", "maxItems": 300, "items": {"type": "object"}},
                        {"type": "object", "maxProperties": 300},
                    ],
                },
                "access_code": {"type": "string", "maxLength": 100, "default": ""},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_quiz_act(
            a["course"], a["quiz"], action=a["action"], answers=a.get("answers"), access_code=a.get("access_code", ""), execute=a.get("execute", False)
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="etl_inbox",
        summary="eTL 받은 메시지함 목록·대화 읽기",
        description="eTL 메시지함(`scope`: inbox, unread, sent, archived, starred)의 대화 목록을 보거나, `conversation`(대화 ID)을 주면 그 대화의 메시지를 모두 읽습니다.",
        schema={
            "type": "object",
            "properties": {
                "conversation": {"type": "integer", "minimum": 1},
                "scope": {"type": "string", "enum": ["inbox", "unread", "sent", "archived", "starred"], "default": "inbox"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_inbox(conversation=a.get("conversation"), scope=a.get("scope", "inbox"), limit=a.get("limit", 20)),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="etl_message",
        summary="eTL 메시지 보내기·답장 (교수·조교·수강생, 기본은 미리 보기, 전체 모드)",
        description="eTL 메시지를 보냅니다. 새 메시지는 `course`, `to`(`teachers`=교수자 전체, `tas`=조교 전체, 또는 이 과목 사람 이름·사용자 ID), `subject`, `body`를 줍니다. 받는 사람마다 따로 보내집니다. 대화에 답장하려면 `conversation`과 `body`만 줍니다. 기본은 미리 보기로 받는 사람을 확인만 하고 아무것도 보내지 않습니다. `execute=true`면 실제로 보냅니다.",
        schema={
            "type": "object",
            "required": ["body"],
            "properties": {
                "body": {"type": "string", "maxLength": 20000},
                "course": {"type": "string", "maxLength": 120, "default": ""},
                "to": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 80}, "default": []},
                "subject": {"type": "string", "maxLength": 255, "default": ""},
                "conversation": {"type": "integer", "minimum": 1},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl_acts.etl_message(
            body=a["body"], course=a.get("course", ""), to=a.get("to") or [], subject=a.get("subject", ""),
            conversation=a.get("conversation"), execute=a.get("execute", False),
        ),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    # ---- mySNU lecture evaluations and surveys (stage 7) -----------------------
    ToolSpec(
        name="mysnu_lecture_eval",
        summary="강의평가·강의조교 평가: 평가 기간, 평가할 과목과 상태, 문항지",
        description="마이스누 강의평가(`kind=lecture`) 또는 강의조교 평가(`kind=ta`)의 평가 기간, 대상 과목과 상태(미평가·평가·확정, 지금 평가 가능한지)를 봅니다. 생략하면 학교가 정한 현재 평가 학기이고, `year`+`term`으로 지난 학기도 봅니다. `course`(과목명·교과목번호·course_key)를 주면 문항지 전체를 각 문항 key, 점수 뜻(choices), 이미 저장된 답과 함께 돌려줍니다.",
        schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["lecture", "ta"], "default": "lecture"},
                "year": {"type": "integer", "minimum": 2014, "maximum": 2100},
                "term": {"type": "string", "maxLength": 10, "default": "", "description": "1, 2, 여름, 겨울"},
                "course": {"type": "string", "maxLength": 120, "default": ""},
            },
            "additionalProperties": False,
        },
        handler=lambda a: lecture_eval.mysnu_lecture_eval(kind=a.get("kind", "lecture"), year=a.get("year"), term=a.get("term", ""), course=a.get("course", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_lecture_eval_submit",
        summary="강의평가·강의조교 평가 답하기(저장)·확정 (기본은 미리 보기, 전체 모드)",
        description="과목 하나의 평가에 답합니다. `answers`는 {문항 key 또는 번호(예: \"2-1\"): 점수 0~5 또는 글}, 빈 객관식은 `default_score`(1~5)로 채울 수 있습니다. 모든 문항(서술형 포함)에 답해야 저장되며, 글은 1300자까지입니다. 정기(기말) 강의평가는 `confirm=true`면 저장 뒤 확정까지 합니다(확정하면 더는 못 고침). 기본은 미리 보기로 채운 답과 빠진 문항만 보여 주고 아무것도 보내지 않습니다. `execute=true`면 실제로 저장하고 상태를 다시 읽어 확인합니다.",
        schema={
            "type": "object",
            "required": ["course"],
            "properties": {
                "course": {"type": "string", "maxLength": 120},
                "kind": {"type": "string", "enum": ["lecture", "ta"], "default": "lecture"},
                "eval_type": {"type": "string", "enum": ["", "regular", "mid"], "default": "", "description": "정기(기말)·중간 중 하나로 좁힐 때"},
                "answers": {"type": "object", "maxProperties": 100, "additionalProperties": {"type": ["integer", "string"]}, "default": {}},
                "default_score": {"type": "integer", "minimum": 1, "maximum": 5},
                "confirm": {"type": "boolean", "default": False, "description": "저장 뒤 확정 (정기 강의평가만, 되돌릴 수 없음)"},
                "year": {"type": "integer", "minimum": 2014, "maximum": 2100},
                "term": {"type": "string", "maxLength": 10, "default": ""},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: lecture_eval.mysnu_lecture_eval_submit(
            a["course"], kind=a.get("kind", "lecture"), eval_type=a.get("eval_type", ""), answers=a.get("answers") or {},
            default_score=a.get("default_score"), confirm=a.get("confirm", False), year=a.get("year"), term=a.get("term", ""),
            execute=a.get("execute", False),
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="mysnu_surveys",
        summary="마이스누 강좌설문 목록·문항",
        description="마이스누 강좌설문 목록(기간, 지금 응답 가능한지, 이미 응답했는지)을 보거나, `survey`(제목 일부·ID)를 주면 문항과 보기를 봅니다.",
        schema={"type": "object", "properties": {"survey": {"type": "string", "maxLength": 120, "default": ""}}, "additionalProperties": False},
        handler=lambda a: lecture_eval.mysnu_surveys(survey=a.get("survey", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_survey_submit",
        summary="마이스누 강좌설문 응답 (기본은 미리 보기, 전체 모드)",
        description="강좌설문에 답합니다. `answers`는 {문항번호: 보기번호 | [보기번호,...] | 글 | {\"choice\": 보기번호, \"other\": 기타 내용}}입니다. 필수 문항이 빠지면 보내지 않습니다. 한 번 내면 다시 낼 수 없습니다. 기본은 미리 보기, `execute=true`면 실제로 냅니다.",
        schema={
            "type": "object",
            "required": ["survey", "answers"],
            "properties": {
                "survey": {"type": "string", "maxLength": 120},
                "answers": {"type": "object", "maxProperties": 200},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: lecture_eval.mysnu_survey_submit(a["survey"], answers=a.get("answers") or {}, execute=a.get("execute", False)),
        read_only=False,
        destructive=False,
        access_tier="full",
    ),
    # ---- mySNU student-status changes and scholarships (stage 8) ---------------
    ToolSpec(
        name="mysnu_status_changes",
        summary="학적변동(휴학·복학·자퇴·전과·전공배정·학적부 정정) 신청 가능 목록과 내 신청 내역",
        description="지금 열린 학적변동 신청(휴학, 복학, 자퇴, 재입학, 전과, 전공·과정, 전공 포기, 학적부 기재사항 정정)과 기간·유의사항, 각 신청을 보낼 `form`, 그리고 내 신청 내역(진행 상태, 취소 여부)을 봅니다. `category`로 좁힐 수 있습니다(status, transfer, major, major_cancel, record_fix).",
        schema={"type": "object", "properties": {"category": {"type": "string", "maxLength": 20, "default": "all"}}, "additionalProperties": False},
        handler=lambda a: student_status.mysnu_status_changes(category=a.get("category", "all")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_major_programs",
        summary="다전공(복수전공·부전공) 선발 학과 목록과 전공배정 선발 인원",
        description="학사과정 다전공 선발정보(복수전공·부전공·주전공으로 받을 수 있는 학과·전공과 소개)를 봅니다. `kind`=double|minor|major|all, `query`로 대학·학과 이름을 거를 수 있습니다. 전공배정 선발 인원 공지가 있으면 함께 줍니다.",
        schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["all", "major", "double", "minor"], "default": "all"},
                "query": {"type": "string", "maxLength": 60, "default": ""},
                "limit": {"type": "integer", "minimum": 1, "maximum": 300, "default": 50},
            },
            "additionalProperties": False,
        },
        handler=lambda a: student_status.mysnu_major_programs(kind=a.get("kind", "all"), query=a.get("query", ""), limit=a.get("limit", 50)),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_status_apply",
        summary="휴학·복학·자퇴·학적부 정정·전과·전공배정 신청 또는 취소 (기본은 미리 보기, 전체 모드)",
        description=(
            "마이스누 학적변동 신청을 보내거나 취소합니다. `form`=leave(휴학)|return(복학·복귀)|withdraw(자퇴)|record_fix(학적부 기재사항 정정)|transfer(전과)|major_assign(전공배정), `action`=apply|cancel. "
            "먼저 화면과 같은 자격·기간 검사를 하고, 빠진 값은 `missing`, 막히는 이유는 `blockers`로 알려 줍니다. "
            "서약·안내·개인정보 동의(휴학 등록금 반환 서약, 전과 시 연계전공·교직 자동 취소 등)는 `needs_confirmation`에 문구와 id로 나오며, 학생 본인이 읽고 확인한 id만 `confirmations`로 넘겨야 보냅니다. "
            "휴학: leave_type(가사·질병·군·창업·육아·임신출산), reason, return_year/return_term, tuition_refund(refund|carry_over), 군휴학은 enlist_date/discharge_date, 육아는 child_name/child_birth, 가사 외에는 증빙 `attachments`. "
            "복학: 군복학이면 reason(discharge|home_return)과 날짜, 증빙. 자퇴: reason, 환불 계좌. 정정: new_korean_name 등과 reason(주민등록번호 정정은 화면에서 직접). 전과: target(학과). 전공배정: choices(지망 순). "
            "기본은 미리 보기로 아무것도 보내지 않고, `execute=true`면 실제로 보내고 신청 내역을 다시 읽어 확인합니다."
        ),
        schema={
            "type": "object",
            "required": ["form"],
            "properties": {
                "form": {"type": "string", "enum": ["leave", "return", "withdraw", "record_fix", "transfer", "major_assign"]},
                "action": {"type": "string", "enum": ["apply", "cancel"], "default": "apply"},
                "leave_type": {"type": "string", "maxLength": 30, "default": ""},
                "reason": {"type": "string", "maxLength": 60, "default": "", "description": "사유 구분(이름·코드). 정정은 정정 사유 글"},
                "reason_detail": {"type": "string", "maxLength": 2000, "default": ""},
                "return_year": {"type": ["integer", "string"], "default": ""},
                "return_term": {"type": ["integer", "string"], "default": ""},
                "enlist_date": {"type": "string", "maxLength": 10, "default": ""},
                "discharge_date": {"type": "string", "maxLength": 10, "default": ""},
                "home_return_date": {"type": "string", "maxLength": 10, "default": ""},
                "child_name": {"type": "string", "maxLength": 50, "default": ""},
                "child_birth": {"type": "string", "maxLength": 10, "default": ""},
                "study_country": {"type": "string", "maxLength": 40, "default": ""},
                "tuition_refund": {"type": "string", "enum": ["", "refund", "carry_over"], "default": ""},
                "refund_bank": {"type": "string", "maxLength": 30, "default": ""},
                "refund_account": {"type": "string", "maxLength": 20, "default": ""},
                "refund_holder": {"type": "string", "maxLength": 30, "default": ""},
                "new_korean_name": {"type": "string", "maxLength": 50, "default": ""},
                "new_english_name": {"type": "string", "maxLength": 100, "default": ""},
                "new_hanja_name": {"type": "string", "maxLength": 50, "default": ""},
                "new_nationality": {"type": "string", "maxLength": 40, "default": ""},
                "passport_not_issued": {"type": "boolean", "default": False},
                "target": {"type": "string", "maxLength": 80, "default": ""},
                "day_night": {"type": "string", "maxLength": 10, "default": ""},
                "choices": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 80}, "default": []},
                "cancel_reason": {"type": "string", "maxLength": 1000, "default": ""},
                "cancel_reason_type": {"type": "string", "maxLength": 40, "default": ""},
                "phone": {"type": "string", "maxLength": 20, "default": ""},
                "attachments": ATTACHMENTS_SCHEMA,
                "attach_no": {"type": "string", "maxLength": 64, "default": ""},
                "confirmations": {"type": "array", "maxItems": 30, "items": {"type": "string", "maxLength": 60}, "default": []},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: student_status.mysnu_status_apply(
            a["form"], **{k: v for k, v in a.items() if k != "form"}, allow_arbitrary_local=False,
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
    ToolSpec(
        name="mysnu_scholarships",
        summary="교내·교외 장학 신청 가능 목록, 내 장학 신청 내역, 선발 현황, 장학 일정",
        description="마이스누 장학: 지금 열린 교내·교외 장학 신청(기간·유의사항·보낼 `kind`), 내 신청 내역과 진행 상태, 선발된 장학(장학명·금액·선발일), 한 해 장학 일정을 봅니다. 국가장학금은 한국장학재단에서 직접 신청한다는 안내도 줍니다.",
        schema={"type": "object", "properties": {"year": {"type": ["integer", "string"], "default": ""}}, "additionalProperties": False},
        handler=lambda a: scholarship.mysnu_scholarships(year=a.get("year", "")),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_scholarship_simulate",
        summary="장학 시뮬레이션: 학기·평점·학점으로 받을 수 있는 장학 찾기",
        description="마이스누 장학 시뮬레이션을 돌립니다. registered_semesters(등록 학기 수), gpa(평균평점), credits(신청 학점), 선택으로 term(1|2)과 income_bracket(소득분위)을 주면 조건에 맞는 교내·교외 장학과 선발 기준을 돌려줍니다.",
        schema={
            "type": "object",
            "required": ["registered_semesters", "gpa", "credits"],
            "properties": {
                "term": {"type": ["integer", "string"], "default": ""},
                "registered_semesters": {"type": ["integer", "string"]},
                "gpa": {"type": ["number", "string"]},
                "credits": {"type": ["integer", "string"]},
                "income_bracket": {"type": "string", "maxLength": 20, "default": ""},
            },
            "additionalProperties": False,
        },
        handler=lambda a: scholarship.mysnu_scholarship_simulate(
            term=a.get("term", ""), registered_semesters=a["registered_semesters"], gpa=a["gpa"], credits=a["credits"], income_bracket=a.get("income_bracket", ""),
        ),
        read_only=True,
        access_tier="personal-read",
    ),
    ToolSpec(
        name="mysnu_scholarship_apply",
        summary="교내·교외 장학 신청, 신청 취소, 작성중 신청서 삭제 (기본은 미리 보기, 전체 모드)",
        description=(
            "마이스누 장학 신청서를 보냅니다. `kind`=main(장학생 신청서)|living(생활비월정·생활지원)|emergency(긴급구호)|outside(교외), 여러 개 열려 있으면 `window`에 장학 이름. "
            "`action`=apply|cancel|delete. 신청에는 housing(주거 형태), main은 tuition_source(학비 조달 방법), 주소가 없으면 zip_code/address/address_detail, 선택으로 reason, monthly_income, guardian, 증빙 `attachments`. "
            "장학금 계좌는 학적에 등록된 계좌를 쓰고(없으면 개인정보수정에서 먼저 등록), 결과에 계좌·주소는 나오지 않습니다. "
            "장학 개인정보 수집·이용 동의와 `declaration`(국가유공자·북한이탈주민·기초생활수급자) 확인은 `needs_confirmation`으로 나오며 학생이 확인한 id를 `confirmations`로 넘겨야 보냅니다. "
            "기본은 미리 보기, `execute=true`면 실제로 보내고 다시 읽어 확인합니다."
        ),
        schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["", "main", "living", "emergency", "outside"], "default": ""},
                "action": {"type": "string", "enum": ["apply", "cancel", "delete"], "default": "apply"},
                "window": {"type": "string", "maxLength": 100, "default": ""},
                "housing": {"type": "string", "maxLength": 30, "default": ""},
                "tuition_source": {"type": "string", "maxLength": 30, "default": ""},
                "zip_code": {"type": "string", "maxLength": 7, "default": ""},
                "address": {"type": "string", "maxLength": 200, "default": ""},
                "address_detail": {"type": "string", "maxLength": 200, "default": ""},
                "monthly_income": {"type": ["integer", "string"], "default": ""},
                "guardian": {
                    "type": "object",
                    "properties": {k: {"type": "string", "maxLength": 100} for k in ("relation", "name", "phone", "workplace", "position")},
                    "additionalProperties": False,
                    "default": {},
                },
                "reason": {"type": "string", "maxLength": 1000, "default": ""},
                "declaration": {"type": "string", "enum": ["", "national_merit", "north_defector", "basic_livelihood"], "default": ""},
                "attachments": ATTACHMENTS_SCHEMA,
                "attach_no": {"type": "string", "maxLength": 64, "default": ""},
                "confirmations": {"type": "array", "maxItems": 30, "items": {"type": "string", "maxLength": 60}, "default": []},
                "execute": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        handler=lambda a: scholarship.mysnu_scholarship_apply(
            a.get("kind", ""), **{k: v for k, v in a.items() if k != "kind"}, allow_arbitrary_local=False,
        ),
        read_only=False,
        destructive=True,
        access_tier="full",
    ),
]

TOOL_MAP: dict[str, ToolSpec] = {t.name: t for t in TOOLS}
