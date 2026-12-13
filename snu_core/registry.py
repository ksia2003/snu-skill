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

from . import auth, etl, library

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
            },
            "additionalProperties": False,
        },
        handler=lambda a: etl.etl_upcoming(
            days=a.get("days", 14),
            include_submitted=a.get("include_submitted", False),
            course=a.get("course", ""),
            limit=a.get("limit", 30),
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
]

TOOL_MAP: dict[str, ToolSpec] = {t.name: t for t in TOOLS}
