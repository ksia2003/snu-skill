"""
Unified Tool Registry (`snu_core.registry`).

Single source of truth for all SNU capabilities — powers:
- MCP (`tools/list`, `tools/call` over `stdio` and Streamable HTTP `/mcp`)
- OpenAPI 3.1 Website AI Plugin / Custom GPT Actions (`/openapi.json`, `/api/tools/<name>`)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from . import auth, library


@dataclass(frozen=True)
class ToolSpec:
    name: str
    summary: str
    description: str
    schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    returns_images: bool = False


TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="auth_status",
        summary="서울대 통합 로그인 상태 확인",
        description="현재 저장된 서울대 통합 로그인(SNU SSO) 및 중앙도서관 세션의 유효 여부를 확인합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda a: auth.auth_status(),
    ),
    ToolSpec(
        name="auth_login",
        summary="서울대 통합 로그인 창 열기",
        description="사용자 컴퓨터의 브라우저 창(또는 원격 서버의 보안 로그인 뷰)을 열어 서울대 통합 로그인(모바일/QR/패스키 2단계 인증 포함)을 진행합니다.",
        schema={
            "type": "object",
            "properties": {
                "target_url": {"type": "string", "description": "로그인 후 이동할 URL (생략 시 도서관 내 서재)"},
                "user_id": {"type": "string", "description": "원격 서버 모드에서 보안 카드를 받을 사용자 ID (로컬에서는 불필요)"},
                "minutes": {"type": "integer", "default": 15, "description": "로그인 대기 시간(분)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: auth.auth_login(
            target_url=a.get("target_url", ""),
            user_id=a.get("user_id", ""),
            minutes=int(a.get("minutes", 15)),
        ),
    ),
    ToolSpec(
        name="auth_save",
        summary="브라우저 로그인 세션 저장",
        description="브라우저에서 서울대 통합 로그인을 마친 뒤 쿠키와 인증 상태를 안전하게 저장합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda a: auth.auth_save(),
    ),
    ToolSpec(
        name="library_search",
        summary="서울대 중앙도서관 자료 통합 검색",
        description="소장 종이책(books), 온라인 전자책(ebooks), 학술논문(articles), 서울대 학위논문(thesis), 수업 지정도서(course), 통합검색(all)을 수행합니다. 로그인 없이 즉시 조회됩니다.",
        schema={
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "description": "검색어"},
                "search_type": {
                    "type": "string",
                    "enum": ["books", "ebooks", "articles", "thesis", "course", "all"],
                    "default": "books",
                    "description": "검색 종류 (books: 소장도서, ebooks: 온라인 전자책, articles: 학술논문, thesis: 학위논문, course: 수업 지정도서, all: 통합)",
                },
                "field": {
                    "type": "string",
                    "default": "any",
                    "description": "검색 필드 (any, title, creator / 지정도서는 course: 강의명, prof: 교수명, dept: 학과)",
                },
                "limit": {"type": "integer", "default": 5, "description": "결과 개수 (1~30)"},
                "offset": {"type": "integer", "default": 0},
                "available_only": {"type": "boolean", "default": False, "description": "현재 대출/온라인 열람 가능한 자료만 필터링"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_search(
            a["query"],
            search_type=a.get("search_type", "books"),
            field=a.get("field", "any"),
            limit=int(a.get("limit", 5)),
            offset=int(a.get("offset", 0)),
            available_only=bool(a.get("available_only", False)),
        ),
    ),
    ToolSpec(
        name="library_resolve",
        summary="자료 ID에서 원문·전자책 접속 URL 추출",
        description="도서관 record_id 또는 상세 페이지 주소에서 실제 온라인 원문 PDF/전자책 열람기 주소와 서울대 교외접속(학외접속) 주소를 추출합니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "도서관 record_id 또는 URL"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_resolve(a["target"]),
    ),
    ToolSpec(
        name="library_domestic",
        summary="국내 전자책 도서관(북큐브·예스24·교보) 통합 검색",
        description="서울대와 연동된 국내 전자책 플랫폼(북큐브, 예스24, 교보문고 전자도서관)의 소장 여부를 한 번에 조회합니다.",
        schema={
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "description": "도서명 또는 저자 검색어"},
                "platform": {
                    "type": "string",
                    "enum": ["all", "bookcube", "yes24", "kyobo"],
                    "default": "all",
                },
                "limit": {"type": "integer", "default": 5},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_domestic(
            a["query"],
            platform=a.get("platform", "all"),
            limit=int(a.get("limit", 5)),
        ),
    ),
    ToolSpec(
        name="library_hours",
        summary="중앙도서관 및 분관 오늘 실시간 운영시간 조회",
        description="중앙도서관(본관·관정관)과 각 단과대 분관의 오늘(평일/주말/공휴일 자동 반영) 자료실·열람실 운영시간과 현재 운영 중 여부를 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "branch": {"type": "string", "default": "", "description": "특정 도서관 이름 필터 (생략 시 전체)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_hours(branch=a.get("branch", "")),
    ),
    ToolSpec(
        name="library_facilities",
        summary="스터디룸·관정관·열람실 등 시설 예약 안내 및 링크 조회",
        description="중앙도서관 본관·관정관 그룹스터디룸, 관정미디어플렉스, 캐럴 등 시설 예약 진입 경로를 조회합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda a: library.library_facilities(),
    ),
    ToolSpec(
        name="library_status",
        summary="내 도서관 이용 현황 요약 조회",
        description="로그인한 사용자의 현재 대출 권수, 예약·신청 건수, 연체·요금, 제재·알림 및 대출 도서 반납 기한 요약을 조회합니다.",
        schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda a: library.library_status(),
    ),
    ToolSpec(
        name="library_loans",
        summary="내 대출 도서 목록 및 과거 대출 이력 조회",
        description="현재 대출 중인 도서(남은 반납 일수, 연장 가능 여부, 청구기호) 또는 과거 반납 이력을 조회합니다.",
        schema={
            "type": "object",
            "properties": {
                "history": {"type": "boolean", "default": False, "description": "true이면 과거 대출·반납 이력 조회"},
                "limit": {"type": "integer", "default": 50},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_loans(
            history=bool(a.get("history", False)),
            limit=int(a.get("limit", 50)),
        ),
    ),
    ToolSpec(
        name="library_renew",
        summary="대출 도서 반납 기한 연장",
        description="현재 대출 중인 도서 전체 또는 특정 번호/대출 ID 도서의 반납 기한을 연장합니다.",
        schema={
            "type": "object",
            "properties": {
                "renew_all": {"type": "boolean", "default": False, "description": "대출 중인 도서 전체 일괄 연장"},
                "target": {"type": "string", "default": "", "description": "개별 연장할 목록 번호(1, 2...) 또는 대출 ID"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_renew(
            renew_all=bool(a.get("renew_all", False)),
            target=a.get("target", ""),
        ),
    ),
    ToolSpec(
        name="library_requests",
        summary="도서 예약·희망도서·상호대차 내역 조회 및 취소",
        description="진행 중인 도서 예약, 희망도서, 상호대차, 원문복사 신청 내역을 조회하거나 특정 신청을 취소합니다.",
        schema={
            "type": "object",
            "properties": {
                "cancel_id": {"type": "string", "default": "", "description": "취소할 신청 ID (조회만 할 때는 비워둠)"},
                "cancel_type": {"type": "string", "default": "hold"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_requests(
            cancel_id=a.get("cancel_id", ""),
            cancel_type=a.get("cancel_type", "hold"),
        ),
    ),
    ToolSpec(
        name="library_hold",
        summary="대출 중인 종이책 예약 신청",
        description="대출 중인 소장 도서의 예약 가능 여부를 확인하거나 예약을 신청합니다.",
        schema={
            "type": "object",
            "required": ["record_id"],
            "properties": {
                "record_id": {"type": "string", "description": "도서 record_id (예: 82SNU_INST...)"},
                "submit": {"type": "boolean", "default": False, "description": "true이면 실제 예약 버튼 클릭"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_hold(
            a["record_id"], submit=bool(a.get("submit", False))
        ),
    ),
    ToolSpec(
        name="library_proxy",
        summary="외부 학술논문/전자책 URL을 서울대 교외접속 주소로 변환",
        description="IEEE, ACM, Nature, Springer 등 외부 학술 URL을 서울대 중앙도서관 학외접속 프록시 주소로 변환합니다.",
        schema={
            "type": "object",
            "required": ["url"],
            "properties": {"url": {"type": "string"}},
            "additionalProperties": False,
        },
        handler=lambda a: library.library_proxy(a["url"]),
    ),
    ToolSpec(
        name="library_download",
        summary="논문·학위논문·전자책 원문 PDF 다운로드",
        description="도서관 record_id 또는 논문 URL에서 원문 PDF를 자동 탐색해 내려받고 저장 경로와 쪽수 정보를 반환합니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "도서관 record_id 또는 논문/원문 URL"},
                "out_path": {"type": "string", "default": "", "description": "저장할 파일 경로 (생략 시 기본 다운로드 폴더)"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_download(
            a["target"], out_path=a.get("out_path", "")
        ),
    ),
    ToolSpec(
        name="library_pdf_toc",
        summary="긴 논문·전자책 PDF 목차 추출 및 본문 키워드 쪽수 찾기",
        description="수십~수백 쪽 문서에서 목차(장·절 제목과 쪽수)를 먼저 뽑거나 특정 키워드가 등장하는 모든 쪽수와 문장 미리보기를 찾습니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "로컬 PDF 경로, record_id, 또는 논문 URL"},
                "keyword": {"type": "string", "default": "", "description": "본문에서 찾을 검색 키워드 (선택)"},
                "scan_pages": {"type": "integer", "default": 25, "description": "목차 탐색 앞부분 페이지 수"},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_pdf_toc(
            a["target"],
            keyword=a.get("keyword", ""),
            scan_pages=int(a.get("scan_pages", 25)),
        ),
    ),
    ToolSpec(
        name="library_pdf_view",
        summary="논문·전자책 PDF 페이지 이미지 렌더링 및 본문 텍스트 추출",
        description="지정한 페이지 범위(예: 1-5)를 고화질 PNG 이미지와 본문 텍스트로 즉시 변환합니다. MCP 및 웹 AI 커넥터에서는 채팅창 안에 페이지 이미지가 바로 표시됩니다.",
        schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "로컬 PDF 경로, record_id, 또는 논문 URL"},
                "pages": {"type": "string", "default": "1-3", "description": "열람할 페이지 범위 (예: 1-5, 1,4,6 / 최대 10장)"},
                "dpi": {"type": "integer", "default": 150},
                "include_images": {"type": "boolean", "default": True},
                "include_text": {"type": "boolean", "default": True},
                "max_chars": {"type": "integer", "default": 8000},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_pdf_view(
            a["target"],
            pages=a.get("pages", "1-3"),
            dpi=int(a.get("dpi", 150)),
            include_images=bool(a.get("include_images", True)),
            include_text=bool(a.get("include_text", True)),
            max_chars=int(a.get("max_chars", 8000)),
        ),
        returns_images=True,
    ),
    ToolSpec(
        name="library_web_view",
        summary="파일 다운로드가 없는 웹 전용 전자책·열람기 연속 묶음 열람",
        description="웹 열람기로만 제공되는 전자책·자료를 열어 한 번에 여러 페이지(예: 5장 묶음) 이미지를 연속 캡처하거나 본문 텍스트를 추출합니다.",
        schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "current", "description": "record_id, URL, 또는 열린 탭 유지 시 'current'"},
                "action": {
                    "type": "string",
                    "enum": ["open", "next", "prev", "capture", "text", "card"],
                    "default": "open",
                },
                "count": {"type": "integer", "default": 5, "description": "연속 캡처할 페이지 수 (1~10)"},
                "advance": {
                    "type": "string",
                    "enum": ["auto", "right", "pagedown", "scroll", "click-next"],
                    "default": "auto",
                },
                "max_chars": {"type": "integer", "default": 8000},
            },
            "additionalProperties": False,
        },
        handler=lambda a: library.library_web_view(
            a.get("target", "current"),
            action=a.get("action", "open"),
            count=int(a.get("count", 5)),
            advance=a.get("advance", "auto"),
            max_chars=int(a.get("max_chars", 8000)),
        ),
        returns_images=True,
    ),
]

TOOL_MAP: dict[str, ToolSpec] = {t.name: t for t in TOOLS}
