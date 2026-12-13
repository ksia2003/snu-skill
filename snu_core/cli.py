"""
Universal CLI entry point (`snu_core.cli`).

Hardened in Round 2:
- Propagates `data.get("ok") is False` as exit code `1` on all commands (`renew`, `requests --cancel`, `hold`).
- Adds `--access-mode {public,personal-read,full}` alongside `--read-only` on `snu mcp` and `snu serve`.
- Warns when `SNU_CONNECTOR_TOKEN` environment variable overrides `--rotate-token`.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Any

from . import auth, etl, library, mcp_server, registry, security


def _ensure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _emit(
    data: dict[str, Any], as_json: bool, formatter, exit_code: int | None = None
) -> int:
    clean_data = security.deep_sanitize_output(data, redact_error_paths=True)
    assert isinstance(clean_data, dict)
    if as_json:
        print(json.dumps(clean_data, ensure_ascii=False, indent=2))
    else:
        formatter(clean_data)
    if exit_code is not None:
        return exit_code
    return 0 if clean_data.get("ok", True) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="snu", description="서울대학교(SNU) 범용 AI 스킬·MCP·웹 커넥터 도구")
    top = p.add_subparsers(dest="module", required=True)

    # 1. snu mcp
    p_mcp = top.add_parser("mcp", help="로컬 AI(Claude Desktop·Cursor·CLI AI)용 표준 MCP(stdio) 서버 실행")
    p_mcp.add_argument(
        "--access-mode",
        choices=list(registry.ACCESS_MODES),
        default="full",
        help="권한 범위 (public: 비로그인 공개 조회만 / personal-read: 본인 조회·열람 / full: 전체 조작)",
    )
    p_mcp.add_argument("--read-only", action="store_true", help="`--access-mode personal-read` 단축 옵션")
    p_mcp.set_defaults(
        func=lambda a: mcp_server.run_stdio_mcp(
            access_mode=("personal-read" if a.read_only and a.access_mode == "full" else a.access_mode)
        )
    )

    # 2. snu serve
    p_srv = top.add_parser("serve", help="웹사이트 AI(Claude 웹 커넥터·ChatGPT Actions)용 원격 MCP & OpenAPI 서버 실행")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--public-url", default="", help="터널/외부 접속 기준 공개 HTTPS URL")
    p_srv.add_argument(
        "--access-mode",
        choices=list(registry.ACCESS_MODES),
        default="full",
        help="권한 범위 (public: 비로그인 공개 조회만 / personal-read: 본인 조회·열람 / full: 전체 조작)",
    )
    p_srv.add_argument("--read-only", action="store_true", help="`--access-mode personal-read` 단축 옵션")
    p_srv.add_argument("--no-auth", action="store_true", help="127.0.0.1 로컬 전용 테스트 시에만 Bearer 인증 생략")
    p_srv.add_argument("--show-token", action="store_true", help="커넥터 연결용 Bearer 토큰 출력 후 종료")
    p_srv.add_argument("--rotate-token", action="store_true", help="커넥터 Bearer 토큰 및 파일 서명 비밀키 새로 발급(실행 중 서버 즉시 반영)")

    def _run_serve(a: argparse.Namespace) -> int:
        if a.rotate_token:
            sec = mcp_server.get_or_create_connector_secrets(rotate=True)
            if sec.get("env_override"):
                print(
                    "[경고] 파일 비밀키는 회전됐으나 현재 `SNU_CONNECTOR_TOKEN` 환경변수가 설정되어 있어 "
                    "환경변수를 해제하기 전에는 해당 환경변수 토큰이 우선 사용돼.",
                    file=sys.stderr,
                )
            print(sec["bearer_token"])
            return 0
        if a.show_token:
            sec = mcp_server.get_or_create_connector_secrets()
            print(sec["bearer_token"])
            return 0
        eff_mode = "personal-read" if (a.read_only and a.access_mode == "full") else a.access_mode
        return mcp_server.run_http_connector(
            host=a.host,
            port=a.port,
            public_url=a.public_url,
            require_auth=(not a.no_auth),
            access_mode=eff_mode,
        )

    p_srv.set_defaults(func=_run_serve)

    # 3. snu auth
    p_auth = top.add_parser("auth", help="서울대 통합 로그인 상태 확인·로그인·세션 저장")
    auth_sub = p_auth.add_subparsers(dest="action", required=True)

    sp_ast = auth_sub.add_parser("status", help="현재 로그인 세션 확인")
    sp_ast.add_argument("--json", action="store_true")

    def _cmd_ast(a: argparse.Namespace) -> int:
        res = security.deep_sanitize_output(auth.auth_status(), redact_error_paths=True)
        assert isinstance(res, dict)
        if a.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res["authenticated"]:
            if res.get("primo_authenticated") and res.get("etl_authenticated"):
                print(
                    f"서울대 통합 로그인(도서관) 및 eTL 모두 연결됨: {res['user_name']} "
                    f"(eTL: {res.get('etl_token_source')}, 데이터 폴더: {res['data_dir']})"
                )
            elif res.get("primo_authenticated"):
                etl_warn = ", eTL 토큰 검증 실패(재발급 필요)" if res.get("etl_token_configured") else ""
                print(
                    f"서울대 통합 로그인(도서관) 연결됨: {res['user_name']}{etl_warn} "
                    f"(데이터 폴더: {res['data_dir']})"
                )
            else:
                print(
                    f"서울대 eTL 단독 인증됨({res.get('etl_token_source')}): {res['user_name']} "
                    f"[도서관 통합 로그인은 미연결] (데이터 폴더: {res['data_dir']})"
                )
        else:
            print(f"재로그인 필요: {res.get('message')}")
        return 0 if res["authenticated"] else 3

    sp_ast.set_defaults(func=_cmd_ast)

    sp_alog = auth_sub.add_parser("login", help="브라우저 창(또는 원격 보안 카드)으로 서울대 통합 로그인")
    sp_alog.add_argument("--for", dest="user_id", default="", help="원격 서버 모드용 사용자 ID")
    sp_alog.add_argument("--url", default="")
    sp_alog.add_argument("--minutes", type=int, default=15)
    sp_alog.add_argument("--no-wait", action="store_true", help="창만 열고 즉시 반환 (`snu auth save`와 함께 사용)")
    sp_alog.add_argument("--json", action="store_true")

    def _cmd_alog(a: argparse.Namespace) -> int:
        d = auth.auth_login(
            target_url=a.url,
            user_id=a.user_id,
            minutes=a.minutes,
            wait_for_completion=(not a.no_wait),
        )
        ok = bool(d.get("authenticated") or d.get("opened") or d.get("mode") == "remote_card")
        return _emit(
            d,
            a.json,
            lambda x: print(x.get("message") or json.dumps(x, ensure_ascii=False)),
            exit_code=(0 if ok else 1),
        )

    sp_alog.set_defaults(func=_cmd_alog)

    sp_asav = auth_sub.add_parser("save", help="열려 있는 브라우저 로그인 세션 저장")
    sp_asav.add_argument("--json", action="store_true")
    sp_asav.set_defaults(
        func=lambda a: _emit(
            auth.auth_save(),
            a.json,
            lambda d: print(
                f"로그인 세션 저장 완료: {d.get('user_name')} (브라우저 백업: {d.get('browser_state_saved')})"
            ),
        )
    )

    sp_aref = auth_sub.add_parser("refresh", help="저장된 브라우저 세션으로 토큰 갱신")
    sp_aref.add_argument("--json", action="store_true")
    sp_aref.set_defaults(
        func=lambda a: _emit(
            {"ok": True, "user_name": auth.decode_jwt_payload(auth.get_user_jwt(True)).get("userName")},
            a.json,
            lambda d: print(f"인증 토큰 갱신 완료: {d.get('user_name')}"),
        )
    )

    sp_etltok = auth_sub.add_parser(
        "etl-token",
        help="eTL(Canvas) 개인 액세스 토큰 등록(표준 입력/프롬프트) 또는 해제 (프로세스 인자 노출 방지)",
    )
    sp_etltok.add_argument("--stdin", action="store_true", help="표준 입력(stdin) 첫 줄에서 토큰 읽기")
    sp_etltok.add_argument("--clear", action="store_true", help="저장된 eTL 개인 액세스 토큰 삭제")
    sp_etltok.add_argument("--json", action="store_true")

    def _cmd_etltok(a: argparse.Namespace) -> int:
        if a.clear:
            return _emit(
                auth.clear_etl_token(),
                a.json,
                lambda d: print(
                    "저장된 eTL 액세스 토큰을 삭제했어."
                    if d.get("cleared")
                    else "저장된 eTL 액세스 토큰이 없어."
                ),
            )
        if a.stdin or not sys.stdin.isatty():
            raw_tok = sys.stdin.readline().strip()
        else:
            raw_tok = getpass.getpass("eTL(myetl.snu.ac.kr) 개인 액세스 토큰 입력: ").strip()
        return _emit(
            auth.set_etl_token(raw_tok),
            a.json,
            lambda d: print(f"eTL 액세스 토큰 검증 및 저장 완료: {d.get('user_name')} (데이터 폴더: {d.get('data_dir')})"),
        )

    sp_etltok.set_defaults(func=_cmd_etltok)

    # 4. snu library
    p_lib = top.add_parser("library", help="서울대 중앙도서관 검색·운영시간·시설·대출·예약·다운로드·열람")
    lib_sub = p_lib.add_subparsers(dest="action", required=True)

    sp_s = lib_sub.add_parser("search", help="도서·온라인전자책·논문·학위논문·수업지정도서 검색")
    sp_s.add_argument("query")
    sp_s.add_argument("--type", choices=list(library.SEARCH_MODES.keys()), default="books")
    sp_s.add_argument("--field", default="any")
    sp_s.add_argument("--limit", type=int, default=5)
    sp_s.add_argument("--offset", type=int, default=0)
    sp_s.add_argument("--sort", choices=["rank", "date", "scdate", "title", "author"], default="rank")
    sp_s.add_argument("--available", action="store_true")
    sp_s.add_argument("--json", action="store_true")

    def _fmt_search(d: dict[str, Any]) -> None:
        print(f"[{d['mode']}] '{d['query']}' 검색 결과 (전체 {d['total']:,}건 중 {len(d['items'])}건 표시)")
        for idx, it in enumerate(d["items"], 1):
            meta = " | ".join(x for x in (it["creator"], it["publisher"], it["year"]) if x)
            print(f"\n{idx}. {it['title']}  (ID: {it['record_id']})")
            if meta:
                print(f"   저자/발행: {meta}")
            for h in it["holdings"]:
                loc = " ".join(x for x in (h["library"], h["collection"]) if x)
                cn = f" {h['call_number']}" if h["call_number"] else ""
                print(f"   소장/상태: [{h['status']}] {loc}{cn}")
            if not it["holdings"] and it["availability"]:
                print(f"   이용상태: {it['availability']}")
            if it["online_links"]:
                print(f"   원문링크: {it['online_links'][0]}")
            elif it["is_online"] and it["uresolver_links"]:
                print("   원문연결: 온라인 열람 가능 (`snu library resolve/download/web-view` 지원)")
            print(f"   상세링크: {it['url']}")

    sp_s.set_defaults(
        func=lambda a: _emit(
            library.library_search(
                a.query,
                search_type=a.type,
                field=a.field,
                limit=a.limit,
                offset=a.offset,
                sort=a.sort,
                available_only=a.available,
            ),
            a.json,
            _fmt_search,
        )
    )

    sp_res = lib_sub.add_parser("resolve", help="자료 ID에서 원문·전자책 접속 URL 해석")
    sp_res.add_argument("target")
    sp_res.add_argument("--json", action="store_true")
    sp_res.set_defaults(
        func=lambda a: _emit(
            library.library_resolve(a.target),
            a.json,
            lambda d: (
                print(f"제목: {d['title']}") if d["title"] else None,
                print("원본 경로:\n" + "\n".join(f"  - {u}" for u in d["direct_urls"])),
                print("서울대 접속(학외접속 포함) 경로:\n" + "\n".join(f"  - {u}" for u in d["access_urls"])),
            ),
        )
    )

    sp_dom = lib_sub.add_parser("domestic", help="국내 전자책(북큐브·예스24·교보) 통합 검색")
    sp_dom.add_argument("query")
    sp_dom.add_argument("--platform", choices=["all", "bookcube", "yes24", "kyobo"], default="all")
    sp_dom.add_argument("--limit", type=int, default=5)
    sp_dom.add_argument("--json", action="store_true")

    def _fmt_dom(d: dict[str, Any]) -> None:
        print(f"[국내 전자책 도서관 검색] '{d['query']}'")
        names = {"bookcube": "북큐브 전자도서관", "yes24": "예스24 전자도서관", "kyobo": "교보 전자도서관"}
        for k, label in names.items():
            if k not in d["platforms"]:
                continue
            pinfo = d["platforms"][k]
            items = pinfo.get("items") or []
            print(f"\n■ {label} ({len(items)}건 확인) — {pinfo.get('search_url', '')}")
            for i, it in enumerate(items, 1):
                print(f"  {i}. {it['title']} ({it['url']})")

    sp_dom.set_defaults(
        func=lambda a: _emit(
            library.library_domestic(a.query, platform=a.platform, limit=a.limit),
            a.json,
            _fmt_dom,
        )
    )

    sp_hr = lib_sub.add_parser("hours", help="중앙도서관 및 분관 오늘 실시간 운영시간 조회")
    sp_hr.add_argument("--branch", default="", help="특정 도서관 이름 필터")
    sp_hr.add_argument("--json", action="store_true")

    def _fmt_hr(d: dict[str, Any]) -> None:
        print(f"[서울대 도서관 오늘 운영시간] {d['today']} ({d['day_name']}) — 기준 시각 {d['checked_at_kst']}")
        if not d["branches"]:
            print("운영시간 정보를 가져오지 못했거나 일치하는 분관이 없어.")
        for b in d["branches"]:
            print(
                f"- {b['name']}: 자료실 {b['archive_hours'] or '-'} [{b['archive_status']}] / "
                f"열람실 {b['reading_hours'] or '-'} [{b['reading_status']}]"
            )

    sp_hr.set_defaults(func=lambda a: _emit(library.library_hours(branch=a.branch), a.json, _fmt_hr))

    sp_fac = lib_sub.add_parser("facilities", help="스터디룸·관정관·열람실 등 시설 예약 안내 및 링크 조회")
    sp_fac.add_argument("--json", action="store_true")
    sp_fac.set_defaults(
        func=lambda a: _emit(
            library.library_facilities(),
            a.json,
            lambda d: (
                print(f"[중앙도서관 시설·공간 예약] ({d['portal_url']})"),
                *[print(f"  - {f['name']}: {f['url']}") for f in d["facilities"]],
            ),
        )
    )

    sp_st = lib_sub.add_parser("status", help="내 도서관 이용 현황 요약")
    sp_st.add_argument("--json", action="store_true")
    sp_st.set_defaults(
        func=lambda a: _emit(
            library.library_status(),
            a.json,
            lambda d: (
                print(f"서울대 중앙도서관 이용 현황 ({d['user_name']})"),
                print(
                    f"- 현재 대출: {d['active_loans_count']}권 | 예약·신청: {d['requests_count']}건 | "
                    f"연체·요금: {d['fines_count']}건 | 제재·알림: {d['blocks_count']}건"
                ),
                *[
                    print(f"  {i}. {ln['title']} — 반납기한: {ln['due_date']}")
                    for i, ln in enumerate(d["active_loans"], 1)
                ],
            ),
        )
    )

    sp_ln = lib_sub.add_parser("loans", help="내 대출 도서 및 대출 이력 조회")
    sp_ln.add_argument("--history", action="store_true")
    sp_ln.add_argument("--limit", type=int, default=50)
    sp_ln.add_argument("--json", action="store_true")
    sp_ln.set_defaults(
        func=lambda a: _emit(
            library.library_loans(history=a.history, limit=a.limit),
            a.json,
            lambda d: (
                print(f"[{'과거 대출 이력' if a.history else '현재 대출 도서'}] 총 {d['count']}권"),
                *[
                    print(
                        f"{i}. {ln['title']} "
                        + (f"(반납일: {ln['return_date']})" if a.history else f"(반납기한: {ln['due_date']}, ID: {ln['loan_id']})")
                    )
                    for i, ln in enumerate(d["loans"], 1)
                ],
            ),
        )
    )

    sp_rn = lib_sub.add_parser("renew", help="대출 도서 반납 기한 연장")
    sp_rn.add_argument("target", nargs="?", default="")
    sp_rn.add_argument("--all", action="store_true")
    sp_rn.add_argument("--json", action="store_true")
    sp_rn.set_defaults(
        func=lambda a: _emit(
            library.library_renew(renew_all=a.all, target=a.target),
            a.json,
            lambda d: print(
                f"연장 실패: {d.get('error') or d.get('message')}"
                if not d.get("ok", True)
                else (
                    d.get("message")
                    or (
                        f"부분 연장 완료: 성공 {d.get('renewed_count', 0)}건 / "
                        f"실패 {d.get('failed_count', 0)}건 / "
                        f"확인 필요 {d.get('unconfirmed_count', 0)}건"
                        if d.get("status") == "partial"
                        else f"연장 완료: {d.get('renewed_count', len(d.get('results', [])))}건"
                    )
                )
            ),
        )
    )

    sp_rq = lib_sub.add_parser("requests", help="도서 예약·희망도서·상호대차 내역 조회 및 취소")
    sp_rq.add_argument("--cancel", default="")
    sp_rq.add_argument("--cancel-type", default="hold")
    sp_rq.add_argument("--json", action="store_true")
    sp_rq.set_defaults(
        func=lambda a: _emit(
            library.library_requests(cancel_id=a.cancel, cancel_type=a.cancel_type),
            a.json,
            lambda d: print(
                (
                    f"취소 완료: {d['cancelled_id']}"
                    if d.get("ok", True)
                    else f"취소 실패 ({d['cancelled_id']}): {d.get('error') or '요청 거부됨'}"
                )
                if d.get("cancelled_id")
                else f"[예약 및 신청 내역] 총 {d['total']}건"
            ),
        )
    )

    sp_hd = lib_sub.add_parser("hold", help="대출 중인 종이책 예약 확인 및 신청")
    sp_hd.add_argument("record_id")
    sp_hd.add_argument("--submit", action="store_true")
    sp_hd.add_argument("--json", action="store_true")
    sp_hd.set_defaults(
        func=lambda a: _emit(
            library.library_hold(a.record_id, submit=a.submit),
            a.json,
            lambda d: print(
                f"도서 예약 {'처리' if a.submit else '확인'}: {d['title']} "
                f"(상태: {d.get('status')} — "
                f"{d.get('error') or ('예약 가능' if d.get('holdable') else d.get('message') or '완료')})"
            ),
        )
    )

    sp_px = lib_sub.add_parser("proxy", help="외부 학술 URL을 서울대 교외접속 주소로 변환")
    sp_px.add_argument("url")
    sp_px.add_argument("--json", action="store_true")
    sp_px.set_defaults(
        func=lambda a: _emit(library.library_proxy(a.url), a.json, lambda d: print(d["proxied"]))
    )

    sp_dl = lib_sub.add_parser("download", help="논문·학위논문·전자책 원문 PDF 다운로드")
    sp_dl.add_argument("target")
    sp_dl.add_argument("--out", default="", help="로컬 저장할 .pdf 파일 경로")
    sp_dl.add_argument("--discord-channel", default="", help="선택: 디스코드 채널ID 또는 `webhook`")
    sp_dl.add_argument("--message", default="")
    sp_dl.add_argument("--json", action="store_true")
    sp_dl.set_defaults(
        func=lambda a: _emit(
            library.library_download(
                a.target,
                out_path=a.out,
                discord_channel=a.discord_channel,
                message=a.message,
                allow_auto_webhook=True,
            ),
            a.json,
            lambda d: print(
                f"원문 다운로드 완료: {d['title']}\n- 경로: {d['pdf_path']}\n- 분량: {d.get('pages') or '?'}쪽 ({d['size_mb']} MB)"
            ),
        )
    )

    sp_toc = lib_sub.add_parser("pdf-toc", help="긴 PDF 문서의 목차(장·절) 추출 및 본문 키워드 쪽수 탐색")
    sp_toc.add_argument("target")
    sp_toc.add_argument("--keyword", default="")
    sp_toc.add_argument("--scan-pages", type=int, default=25)
    sp_toc.add_argument("--json", action="store_true")

    def _fmt_toc(d: dict[str, Any]) -> None:
        print(f"[문서 목차/탐색] {d['title']} (총 {d['total_pages']}쪽)")
        if not d.get("text_extraction_available"):
            print("  [안내] 현재 환경에 텍스트 추출 엔진(pypdfium2 또는 pdftotext)이 설치되어 있지 않아.")
        if d["bookmarks"]:
            print("\n■ 내장 북마크 목차")
            for bm in d["bookmarks"][:30]:
                indent = "  " * max(0, int(bm.get("level") or 0))
                print(f"  {indent}- {bm['title']} (PDF {bm['pdf_page']}쪽)")
        if d["toc_lines"]:
            print("\n■ 본문 목차/장 제목")
            for tl in d["toc_lines"][:35]:
                print(f"  [PDF {tl['pdf_page']}쪽] {tl['line']}")
        if d["keyword"]:
            trunc = " (앞 200쪽까지만 검색됨)" if d.get("keyword_search_truncated") else ""
            print(f"\n■ 키워드 '{d['keyword']}' 등장 페이지 ({len(d['keyword_hits'])}곳){trunc}")
            for hit in d["keyword_hits"]:
                print(f"  - PDF {hit['pdf_page']}쪽: {' / '.join(hit['matches'])}")

    sp_toc.set_defaults(
        func=lambda a: _emit(
            library.library_pdf_toc(
                a.target,
                keyword=a.keyword,
                scan_pages=a.scan_pages,
                allow_arbitrary_local=True,
            ),
            a.json,
            _fmt_toc,
        )
    )

    sp_pv = lib_sub.add_parser("pdf-view", help="PDF 페이지 묶음 이미지 변환 및 본문 텍스트 추출")
    sp_pv.add_argument("target")
    sp_pv.add_argument("--pages", default="1-3")
    sp_pv.add_argument("--dpi", type=int, default=150)
    sp_pv.add_argument("--out-dir", default="")
    sp_pv.add_argument("--no-images", action="store_true")
    sp_pv.add_argument("--no-text", action="store_true")
    sp_pv.add_argument("--max-chars", type=int, default=8000)
    sp_pv.add_argument("--discord-channel", default="")
    sp_pv.add_argument("--message", default="")
    sp_pv.add_argument("--json", action="store_true")
    sp_pv.set_defaults(
        func=lambda a: _emit(
            library.library_pdf_view(
                a.target,
                pages=a.pages,
                dpi=a.dpi,
                include_images=(not a.no_images),
                include_text=(not a.no_text),
                max_chars=a.max_chars,
                out_dir=a.out_dir,
                discord_channel=a.discord_channel,
                message=a.message,
                allow_arbitrary_local=True,
            ),
            a.json,
            lambda d: (
                print(f"문서 열람 변환 완료: {d['title']} (전체 {d['total_pages']}쪽 중 {d['rendered_pages']}쪽)"),
                print(f"- PDF: {d['pdf_path']}"),
                *[print(f"- 이미지: {im}") for im in d["images"]],
                print(f"\n{d['text']}") if d.get("text") else None,
            ),
        )
    )

    sp_wv = lib_sub.add_parser("web-view", help="웹 전용 전자책·열람기 연속 묶음 캡처 및 본문 추출")
    sp_wv.add_argument("target", nargs="?", default="current")
    sp_wv.add_argument("--action", choices=["open", "next", "prev", "capture", "text", "card"], default="open")
    sp_wv.add_argument("--count", type=int, default=5)
    sp_wv.add_argument("--advance", choices=["auto", "right", "pagedown", "scroll", "click-next"], default="auto")
    sp_wv.add_argument("--wait-ms", type=int, default=900)
    sp_wv.add_argument("--out-dir", default="")
    sp_wv.add_argument("--max-chars", type=int, default=8000)
    sp_wv.add_argument("--for", dest="user_id", default="")
    sp_wv.add_argument("--discord-channel", default="")
    sp_wv.add_argument("--message", default="")
    sp_wv.add_argument("--json", action="store_true")
    sp_wv.set_defaults(
        func=lambda a: _emit(
            library.library_web_view(
                a.target,
                action=a.action,
                count=a.count,
                advance=a.advance,
                wait_ms=a.wait_ms,
                max_chars=a.max_chars,
                out_dir=a.out_dir,
                user_id=a.user_id,
                discord_channel=a.discord_channel,
                message=a.message,
                allow_arbitrary_local=True,
            ),
            a.json,
            lambda d: (
                print(d["text"])
                if a.action == "text"
                else (
                    print(json.dumps(d, ensure_ascii=False))
                    if a.action == "card"
                    else (
                        print(f"웹 열람기 캡처 완료: {d['title']} ({d.get('captured_count', 0)}장 묶음)"),
                        *[print(f"- 이미지: {im}") for im in d.get("images", [])],
                    )
                )
            ),
        )
    )

    # 5. snu etl
    p_etl = top.add_parser("etl", help="서울대 강의 사이트(New eTL · SNUON · e-Class) 과목·마감·공지·강의자료 조작")
    etl_sub = p_etl.add_subparsers(dest="action", required=True)

    sp_epub = etl_sub.add_parser("public", help="비로그인 공개 New eTL 공지사항·SNUON·e-Class 강좌 조회")
    sp_epub.add_argument("query", nargs="?", default="", help="검색어 (선택)")
    sp_epub.add_argument(
        "--category",
        choices=["notices", "snuon", "eclass", "all-open"],
        default="notices",
    )
    sp_epub.add_argument("--post-id", type=int, default=0, help="notices 범주에서 특정 공지글 번호 상세 조회")
    sp_epub.add_argument("--limit", type=int, default=10)
    sp_epub.add_argument("--json", action="store_true")

    def _fmt_epub(d: dict[str, Any]) -> None:
        if d.get("post"):
            p_obj = d["post"]
            print(f"[eTL 공개 공지 #{p_obj['id']}] {p_obj['title']}")
            print(f"- 작성일: {p_obj['created_at']} | 조회수: {p_obj['view_count']} | 링크: {p_obj['url']}")
            if p_obj.get("attachments"):
                print("- 첨부파일: " + ", ".join(a["name"] for a in p_obj["attachments"]))
            print(f"\n{p_obj['content_text']}")
            return
        if d["category"] == "notices":
            print(f"[New eTL 공개 공지사항] {d['count']}건")
            for idx, it in enumerate(d["items"], 1):
                pin = "[공지] " if it.get("is_notice") else ""
                print(f"{idx}. {pin}{it['title']} ({it['created_at']}, ID: {it['id']}) — {it['url']}")
            return
        print(f"[New eTL 공개 강좌: {d['category']}] 전체 {d['total']:,}건 중 {d['count']}건 표시")
        for idx, it in enumerate(d["items"], 1):
            prof = f" | {it['professors']}" if it.get("professors") else ""
            cat_lbl = f" [{it['catalog']}]" if it.get("catalog") else ""
            print(f"{idx}. {it['title']}{prof}{cat_lbl} — {it['url']}")

    sp_epub.set_defaults(
        func=lambda a: _emit(
            etl.etl_public(category=a.category, query=a.query, post_id=a.post_id, limit=a.limit),
            a.json,
            _fmt_epub,
        )
    )

    sp_ecrs = etl_sub.add_parser("courses", help="내 eTL 수강 과목 목록 조회")
    sp_ecrs.add_argument("--state", choices=["active", "completed", "all"], default="active")
    sp_ecrs.add_argument("--query", default="", help="과목명·교수명 필터")
    sp_ecrs.add_argument("--limit", type=int, default=30)
    sp_ecrs.add_argument("--json", action="store_true")
    sp_ecrs.set_defaults(
        func=lambda a: _emit(
            etl.etl_courses(state=a.state, query=a.query, limit=a.limit),
            a.json,
            lambda d: (
                print(f"[내 eTL 수강 과목 ({d['state']})] 총 {d['count']}과목"),
                *[
                    print(
                        f"{i}. {c['name']} (ID: {c['course_id']}"
                        + (f", 학기: {c['term']}" if c.get("term") else "")
                        + (f", 교수: {', '.join(c['teachers'])}" if c.get("teachers") else "")
                        + ")"
                    )
                    for i, c in enumerate(d["courses"], 1)
                ],
            ),
        )
    )

    sp_eup = etl_sub.add_parser("upcoming", help="다가오는 과제·퀴즈 마감 일정 통합 조회")
    sp_eup.add_argument("--days", type=int, default=14, help="앞으로 조회할 일수 (기본 14일)")
    sp_eup.add_argument("--include-submitted", action="store_true", help="제출 완료 항목 포함")
    sp_eup.add_argument("--course", default="", help="특정 과목명 또는 과목 ID")
    sp_eup.add_argument("--limit", type=int, default=30)
    sp_eup.add_argument("--json", action="store_true")

    def _fmt_eup(d: dict[str, Any]) -> None:
        print(f"[eTL 마감 임박 과제·퀴즈 ({d['window_days']}일 이내)] 기준 {d['checked_at_kst']} — 총 {d['count']}건")
        if d.get("skipped_courses") or d.get("unchecked_courses") or d.get("truncated"):
            skipped_n = len(d.get("skipped_courses") or []) + len(d.get("unchecked_courses") or [])
            print(
                f"  [주의] 일부 과목 또는 항목이 접근 제한·조회 상한으로 생략됐어(제외 과목 {skipped_n}개). "
                "특정 과목은 `--course`로 직접 확인해 줘."
            )
        if not d["items"]:
            if d.get("partial") or d.get("truncated"):
                print("조회된 범위 내에서는 미제출 마감 일정이 없어(생략된 과목은 개별 조회 권장).")
            else:
                print("해당 기간에 미제출 마감 일정이 없어!")
        for idx, it in enumerate(d["items"], 1):
            st_tag = "제출완료" if it["submitted"] else ("기한경과·미제출" if it["missing"] else "미제출")
            kind = "퀴즈" if it.get("is_quiz") else "과제"
            hrs = f" ({it['hours_left']}시간 남음)" if it.get("hours_left") is not None else ""
            print(f"{idx}. [{st_tag}/{kind}] {it['course_name']} — {it['title']} | 마감: {it['due_at']}{hrs}")

    sp_eup.set_defaults(
        func=lambda a: _emit(
            etl.etl_upcoming(
                days=a.days,
                include_submitted=a.include_submitted,
                course=a.course,
                limit=a.limit,
            ),
            a.json,
            _fmt_eup,
        )
    )

    sp_easn = etl_sub.add_parser("assignments", help="특정 과목의 과제·퀴즈 목록 및 제출 상태·안내 조회")
    sp_easn.add_argument("course", help="과목 ID 또는 과목명")
    sp_easn.add_argument(
        "--bucket",
        choices=["all", "upcoming", "undated", "past", "unsubmitted", "overdue"],
        default="all",
    )
    sp_easn.add_argument("--limit", type=int, default=30)
    sp_easn.add_argument("--json", action="store_true")

    def _fmt_easn(d: dict[str, Any]) -> None:
        print(f"[{d['course']['name']} 과제·퀴즈 ({d['bucket']})] 총 {d['count']}건")
        for idx, it in enumerate(d["assignments"], 1):
            st_tag = "제출완료" if it["submitted"] else ("미제출·경과" if it["missing"] else "미제출")
            pts = f" | 배점: {it['points_possible']}" if it.get("points_possible") is not None else ""
            print(f"{idx}. [{st_tag}] {it['title']} — 마감: {it['due_at'] or '기한 없음'}{pts}")
            if it.get("attachments"):
                att_s = ", ".join(f"{att['filename']}(file_id:{att['file_id']})" for att in it["attachments"])
                print(f"   첨부: {att_s}")

    sp_easn.set_defaults(
        func=lambda a: _emit(
            etl.etl_assignments(a.course, bucket=a.bucket, limit=a.limit),
            a.json,
            _fmt_easn,
        )
    )

    sp_enot = etl_sub.add_parser("notices", help="내 수강 과목 공지사항 조회")
    sp_enot.add_argument("--course", default="", help="특정 과목 ID 또는 과목명 (비우면 전체 수강 과목)")
    sp_enot.add_argument("--days", type=int, default=120, help="조회 기간(일, 기본 120일)")
    sp_enot.add_argument("--limit", type=int, default=15)
    sp_enot.add_argument("--json", action="store_true")

    def _fmt_enot(d: dict[str, Any]) -> None:
        print(f"[eTL 수강 과목 공지사항 (최근 {d.get('window_days', 120)}일)] 총 {d['count']}건")
        if d.get("truncated"):
            print("  [안내] 조회 상한으로 일부 과목 또는 이전 공지가 생략됐어(`--course` 또는 `--limit` 조정 가능).")
        for idx, n in enumerate(d["notices"], 1):
            print(f"\n{idx}. [{n['course_name']}] {n['title']} ({n['posted_at']})")
            if n.get("attachments"):
                att_s = ", ".join(f"{att['filename']}(file_id:{att['file_id']})" for att in n["attachments"])
                print(f"   첨부: {att_s}")
            if n.get("message_text"):
                preview = n["message_text"][:300].replace("\n", " ")
                print(f"   내용: {preview}{'...' if len(n['message_text']) > 300 else ''}")

    sp_enot.set_defaults(
        func=lambda a: _emit(etl.etl_notices(course=a.course, days=a.days, limit=a.limit), a.json, _fmt_enot)
    )

    sp_emat = etl_sub.add_parser("materials", help="과목 주차별 학습 모듈 및 강의자료(file_id) 목록 조회")
    sp_emat.add_argument("course", help="과목 ID 또는 과목명")
    sp_emat.add_argument("--query", default="", help="주차명·파일명 필터")
    sp_emat.add_argument("--no-files", action="store_true", help="별도 파일 탭 조회 생략")
    sp_emat.add_argument("--limit", type=int, default=60)
    sp_emat.add_argument("--json", action="store_true")

    def _fmt_emat(d: dict[str, Any]) -> None:
        print(
            f"[{d['course']['name']} 강의자료·주차 모듈] 모듈 {d['modules_count']}개 / 다운로드 가능 파일 {d['files_count']}개"
        )
        for mod in d["modules"]:
            print(f"\n■ {mod['name']} ({mod['items_count']}개 항목)")
            for it in mod["items"]:
                fid_s = f" [file_id: {it['file_id']}]" if it.get("file_id") else ""
                print(f"  - ({it['type']}) {it['title']}{fid_s}")
        if d["files"]:
            print("\n■ 다운로드 가능 파일 요약")
            for fobj in d["files"][:25]:
                print(f"  - file_id {fobj['file_id']}: {fobj['filename']}")

    sp_emat.set_defaults(
        func=lambda a: _emit(
            etl.etl_materials(
                a.course,
                query=a.query,
                include_files=(not a.no_files),
                limit=a.limit,
            ),
            a.json,
            _fmt_emat,
        )
    )

    sp_edl = etl_sub.add_parser("download", help="eTL 강의자료·첨부파일 다운로드")
    sp_edl.add_argument("target", help="file_id(또는 etl:file_id), myetl 파일 URL, 또는 파일 검색어")
    sp_edl.add_argument("--course", default="", help="파일 검색어로 찾을 때 과목명 또는 과목 ID")
    sp_edl.add_argument("--out", default="", help="로컬 저장 경로 (선택)")
    sp_edl.add_argument("--discord-channel", default="", help="선택: 디스코드 채널ID 또는 `webhook`")
    sp_edl.add_argument("--message", default="")
    sp_edl.add_argument("--json", action="store_true")
    sp_edl.set_defaults(
        func=lambda a: _emit(
            etl.etl_download(
                a.target,
                course=a.course,
                out_path=a.out,
                discord_channel=a.discord_channel,
                message=a.message,
                allow_auto_webhook=True,
            ),
            a.json,
            lambda d: print(
                f"강의자료 다운로드 완료: {d['title']}\n- 경로: {d['file_path']}\n"
                + (
                    f"- 분량: {d.get('pages') or '?'}쪽 ({d['size_mb']} MB, PDF 열람 가능)"
                    if d.get("is_pdf")
                    else f"- 크기: {d['size_mb']} MB ({d['extension']})"
                )
            ),
        )
    )

    sp_evw = etl_sub.add_parser("view", help="eTL PDF 강의자료 원스텝 다운로드 및 페이지 이미지·본문 열람")
    sp_evw.add_argument("target", help="eTL file_id(또는 etl:file_id), myetl URL, 파일 검색어, 또는 로컬 PDF")
    sp_evw.add_argument("--course", default="", help="파일 검색어로 찾을 때 과목명 또는 과목 ID")
    sp_evw.add_argument("--pages", default="1-3")
    sp_evw.add_argument("--dpi", type=int, default=150)
    sp_evw.add_argument("--out-dir", default="")
    sp_evw.add_argument("--no-images", action="store_true")
    sp_evw.add_argument("--no-text", action="store_true")
    sp_evw.add_argument("--max-chars", type=int, default=8000)
    sp_evw.add_argument("--discord-channel", default="")
    sp_evw.add_argument("--message", default="")
    sp_evw.add_argument("--json", action="store_true")

    def _cmd_evw(a: argparse.Namespace) -> int:
        t = a.target.strip()
        cand_local = security.resolve_pdf_input_target(t, allow_arbitrary_local=True)
        if cand_local is not None:
            pdf_target = str(cand_local)
        else:
            dl = etl.etl_download(t, course=a.course, allow_auto_webhook=False)
            if not dl.get("is_pdf") or not dl.get("pdf_path"):
                raise security.InputValidationError(
                    f"'{dl.get('title')}' 파일은 PDF 문서가 아니라서({dl.get('extension')}) 페이지 변환 대신 내려받은 파일(`{dl.get('file_path')}`)을 확인해 줘."
                )
            pdf_target = str(dl["pdf_path"])
        return _emit(
            library.library_pdf_view(
                pdf_target,
                pages=a.pages,
                dpi=a.dpi,
                include_images=(not a.no_images),
                include_text=(not a.no_text),
                max_chars=a.max_chars,
                out_dir=a.out_dir,
                discord_channel=a.discord_channel,
                message=a.message,
                allow_arbitrary_local=True,
            ),
            a.json,
            lambda d: (
                print(f"강의안 열람 변환 완료: {d['title']} (전체 {d['total_pages']}쪽 중 {d['rendered_pages']}쪽)"),
                print(f"- PDF: {d['pdf_path']}"),
                *[print(f"- 이미지: {im}") for im in d["images"]],
                print(f"\n{d['text']}") if d.get("text") else None,
            ),
        )

    sp_evw.set_defaults(func=_cmd_evw)

    return p


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except auth.AuthRequiredError as e:
        msg_e = security.sanitize_error_text(str(e))
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "auth_required": True, "error": msg_e}, ensure_ascii=False))
        else:
            print(f"[재로그인 필요] {msg_e}", file=sys.stderr)
        return 3
    except (security.SecurityPolicyError, security.InputValidationError) as se:
        msg_se = security.sanitize_error_text(str(se))
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": msg_se}, ensure_ascii=False))
        else:
            print(f"[입력/보안 오류] {msg_se}", file=sys.stderr)
        return 2
    except Exception as e:
        msg_ex = security.sanitize_error_text(str(e))
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": msg_ex}, ensure_ascii=False))
        else:
            print(f"[오류] {msg_ex}", file=sys.stderr)
        return 1
