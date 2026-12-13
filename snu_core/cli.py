"""
Universal CLI entry point (`snu_core.cli`).

Commands:
- `snu auth ...`    : SNU SSO authentication status, login window, save, refresh
- `snu library ...` : Central Library search, resolve, domestic, hours, facilities,
                      status, loans, renew, requests, hold, proxy, download, pdf-toc, pdf-view, web-view
- `snu mcp`         : Local MCP stdio server (for Claude Desktop, Cursor, Claude Code, Codex, Gemini CLI)
- `snu serve`       : Remote MCP (`/mcp`) + OpenAPI 3.1 (`/openapi.json`) server for Website AI Connectors
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import auth, library, mcp_server


def _emit(data: dict[str, Any], as_json: bool, formatter) -> int:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        formatter(data)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="snu", description="서울대학교(SNU) 범용 AI 스킬·MCP·웹 커넥터 도구")
    top = p.add_subparsers(dest="module", required=True)

    # 1. snu mcp (local stdio MCP)
    p_mcp = top.add_parser("mcp", help="로컬 AI(Claude Desktop·Cursor·CLI AI)용 표준 MCP(stdio) 서버 실행")
    p_mcp.set_defaults(func=lambda _a: mcp_server.run_stdio_mcp())

    # 2. snu serve (Website AI Connector: Remote MCP + OpenAPI 3.1)
    p_srv = top.add_parser("serve", help="웹사이트 AI(Claude 웹 커넥터·ChatGPT Actions)용 원격 MCP & OpenAPI 서버 실행")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--public-url", default="", help="터널/외부 접속 기준 공개 URL (예: https://snu.example.com)")
    p_srv.add_argument("--no-auth", action="store_true", help="로컬 전용 테스트 시 Bearer 토큰 인증 비활성화")
    p_srv.add_argument("--show-token", action="store_true", help="커넥터 연결용 Bearer 토큰을 출력하고 종료")

    def _run_serve(a: argparse.Namespace) -> int:
        if a.show_token:
            sec = mcp_server.get_or_create_connector_secrets()
            print(sec["bearer_token"])
            return 0
        return mcp_server.run_http_connector(
            host=a.host,
            port=a.port,
            public_url=a.public_url,
            require_auth=(not a.no_auth),
        )

    p_srv.set_defaults(func=_run_serve)

    # 3. snu auth
    p_auth = top.add_parser("auth", help="서울대 통합 로그인 상태 확인·로그인·세션 저장")
    auth_sub = p_auth.add_subparsers(dest="action", required=True)

    sp_ast = auth_sub.add_parser("status", help="현재 로그인 세션 확인")
    sp_ast.add_argument("--json", action="store_true")

    def _cmd_ast(a: argparse.Namespace) -> int:
        res = auth.auth_status()
        if a.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res["authenticated"]:
            print(f"서울대 통합 로그인 연결됨: {res['user_name']} (데이터 폴더: {res['data_dir']})")
        else:
            print(f"재로그인 필요: {res.get('message')}")
        return 0 if res["authenticated"] else 3

    sp_ast.set_defaults(func=_cmd_ast)

    sp_alog = auth_sub.add_parser("login", help="브라우저 창(또는 원격 보안 카드)으로 서울대 통합 로그인")
    sp_alog.add_argument("--for", dest="user_id", default="", help="원격 서버 모드용 사용자 ID (로컬에서는 불필요)")
    sp_alog.add_argument("--url", default="")
    sp_alog.add_argument("--minutes", type=int, default=15)
    sp_alog.add_argument("--no-wait", action="store_true", help="로컬 창만 열고 즉시 반환")
    sp_alog.add_argument("--json", action="store_true")
    sp_alog.set_defaults(
        func=lambda a: _emit(
            auth.auth_login(
                target_url=a.url,
                user_id=a.user_id,
                minutes=a.minutes,
                wait_for_completion=(not a.no_wait),
            ),
            a.json,
            lambda d: print(d.get("message") or json.dumps(d, ensure_ascii=False)),
        )
    )

    sp_asav = auth_sub.add_parser("save", help="열려 있는 브라우저 로그인 세션 저장")
    sp_asav.add_argument("--json", action="store_true")
    sp_asav.set_defaults(
        func=lambda a: _emit(
            auth.auth_save(),
            a.json,
            lambda d: print(f"로그인 세션 저장 완료: {d.get('user_name')} (브라우저 백업: {d.get('browser_state_saved')})"),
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

    # 4. snu library
    p_lib = top.add_parser("library", help="서울대 중앙도서관 검색·운영시간·시설·대출·예약·다운로드·열람")
    lib_sub = p_lib.add_subparsers(dest="action", required=True)

    sp_s = lib_sub.add_parser("search", help="도서·온라인전자책·논문·학위논문·수업지정도서 검색")
    sp_s.add_argument("query")
    sp_s.add_argument("--type", choices=list(library.SEARCH_MODES.keys()), default="books")
    sp_s.add_argument("--field", default="any")
    sp_s.add_argument("--limit", type=int, default=5)
    sp_s.add_argument("--offset", type=int, default=0)
    sp_s.add_argument("--sort", default="rank")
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
    sp_hr.add_argument("--branch", default="", help="특정 도서관 이름 필터 (예: 중앙, 사회과학, 의학)")
    sp_hr.add_argument("--json", action="store_true")

    def _fmt_hr(d: dict[str, Any]) -> None:
        print(f"[서울대 도서관 오늘 운영시간] {d['today']} ({d['day_name']}) — 기준 시각 {d['checked_at_kst']}")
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
            lambda d: print(d.get("message") or f"연장 처리 결과: {len(d.get('results', []))}건"),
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
                f"취소 처리됨: {d['cancelled_id']}"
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
            lambda d: print(f"도서 예약 확인: {d['title']} (버튼: {d.get('detected_buttons') or d.get('step1')})"),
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
    sp_dl.add_argument("--out", default="")
    sp_dl.add_argument("--discord-channel", default="", help="선택: 디스코드 채널로도 전송")
    sp_dl.add_argument("--message", default="")
    sp_dl.add_argument("--json", action="store_true")
    sp_dl.set_defaults(
        func=lambda a: _emit(
            library.library_download(
                a.target, out_path=a.out, discord_channel=a.discord_channel, message=a.message
            ),
            a.json,
            lambda d: print(
                f"원문 다운로드 완료: {d['title']}\n- 경로: {d['pdf_path']}\n- 분량: {d.get('pages') or '?'}쪽 ({d['size_mb']} MB)"
            ),
        )
    )

    sp_toc = lib_sub.add_parser("pdf-toc", help="긴 PDF 문서의 목차(장·절) 추출 및 본문 키워드 쪽수 탐색")
    sp_toc.add_argument("target")
    sp_toc.add_argument("--keyword", default="", help="본문에서 찾을 단어")
    sp_toc.add_argument("--scan-pages", type=int, default=25)
    sp_toc.add_argument("--json", action="store_true")

    def _fmt_toc(d: dict[str, Any]) -> None:
        print(f"[문서 목차/탐색] {d['title']} (총 {d['total_pages']}쪽)")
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
            print(f"\n■ 키워드 '{d['keyword']}' 등장 페이지 ({len(d['keyword_hits'])}곳)")
            for hit in d["keyword_hits"]:
                print(f"  - PDF {hit['pdf_page']}쪽: {' / '.join(hit['matches'])}")

    sp_toc.set_defaults(
        func=lambda a: _emit(
            library.library_pdf_toc(a.target, keyword=a.keyword, scan_pages=a.scan_pages),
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
    sp_pv.add_argument("--discord-channel", default="", help="선택: 디스코드 채널로도 묶음 전송")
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

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except auth.AuthRequiredError as e:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "auth_required": True, "error": str(e)}, ensure_ascii=False))
        else:
            print(f"[재로그인 필요] {e}", file=sys.stderr)
        return 3
    except Exception as e:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
        else:
            print(f"[오류] {e}", file=sys.stderr)
        return 1
