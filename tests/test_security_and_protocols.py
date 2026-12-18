"""
Automated regression tests covering all Critical, High, Medium, and Low findings
across Rounds 1 through 6 of the Opus & Astra security, protocol, and portability audits.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import http.cookiejar
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock as mock
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import install as installer  # noqa: E402
from snu_core import auth, cli, etl, library, mcp_server, paths, portal, registry, security, sugang  # noqa: E402
from snu_core.adapters import browser as browser_mod  # noqa: E402
from snu_core.adapters import delivery as delivery_mod  # noqa: E402
from snu_core.adapters import pdf as pdf_mod  # noqa: E402


class SecurityAndProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_data_dir = os.environ.get("SNU_DATA_DIR")
        self._old_conn_tok = os.environ.pop("SNU_CONNECTOR_TOKEN", None)
        self._old_etl_tok = os.environ.pop("SNU_ETL_TOKEN", None)
        os.environ["SNU_DATA_DIR"] = self._tmp.name
        self._servers: list = []
        # these tests drive the browser path; the browserless library renewal has its own tests
        no_http_renewal = mock.patch.object(auth, "_primo_jwt_over_http", return_value=None)
        no_http_renewal.start()
        self.addCleanup(no_http_renewal.stop)

    def tearDown(self) -> None:
        for srv in self._servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if self._old_etl_tok is not None:
            os.environ["SNU_ETL_TOKEN"] = self._old_etl_tok
        else:
            os.environ.pop("SNU_ETL_TOKEN", None)
        if self._old_conn_tok is not None:
            os.environ["SNU_CONNECTOR_TOKEN"] = self._old_conn_tok
        else:
            os.environ.pop("SNU_CONNECTOR_TOKEN", None)
        if self._old_data_dir is None:
            os.environ.pop("SNU_DATA_DIR", None)
        else:
            os.environ["SNU_DATA_DIR"] = self._old_data_dir
        self._tmp.cleanup()

    def _start_test_server(self, **kwargs) -> tuple[str, object]:
        # the server's access log goes to stderr; keep it out of the test output
        quiet = mock.patch.object(sys, "stderr", io.StringIO())
        quiet.start()
        self.addCleanup(quiet.stop)
        srv = mcp_server.create_http_connector_server(host="127.0.0.1", port=0, **kwargs)
        self._servers.append(srv)
        port = int(srv.server_address[1])
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"
        for _ in range(30):
            try:
                urllib.request.urlopen(f"{base}/health", timeout=1)
                break
            except Exception:
                time.sleep(0.05)
        return base, srv

    def test_r3_h01_python310_ast_feature_version_compatibility(self) -> None:
        """Round 3 H-01 & Round 4 Nitpick: Parse all files with explicit `feature_version=(3, 10)`."""
        py_files = [*REPO_ROOT.rglob("*.py"), REPO_ROOT / "scripts" / "snu"]
        for fp in py_files:
            if ".git" in fp.parts:
                continue
            src = fp.read_text(encoding="utf-8")
            ast.parse(src, filename=str(fp), feature_version=(3, 10))

    def test_c1_secret_files_cannot_be_signed_or_read_remotely(self) -> None:
        """C1: auth.json / connector_secret.json must NEVER be signed or read via remote pdf tools."""
        auth_p = paths.auth_file()
        paths.write_private_json(auth_p, {"jwt": "secret.jwt.value"})
        sec_p = paths.connector_secret_file()
        paths.write_private_json(sec_p, {"bearer_token": "topsecret", "file_secret": "hmacsecret"})

        self.assertFalse(paths.is_safe_media_file(auth_p))
        self.assertFalse(paths.is_safe_media_file(sec_p))
        self.assertIsNone(mcp_server.sign_media_file(auth_p, "hmacsecret", int(time.time()) + 3600))

        for target in (str(auth_p), "/etc/passwd"):
            resp = mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "library_pdf_toc", "arguments": {"target": target}},
                },
                is_http=True,
                base_url="https://snu.example.com",
                file_secret="hmacsecret",
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"])
            self.assertNotIn("pdf_download_url", resp["result"]["content"][0]["text"])

    def test_h02_windows_unc_drive_and_device_paths_blocked_before_filesystem(self) -> None:
        """Round 2 H-02: Remote inputs must reject UNC/SMB/drive/DOS-device strings BEFORE Path.exists()."""
        with mock.patch.object(Path, "exists", side_effect=AssertionError("Filesystem touched!")):
            for dangerous in (
                r"\\attacker.example\share\evil.pdf",
                r"\\?\C:\Windows\win.ini",
                r"C:\Users\student\secret.pdf",
                "file.pdf:Zone.Identifier",
                "CON.pdf",
                "NUL.pdf",
                "COM1.pdf",
                "../auth.json",
                "~/secret.pdf",
            ):
                with self.assertRaises(security.SecurityPolicyError):
                    security.resolve_pdf_input_target(dangerous, allow_arbitrary_local=False)

            self.assertIsNone(
                mcp_server.verify_media_signature(
                    r"\\attacker\share\a.pdf",
                    str(int(time.time()) + 300),
                    "a" * 28,
                    "secret",
                )
            )
            self.assertIsNone(
                mcp_server.verify_media_signature(
                    "downloads/CON.pdf",
                    str(int(time.time()) + 300),
                    "a" * 28,
                    "secret",
                )
            )

    def test_h01_dns_pinned_connection_prevents_rebinding_toctou(self) -> None:
        """Round 2 H-01: _PinnedHTTPConnection must connect TCP directly to the validated IP."""
        with (
            mock.patch.object(
                security, "resolve_and_validate_public_host", return_value=["93.184.216.34"]
            ) as m_res,
            mock.patch.object(socket, "create_connection") as m_conn,
        ):
            m_conn.return_value = mock.MagicMock()
            conn = security._PinnedHTTPConnection("rebind.example.com", 80, timeout=5)
            conn.connect()
            m_res.assert_called_once_with("rebind.example.com", 80)
            m_conn.assert_called_once_with(("93.184.216.34", 80), 5, None)

        for bad_url in (
            "http://127.0.0.1:8765/health",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "https://user:pass@lib.snu.ac.kr/",
            "https://lib.snu.ac.kr:8443/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(security.SecurityPolicyError):
                security.validate_external_url(bad_url)

    def test_m02_symlink_and_repo_interior_data_dir_blocked_and_reentrant_lock(self) -> None:
        """Round 2 M-02 & L-02: Reject repo-interior SNU_DATA_DIR, symlink media escapes, and re-entrant lock."""
        old = os.environ["SNU_DATA_DIR"]
        try:
            os.environ["SNU_DATA_DIR"] = str(REPO_ROOT / ".inside_repo_data")
            with self.assertRaises(PermissionError):
                paths.get_data_dir()
        finally:
            os.environ["SNU_DATA_DIR"] = old

        outside_pdf = Path(self._tmp.name).parent / f"outside_{os.getpid()}.pdf"
        outside_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
        try:
            sym_pdf = paths.downloads_dir() / "linked.pdf"
            try:
                sym_pdf.symlink_to(outside_pdf)
            except OSError:
                sym_pdf = None  # type: ignore[assignment]
            if sym_pdf is not None:
                self.assertFalse(paths.is_safe_media_file(sym_pdf))
        finally:
            outside_pdf.unlink(missing_ok=True)

        entered_inner = False
        with paths.browser_operation_lock():
            with paths.browser_operation_lock():
                entered_inner = True
        self.assertTrue(entered_inner)

    def test_c2_and_h12_schema_validation(self) -> None:
        """C2 & H12: Reject `out_path` on remote download and reject string `'false'` for boolean."""
        dl_spec = registry.TOOL_MAP["library_download"]
        self.assertNotIn("out_path", dl_spec.schema["properties"])
        r_out = mcp_server.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "library_download",
                    "arguments": {"target": "82SNU_INST123", "out_path": "~/.bashrc"},
                },
            },
            is_http=True,
        )
        assert r_out is not None
        self.assertEqual(r_out["error"]["code"], -32602)

        r_bool = mcp_server.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "library_hold",
                    "arguments": {"record_id": "82SNU_INST123", "submit": "false"},
                },
            }
        )
        assert r_bool is not None
        self.assertEqual(r_bool["error"]["code"], -32602)

    def test_r3_and_r4_m03_renewal_cancel_cli_exit_codes_and_mcp_iserror(self) -> None:
        """Round 2 M-06, Round 3 M-01/M-02, Round 4 M-03/L-04/L-06: Strict mutation confirmation & CLI/MCP errors."""
        fake_doc_b = {
            "pnx": {
                "control": {"recordid": ["82SNU_INST_B"]},
                "display": {"title": ["Wrong Book B"]},
            },
            "delivery": {},
        }
        with mock.patch.object(
            auth,
            "guest_primo_call",
            side_effect=[fake_doc_b, {"docs": [fake_doc_b]}],
        ):
            self.assertIsNone(library.fetch_record_by_id("82SNU_INST_A", strict=True))

        # R4-L04: Accidental suffix match (`"123"` vs `"82SNU_INST999123"`) MUST NOT match,
        # while `"511000"` vs `"82SNU_INST511000"` DOES match!
        self.assertFalse(
            library._hold_matches_record(
                {"mmsid": "123", "title": "Book"},
                {"record_id": "82SNU_INST999123", "title": "Book"},
            )
        )
        self.assertTrue(
            library._hold_matches_record(
                {"mmsid": "511000", "title": "Book"},
                {"record_id": "82SNU_INST511000", "title": "Book"},
            )
        )

        # M-02: Account query error MUST raise instead of returning 0 loans/requests
        with mock.patch.object(
            auth,
            "authed_primo_call",
            return_value={"status": "error", "message": "unavailable"},
        ):
            with self.assertRaises(RuntimeError):
                library.library_renew(renew_all=True)
            with self.assertRaises(RuntimeError):
                library.library_requests()

        # R4-M03: `{"loanid": "1", "error": "denied"}` MUST fail (`ok: False`)
        with (
            mock.patch.object(library, "fetch_loans", return_value=[{"loan_id": "1"}]),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={"status": "ok", "data": {"loans": {"loan": [{"loanid": "1", "error": "denied"}]}}},
            ),
        ):
            r_denied = library.library_renew(renew_all=True)
            self.assertFalse(r_denied["ok"])
            self.assertEqual(r_denied["status"], "failed")
            with contextlib.redirect_stdout(io.StringIO()) as renew_out:
                self.assertEqual(cli.main(["library", "renew", "--all", "--json"]), 1)
            self.assertFalse(json.loads(renew_out.getvalue())["ok"])
            mcp_rn = mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "library_renew", "arguments": {"renew_all": True}},
                }
            )
            assert mcp_rn is not None
            self.assertTrue(mcp_rn["result"]["isError"])

        # R4-M03: Ambiguous `{"loanid": "1"}` without affirmative renewal status -> `pending_verification` (`ok: False`)
        with (
            mock.patch.object(library, "fetch_loans", return_value=[{"loan_id": "1"}]),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={"status": "ok", "data": {"loans": {"loan": [{"loanid": "1"}]}}},
            ),
        ):
            r_amb = library.library_renew(renew_all=True)
            self.assertFalse(r_amb["ok"])
            self.assertEqual(r_amb["status"], "pending_verification")

        # Partial & Full renewal success
        with (
            mock.patch.object(
                library, "fetch_loans", return_value=[{"loan_id": "L1"}, {"loan_id": "L2"}]
            ),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={
                    "status": "ok",
                    "data": {
                        "loans": {
                            "loan": [
                                {"loanid": "L1", "renewed": "Y"},
                                {"loanid": "L2", "renewed": "N"},
                            ]
                        }
                    },
                },
            ),
        ):
            r_partial = library.library_renew(renew_all=True)
            self.assertTrue(r_partial["ok"])
            self.assertEqual(r_partial["status"], "partial")
            self.assertEqual(r_partial["renewed_count"], 1)
            self.assertEqual(r_partial["failed_count"], 1)

        # R4-M03: Cancel returning bare `{"data": {}}` without explicit ok/0000 MUST NOT confirm!
        with mock.patch.object(auth, "authed_primo_call", return_value={"data": {}}):
            cx_bare = library.library_requests(cancel_id="REQ99")
            self.assertFalse(cx_bare["ok"])
            with contextlib.redirect_stdout(io.StringIO()) as cancel_out:
                self.assertEqual(cli.main(["library", "requests", "--cancel", "REQ99", "--json"]), 1)
            self.assertFalse(json.loads(cancel_out.getvalue())["ok"])
            mcp_cx = mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "library_requests", "arguments": {"cancel_id": "REQ99"}},
                }
            )
            assert mcp_cx is not None
            self.assertTrue(mcp_cx["result"]["isError"])

    def test_r3_m03_and_r4_l01_filenames_with_dots_punctuation_and_cjk_verify_remotely(self) -> None:
        """Round 3 M-03 & Round 4 L-01: Titles with `...`, commas, middle dots, or CJK must sign & verify."""
        secret = "round4hmacsecret"
        exp = int(time.time()) + 600
        for raw_title in ("연구", "서울, 도시", "서울...도시", "과학·기술", "A & B [개정판]", "日本語"):
            stem = library.sanitize_filename(raw_title, fallback="snu_12345678")
            self.assertNotIn("..", stem)
            pdf_fp = paths.downloads_dir() / f"{stem}_12345678.pdf"
            pdf_fp.write_bytes(b"%PDF-1.4\n%%EOF\n")

            signed = mcp_server.sign_media_file(pdf_fp, secret, exp)
            self.assertIsNotNone(signed, msg=f"Failed to sign {raw_title} -> {pdf_fp.name}")
            rel, sig = signed  # type: ignore[misc]
            verified = mcp_server.verify_media_signature(rel, str(exp), sig, secret)
            self.assertEqual(verified, pdf_fp.resolve(), msg=f"Failed to verify {raw_title}")
            self.assertEqual(
                security.resolve_pdf_input_target(pdf_fp.name, allow_arbitrary_local=False),
                pdf_fp.resolve(),
            )

    def test_r4_m01_m02_l02_browser_fail_closed_policy_refresh_wait_and_cookies(self) -> None:
        """Round 4 M-01, M-02, L-02: Fail-closed Fetch.enable, browser.wait in refresh_user_jwt, RFC 6265 cookies."""
        # R4-M01: If `Fetch.enable` fails during `load_state()`, `_ws` MUST close and `open_url()` MUST NOT navigate!
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"name": "sid", "value": "1", "domain": ".snu.ac.kr"}]},
        )
        adapter = browser_mod.LocalCDPBrowserAdapter(headless=True, keep_alive=False)
        fake_ws = mock.MagicMock()

        def _fake_cdp_raw(method: str, params=None, timeout=25.0):
            if method == "Fetch.enable":
                raise RuntimeError("Fetch domain unsupported")
            return {}

        with (
            mock.patch.object(adapter, "_resolve_page_ws_url", return_value="ws://127.0.0.1:9222/devtools/page/1"),
            mock.patch.object(browser_mod, "_LocalWebSocket", return_value=fake_ws),
            mock.patch.object(adapter, "_cdp_call_raw", side_effect=_fake_cdp_raw) as m_raw,
        ):
            with self.assertRaises(security.SecurityPolicyError):
                adapter.load_state(paths.browser_state_file())
            self.assertIsNone(adapter._ws)
            self.assertFalse(adapter._network_policy_applied)
            with self.assertRaises(security.SecurityPolicyError):
                adapter.open_url("https://lib.snu.ac.kr/")
            called_methods = [c.args[0] for c in m_raw.call_args_list]
            self.assertNotIn("Page.navigate", called_methods)

        # R4-M02: `refresh_user_jwt()` MUST call `browser.wait(...)` (not blocking `time.sleep`)
        fake_browser = mock.MagicMock()
        url_seq = [
            "https://lib.snu.ac.kr/login/",
            "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account?vid=82SNU",
        ]
        fake_browser.get_url.side_effect = lambda: url_seq.pop(0) if len(url_seq) > 1 else url_seq[0]
        fake_payload = base64.urlsafe_b64encode(
            json.dumps({"user": "2026-10000", "userName": "테스트학생", "exp": int(time.time()) + 3600}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        fake_jwt = f"eyJhbGciOiJIUzI1NiJ9.{fake_payload}.sig"
        fake_browser.eval_js.return_value = fake_jwt
        fake_browser.save_state.side_effect = lambda p: (
            paths.write_private_json(p, {"cookies": [{"name": "sid", "value": "ok", "domain": ".snu.ac.kr"}]}) or True
        )

        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=fake_browser),
            mock.patch.object(auth, "verify_candidate_user_jwt", return_value={"userName": "테스트학생"}),
        ):
            tok = auth.refresh_user_jwt()
            self.assertEqual(tok, fake_jwt)
            fake_browser.wait.assert_called_with(2.5)

        # M-04: Recycled PID 42 in local_browser.json with dead port must NEVER be killed on close()
        paths.write_private_json(
            paths.local_browser_session_file(),
            {"pid": 42, "port": 1, "headless": True, "updated_at": int(time.time())},
        )
        with (
            mock.patch.object(browser_mod.LocalCDPBrowserAdapter, "_cdp_alive", return_value=False),
            mock.patch.object(browser_mod, "_is_our_browser_process", return_value=False),
            mock.patch.object(browser_mod, "find_local_browser_executable", return_value=None),
            mock.patch.object(os, "kill") as m_kill,
        ):
            ad_stale = browser_mod.LocalCDPBrowserAdapter(headless=True, keep_alive=False)
            try:
                with self.assertRaises(RuntimeError):
                    ad_stale._ensure_started()
            finally:
                ad_stale.close()
            m_kill.assert_not_called()

        # M-06 & R4-L02: Host-only cookie isolated to exact host, while HTTP `Set-Cookie: Domain=example.org` works
        paths.write_private_json(
            paths.browser_state_file(),
            {
                "cookies": [
                    {"name": "hostonly", "value": "fixture", "domain": "example.org", "path": "/", "secure": True},
                    {"name": "wildcard", "value": "snuval", "domain": ".snu.ac.kr", "path": "/", "secure": True},
                ]
            },
        )
        opener = library._build_cookie_opener()
        cookie_proc = next(h for h in opener.handlers if isinstance(h, urllib.request.HTTPCookieProcessor))

        req_exact = urllib.request.Request("https://example.org/paper.pdf")
        cookie_proc.http_request(req_exact)
        self.assertIn("hostonly=fixture", req_exact.get_header("Cookie") or "")

        req_sub = urllib.request.Request("https://sub.example.org/paper.pdf")
        cookie_proc.http_request(req_sub)
        self.assertIsNone(req_sub.get_header("Cookie"))

        # Simulate live HTTP response `Set-Cookie: domtok=ok; Domain=publisher.org; Path=/; Secure` (no leading dot)
        class _FakeHeaders:
            def get_all(self, name, default=None):
                if name.lower() == "set-cookie":
                    return ["domtok=ok; Domain=publisher.org; Path=/; Secure"]
                return default or []

        class _FakeResp:
            def info(self):
                return _FakeHeaders()

        req_pub = urllib.request.Request("https://publisher.org/login")
        cookie_proc.cookiejar.extract_cookies(_FakeResp(), req_pub)  # type: ignore[arg-type]
        req_pub2 = urllib.request.Request("https://www.publisher.org/pdf")
        cookie_proc.http_request(req_pub2)
        self.assertIn("domtok=ok", req_pub2.get_header("Cookie") or "")

    def test_r4_m04_poppler_per_page_dimension_scaling(self) -> None:
        """Round 4 M-04: Poppler helper must inspect each requested page (`-f p -l p`) and bound oversized page 5."""
        fake_pdf = Path(self._tmp.name) / "mixed.pdf"
        fake_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")

        def _fake_run(cmd, **kwargs):
            res = mock.MagicMock()
            res.returncode = 0
            # Page 1 is normal A4 (595 x 842 pts); Page 5 is huge poster (14400 x 14400 pts)
            if "-f" in cmd:
                pno = cmd[cmd.index("-f") + 1]
                if pno == "1":
                    res.stdout = "Page    1 size: 595 x 842 pts (A4)\n"
                else:
                    res.stdout = "Page    5 size: 14400 x 14400 pts\n"
            return res

        with (
            mock.patch("shutil.which", return_value="/usr/bin/pdfinfo"),
            mock.patch("subprocess.run", side_effect=_fake_run),
        ):
            args_p1 = pdf_mod._poppler_page_render_args(fake_pdf, 1, 150)
            self.assertEqual(args_p1, ["-r", "150"])
            args_p5 = pdf_mod._poppler_page_render_args(fake_pdf, 5, 150)
            self.assertIn("-scale-to", args_p5)
            self.assertLess(int(args_p5[args_p5.index("-r") + 1]), 50)

    def test_m08_and_l02_jsonrpc_strict_ids_stdio_2025_06_18_batch_and_cp949(self) -> None:
        """Round 2 M-08 & Round 3 L-02: Strict IDs, 2025-06-18 stdio batch rejection, and CP949 safety."""
        self.assertIsNone(mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "ping"}))
        self.assertIsNone(mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 5, "result": {}}))
        r_bool_id = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": True, "method": "ping"})
        assert r_bool_id is not None
        self.assertEqual(r_bool_id["error"]["code"], -32600)
        r_null_id = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": None, "method": "ping"})
        assert r_null_id is not None
        self.assertEqual(r_null_id["error"]["code"], -32600)

        env = dict(os.environ, LC_ALL="C", PYTHONIOENCODING="cp949", SNU_DATA_DIR=self._tmp.name)
        proc = subprocess.Popen(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "snu"), "mcp", "--access-mode", "public"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        payload = (
            b"not valid json\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"},
                }
            ).encode("utf-8")
            + b"\n"
            + json.dumps([{"jsonrpc": "2.0", "id": 2, "method": "ping"}]).encode("utf-8")
            + b"\n"
            + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode("utf-8")
            + b"\n"
        )
        out_b, err_b = proc.communicate(payload, timeout=10)
        self.assertEqual(proc.returncode, 0, msg=err_b.decode("utf-8", "replace"))
        lines = [json.loads(line.decode("utf-8")) for line in out_b.strip().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(lines[2]["error"]["code"], -32600)
        self.assertEqual(len(lines[3]["result"]["tools"]), 38)

    def test_http_connector_all_guards_version_headers_live_rotation_and_openai_files(self) -> None:
        """Full HTTP suite (restored R4-L06): Host/Origin, `?token=` 401, GET 405, batch 400, 202, rotation -> file 403."""
        with self.assertRaises(RuntimeError):
            mcp_server.create_http_connector_server(host="0.0.0.0", port=0, require_auth=False)

        sample_pdf = paths.downloads_dir() / "논문_샘플.pdf"
        sample_pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n")
        sample_png = paths.views_dir() / "p0001.png"
        sample_png.write_bytes(b"\x89PNG\r\n\x1a\nfake")

        sec1 = mcp_server.get_or_create_connector_secrets()
        tok1 = sec1["bearer_token"]
        fsec1 = sec1["file_secret"]

        base, _ = self._start_test_server(require_auth=True, access_mode="personal-read")

        for hdrs, expected_code in (
            ({"Host": "evil.attacker.com"}, 421),
            ({"Origin": "https://evil.example"}, 403),
        ):
            req = urllib.request.Request(f"{base}/health", headers=hdrs)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, expected_code)

        # Query token `?token=` rejected (401)
        req_qtok = urllib.request.Request(f"{base}/mcp?token={tok1}", data=b"{}", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx_q:
            urllib.request.urlopen(req_qtok, timeout=5)
        self.assertEqual(ctx_q.exception.code, 401)

        # GET /mcp -> 405
        with self.assertRaises(urllib.error.HTTPError) as ctx_get:
            urllib.request.urlopen(f"{base}/mcp", timeout=5)
        self.assertEqual(ctx_get.exception.code, 405)

        # Unsupported MCP-Protocol-Version -> 400
        req_bad_ver = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {tok1}",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": "1999-01-01",
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_ver:
            urllib.request.urlopen(req_bad_ver, timeout=5)
        self.assertEqual(ctx_ver.exception.code, 400)

        # 2025-06-18 HTTP batch array -> 400
        req_batch = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {tok1}",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": "2025-06-18",
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_batch:
            urllib.request.urlopen(req_batch, timeout=5)
        self.assertEqual(ctx_batch.exception.code, 400)

        # Notification & client response -> 202 Accepted
        for msg_202 in (
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 99, "result": {}},
        ):
            req_202 = urllib.request.Request(
                f"{base}/mcp",
                data=json.dumps(msg_202).encode("utf-8"),
                headers={"Authorization": f"Bearer {tok1}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_202, timeout=5) as r_202:
                self.assertEqual(r_202.status, 202)

        sanitized = mcp_server.sanitize_remote_result(
            {"ok": True, "pdf_path": str(sample_pdf), "images": [str(sample_png)]},
            base_url=base,
            file_secret=fsec1,
            include_openai_files=True,
        )
        self.assertEqual(len(sanitized["openaiFileResponse"]), 1)
        self.assertTrue(sanitized["openaiFileResponse"][0].endswith(".pdf"))

        with urllib.request.urlopen(sanitized["pdf_download_url"], timeout=5) as r_file:
            cd = r_file.headers.get("Content-Disposition") or ""
            self.assertIn("filename*=", cd)
            self.assertTrue(r_file.read().startswith(b"%PDF-"))

        # Live token rotation invalidates BOTH old Bearer token (401) AND old signed file URL (403)
        time.sleep(0.02)
        sec2 = mcp_server.get_or_create_connector_secrets(rotate=True)
        tok2 = sec2["bearer_token"]

        req_old_tok = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok1}", "Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_rot:
            urllib.request.urlopen(req_old_tok, timeout=5)
        self.assertEqual(ctx_rot.exception.code, 401)

        with self.assertRaises(urllib.error.HTTPError) as ctx_old_f:
            urllib.request.urlopen(sanitized["pdf_download_url"], timeout=5)
        self.assertEqual(ctx_old_f.exception.code, 403)

        req_new_tok = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok2}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_new_tok, timeout=5) as r_ok:
            self.assertEqual(r_ok.status, 200)

    def test_m11_and_l04_websocket_framing_ping_fragmentation_and_masked_server_rejection(self) -> None:
        """RFC 6455 handshake, Ping->masked Pong, fragmented frames, and masked server frame rejection."""
        def _run_ws_scenario(send_masked_server_frame: bool) -> str:
            ready = threading.Event()
            port_holder: list[int] = []
            received_pong: list[bytes] = []

            def _fake_ws_server() -> None:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(1)
                    port_holder.append(srv.getsockname()[1])
                    ready.set()
                    conn, _ = srv.accept()
                    with conn:
                        req = conn.recv(4096).decode("latin-1")
                        key = ""
                        for line in req.split("\r\n"):
                            if line.lower().startswith("sec-websocket-key:"):
                                key = line.split(":", 1)[1].strip()
                        accept = base64.b64encode(
                            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                        ).decode()
                        conn.sendall(
                            (
                                "HTTP/1.1 101 Switching Protocols\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                            ).encode("ascii")
                        )
                        if send_masked_server_frame:
                            conn.sendall(b"\x81\x82\x00\x00\x00\x00hi")
                            return
                        conn.sendall(b"\x89\x02hi")
                        pong_hdr = conn.recv(8)
                        if len(pong_hdr) == 8:
                            mask = pong_hdr[2:6]
                            received_pong.append(bytes(pong_hdr[6 + i] ^ mask[i] for i in range(2)))
                        conn.sendall(b"\x01\x04" + b'{"id')
                        conn.sendall(b"\x80\x04" + b'":1}')

            th = threading.Thread(target=_fake_ws_server, daemon=True)
            th.start()
            ready.wait(timeout=3)

            ws = browser_mod._LocalWebSocket(f"ws://127.0.0.1:{port_holder[0]}/devtools/page/1", timeout=3.0)
            try:
                msg = ws.recv_text(deadline=time.monotonic() + 3.0)
                self.assertEqual(received_pong, [b"hi"])
                return msg
            finally:
                ws.close()

        self.assertEqual(_run_ws_scenario(False), '{"id":1}')
        with self.assertRaises(RuntimeError):
            _run_ws_scenario(True)

    def test_r3_m07_and_l06_installer_preserves_symlinks_custom_fields_and_existing_bak(self) -> None:
        """Installer must preserve foreign symlinks, other MCP servers, customized `snu` entries, and `.bak`."""
        other_dir = Path(self._tmp.name) / "other_skill"
        other_dir.mkdir()
        dest_link = Path(self._tmp.name) / "skills" / "snu"
        dest_link.parent.mkdir(parents=True)
        try:
            dest_link.symlink_to(other_dir, target_is_directory=True)
            can_symlink = True
        except OSError:
            can_symlink = False
        if can_symlink:
            msg_link, _ = installer._link_or_copy_skill(dest_link, copy_mode=False, force=False)
            self.assertIn("skipped", msg_link)
            self.assertEqual(dest_link.resolve(), other_dir.resolve())

        cfg = Path(self._tmp.name) / "mcp.json"
        custom_entry = {
            "command": "/custom/venv/bin/python",
            "args": ["-B", str(installer.LAUNCHER), "mcp"],
            "disabled": True,
        }
        cfg.write_text(
            json.dumps({"mcpServers": {"other": {"command": "node"}, "snu": custom_entry}}),
            encoding="utf-8",
        )
        orig_bak = cfg.with_suffix(".json.bak")
        orig_bak.write_text("original-backup-keep-me", encoding="utf-8")

        res_skip = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=False)
        self.assertIn("skipped", res_skip)
        parsed = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed["mcpServers"]["snu"]["command"], "/custom/venv/bin/python")
        self.assertEqual(parsed["mcpServers"]["other"]["command"], "node")

        res_force = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=True)
        self.assertIn("registered", res_force)
        self.assertEqual(orig_bak.read_text(encoding="utf-8"), "original-backup-keep-me")
        parsed2 = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed2["mcpServers"]["other"]["command"], "node")

        res_noop = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=False)
        self.assertIn("already up-to-date", res_noop)

    def test_library_parsing_dos_guards_and_overnight_hours(self) -> None:
        """DoS page range, multi-author $$Q, DDMMYYYY starting with 20, and overnight day transitions."""
        t0 = time.monotonic()
        pages = library.parse_page_spec("1-999999999", None)
        self.assertEqual(pages, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertLess(time.monotonic() - t0, 0.05)

        authors = library.clean_pnx_text(["Kim, Cheolsu$$Q김철수", "Lee, Younghee$$Q이영희"])
        self.assertEqual(authors, "Kim, Cheolsu ; Lee, Younghee")

        fmt_date, _ = library.parse_due_days("20012026")
        self.assertEqual(fmt_date, "2026-01-20")

        self.assertEqual(library._check_room_open_status("07:00", "02:00", 130), "운영 중")
        self.assertEqual(
            library._check_room_open_status(
                "07:00", "02:00", 130, prev_open_t="09:00", prev_close_t="21:00"
            ),
            "운영 전",  # yesterday ended at 21:00 and today opens at 07:00
        )

    def test_r5_m01_m02_m03_l03_renewal_cropbox_and_auto_webhook(self) -> None:
        """Round 5 M-01, M-02, M-03, L-03: Renewal false/unsuccessful/L2 mismatch, Poppler -cropbox, auto-webhook 0/false."""
        import shutil
        import struct

        # R5-M01 & R6-L01: Negative phrases (`unsuccessful`, `was not successful`, `could not be renewed`, `되지 않았`) MUST fail!
        for bad_item in (
            {"loanid": "L1", "renewed": False, "message": "Renewal unsuccessful"},
            {"loanid": "L1", "message": "Renewal was not successful"},
            {"loanid": "L1", "message": "The loan could not be renewed"},
            {"loanid": "L1", "message": "갱신할 수 없습니다"},
            {"loanid": "L1", "message": "반납 기한 연장 완료가 되지 않았습니다."},
            {"loanid": "L1", "renewed": 0},
        ):
            with (
                mock.patch.object(library, "fetch_loans", return_value=[{"loan_id": "L1"}]),
                mock.patch.object(
                    auth,
                    "authed_primo_call",
                    return_value={"status": "ok", "data": {"loans": {"loan": [bad_item]}}},
                ),
            ):
                res = library.library_renew(renew_all=True)
                self.assertFalse(res["ok"], msg=f"Should fail for {bad_item}")
                self.assertEqual(res["status"], "failed")

        # R5-M01: Single-loan renewal requesting L1 when server returns L2 -> pending_verification (`ok: False`)
        with (
            mock.patch.object(
                library, "fetch_loans", return_value=[{"loan_id": "L1"}, {"loan_id": "L2"}]
            ),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={
                    "status": "ok",
                    "data": {"loans": {"loan": [{"loanid": "L2", "renewed": "Y"}]}},
                },
            ),
        ):
            res_mismatch = library.library_renew(renew_all=False, target="L1")
            self.assertFalse(res_mismatch["ok"])
            self.assertEqual(res_mismatch["status"], "pending_verification")

        # R6-L02: Single-loan renewal receiving multiple ID-less items -> pending_verification (`ok: False`)
        with (
            mock.patch.object(
                library, "fetch_loans", return_value=[{"loan_id": "L1"}, {"loan_id": "L2"}]
            ),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={
                    "status": "ok",
                    "data": {"loans": {"loan": [{"renewed": "Y"}, {"renewed": "Y"}]}},
                },
            ),
        ):
            res_idless_multi = library.library_renew(renew_all=False, target="L1")
            self.assertFalse(res_idless_multi["ok"])
            self.assertEqual(res_idless_multi["status"], "pending_verification")

        # R5-M01: Cancel returning `{"status": "ok", "errorMessage": "denied"}` MUST fail
        with mock.patch.object(
            auth,
            "authed_primo_call",
            return_value={"status": "ok", "errorMessage": "denied"},
        ):
            cx_err = library.library_requests(cancel_id="REQ1")
            self.assertFalse(cx_err["ok"])
            self.assertEqual(cx_err["status"], "failed")

        # R5-L03: `_assert_on_expected_record_page` must reject prefix docid mismatch (`82SNU_INST12345` vs `82SNU_INST123`)
        b_mock = mock.MagicMock()
        b_mock.get_url.return_value = (
            "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/fulldisplay?docid=82SNU_INST12345&vid=82SNU"
        )
        with self.assertRaises(RuntimeError):
            library._assert_on_expected_record_page(b_mock, "82SNU_INST123")

        # R5-M03: `SNU_DISCORD_AUTO_WEBHOOK` set to `0` or `false` must remain OFF, and remote calls never auto-send
        old_wh = os.environ.get("SNU_DISCORD_WEBHOOK_URL")
        old_auto = os.environ.get("SNU_DISCORD_AUTO_WEBHOOK")
        try:
            os.environ["SNU_DISCORD_WEBHOOK_URL"] = "https://discord.com/api/webhooks/12345/token"
            for falsy in ("", "0", "false", "FALSE", "no", "off"):
                os.environ["SNU_DISCORD_AUTO_WEBHOOK"] = falsy
                self.assertFalse(delivery_mod.is_auto_webhook_enabled())
                self.assertFalse(library._should_deliver_discord("", allow_auto_webhook=True))
            os.environ["SNU_DISCORD_AUTO_WEBHOOK"] = "1"
            self.assertTrue(delivery_mod.is_auto_webhook_enabled())
            self.assertTrue(library._should_deliver_discord("", allow_auto_webhook=True))
            # Remote MCP/OpenAPI (`allow_auto_webhook=False`) must STILL not auto-deliver!
            self.assertFalse(library._should_deliver_discord("", allow_auto_webhook=False))
        finally:
            if old_wh is None:
                os.environ.pop("SNU_DISCORD_WEBHOOK_URL", None)
            else:
                os.environ["SNU_DISCORD_WEBHOOK_URL"] = old_wh
            if old_auto is None:
                os.environ.pop("SNU_DISCORD_AUTO_WEBHOOK", None)
            else:
                os.environ["SNU_DISCORD_AUTO_WEBHOOK"] = old_auto

        # R5-M02: Real Poppler render of PDF with MediaBox 720x540 and CropBox 360x270 at 72 DPI -> 360x270 px
        if shutil.which("pdftoppm") and shutil.which("pdfinfo"):
            crop_pdf = Path(self._tmp.name) / "cropbox_test.pdf"
            crop_pdf.write_bytes(
                b"%PDF-1.4\n"
                b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
                b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
                b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 720 540] /CropBox [0 0 360 270] >> endobj\n"
                b"xref\n0 4\n"
                b"0000000000 65535 f \n"
                b"0000000009 00000 n \n"
                b"0000000058 00000 n \n"
                b"0000000115 00000 n \n"
                b"trailer << /Size 4 /Root 1 0 R >>\nstartxref\n212\n%%EOF\n"
            )
            out_dir = Path(self._tmp.name) / "crop_out"
            with mock.patch.object(pdf_mod, "_try_pypdfium2", return_value=None):
                imgs = pdf_mod.render_pdf_pages(crop_pdf, [1], out_dir, dpi=72)
            self.assertEqual(len(imgs), 1)
            png_bytes = imgs[0].read_bytes()
            w_px, h_px = struct.unpack("!II", png_bytes[16:24])
            self.assertEqual((w_px, h_px), (360, 270))

    def test_s2_access_modes_schema_parity_null_args_and_unknown_mode(self) -> None:
        """Stage 2 N-03, L-01, L-02: Exact MCP/OpenAPI tool name & schema parity, null rejection, unknown mode error."""
        with self.assertRaises(ValueError):
            mcp_server._resolve_effective_access_mode("typo-mode")

        for mode, expected_n in (("public", 38), ("personal-read", 108), ("full", 156)):
            mcp_tools = mcp_server.build_mcp_tool_list(access_mode=mode)
            oa_spec = mcp_server.build_openapi_spec("https://snu.example.com", access_mode=mode)
            mcp_names = [t["name"] for t in mcp_tools]
            oa_names = [p.removeprefix("/api/tools/") for p in oa_spec["paths"].keys()]
            self.assertEqual(len(mcp_names), expected_n)
            self.assertEqual(mcp_names, oa_names)
            for t in mcp_tools:
                oa_op = oa_spec["paths"][f"/api/tools/{t['name']}"]["post"]
                if t["inputSchema"].get("properties"):
                    self.assertEqual(
                        oa_op["requestBody"]["content"]["application/json"]["schema"],
                        t["inputSchema"],
                    )

        # L-02: Explicit `None` (`null`) for integer/string/boolean must raise InputValidationError
        courses_schema = registry.TOOL_MAP["etl_courses"].schema
        with self.assertRaises(security.InputValidationError):
            security.validate_tool_arguments(courses_schema, {"limit": None})
        self.assertEqual(security.validate_tool_arguments(courses_schema, {})["limit"], 30)

    def test_s2_h01_and_m01_proxy_bypass_and_cross_origin_redirect_header_stripping(self) -> None:
        """Stage 2 H-01 & M-01: System HTTPS_PROXY must NEVER hijack TLS target; cross-origin strips Referer/CSRF."""
        old_hp = os.environ.get("HTTPS_PROXY")
        old_hp_low = os.environ.get("https_proxy")
        try:
            os.environ["HTTPS_PROXY"] = "https://proxy.attacker.example:8443"
            os.environ["https_proxy"] = "https://proxy.attacker.example:8443"
            opener = security.build_safe_opener()
            proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
            self.assertEqual(proxy_handlers, [])

            sni_hosts: list[str] = []

            def _fake_connect(conn_self) -> None:
                sni_hosts.append(conn_self.host)
                raise OSError("stop_after_host_check")

            with (
                mock.patch.object(
                    security, "resolve_and_validate_public_host", return_value=["147.46.10.10"]
                ),
                mock.patch.object(security._PinnedHTTPSConnection, "connect", _fake_connect),
            ):
                req = urllib.request.Request(
                    "https://myetl.snu.ac.kr/api/v1/users/self",
                    headers={"Authorization": "Bearer SECRET_CANVAS_TOKEN"},
                )
                with self.assertRaises(urllib.error.URLError):
                    opener.open(req, timeout=3)
            self.assertEqual(sni_hosts, ["myetl.snu.ac.kr"])
        finally:
            if old_hp is None:
                os.environ.pop("HTTPS_PROXY", None)
            else:
                os.environ["HTTPS_PROXY"] = old_hp
            if old_hp_low is None:
                os.environ.pop("https_proxy", None)
            else:
                os.environ["https_proxy"] = old_hp_low

        # M-01: Cross-origin redirect strips Authorization, Cookie, X-CSRF-TOKEN, Referer, Origin;
        # and HTTPS -> HTTP downgrade with Authorization raises SecurityPolicyError!
        rh = security.SafeRedirectHandler()
        with mock.patch.object(security, "validate_external_url", side_effect=lambda u: u):
            orig_req = urllib.request.Request(
                "https://myetl.snu.ac.kr/files/3/download",
                headers={
                    "Authorization": "Bearer TOK",
                    "Cookie": "sid=1",
                    "X-CSRF-TOKEN": "csrf123",
                    "Referer": "https://myetl.snu.ac.kr/files/3?verifier=FAKE",
                    "Origin": "https://myetl.snu.ac.kr",
                },
            )
            redir = rh.redirect_request(
                orig_req, None, 302, "Found", {}, "https://cdn.example.org/object.pdf"
            )
            assert redir is not None
            lower_hdrs = {k.lower() for k in (*redir.headers.keys(), *redir.unredirected_hdrs.keys())}
            for forbidden_h in ("authorization", "cookie", "x-csrf-token", "referer", "origin"):
                self.assertNotIn(forbidden_h, lower_hdrs)

            with self.assertRaises(security.SecurityPolicyError):
                rh.redirect_request(
                    orig_req, None, 302, "Found", {}, "http://myetl.snu.ac.kr/files/3/download"
                )

    def test_s2_h02_and_l03_verifier_redaction_in_text_nested_results_and_spaced_paths(self) -> None:
        """Stage 2 H-02 & L-03: Redact `?verifier=` in link innerText/nested JSON and redact macOS/Win spaced paths."""
        tricky_html = (
            '<p>자료: <a href="https://myetl.snu.ac.kr/files/3?verifier=SECRET_V">'
            "https://myetl.snu.ac.kr/files/3?verifier=SECRET_V</a></p>"
        )
        atts = etl._extract_embedded_canvas_files(tricky_html)
        self.assertEqual(len(atts), 1)
        self.assertNotIn("SECRET_V", atts[0]["filename"])
        self.assertNotIn("SECRET_V", etl.strip_html(tricky_html))

        nested_remote = mcp_server.sanitize_remote_result(
            {
                "ok": True,
                "input": "https://myetl.snu.ac.kr/files/3?verifier=SECRET_V",
                "data_dir": "/Users/Fake User/Library/Application Support/snu",
                "nested": {
                    "data_dir": "/Users/Fake User/Library/Application Support/snu",
                    "label": "링크 https://myetl.snu.ac.kr/files/3?verifier=SECRET_V 확인",
                },
            },
            base_url="https://connector.example.com",
            file_secret="sec",
        )
        dumped = json.dumps(nested_remote, ensure_ascii=False)
        self.assertNotIn("SECRET_V", dumped)
        self.assertNotIn("data_dir", dumped)

        # L-03: Spaces in macOS `Application Support` and Windows `Fake User` paths
        mac_err = security.sanitize_error_text(
            "Failed reading /Users/Fake User/Library/Application Support/snu/downloads/file.pdf"
        )
        self.assertNotIn("Fake User", mac_err)
        self.assertNotIn("Application Support", mac_err)
        win_err = security.sanitize_error_text(
            r"Permission denied: C:\Users\Fake User\AppData\Local\snu\auth.json"
        )
        self.assertNotIn("Fake User", win_err)
        self.assertNotIn("auth.json", win_err)

    def test_s2_h03_auth_save_never_clobbers_browser_state_before_verify(self) -> None:
        """Stage 2 H-03: Candidate temp cookies never replace `browser_state.json` if tab close or verification fails."""
        orig_cookies = {"cookies": [{"name": "_normandy_session", "value": "KEEP_ME", "domain": "myetl.snu.ac.kr"}]}
        paths.write_private_json(paths.browser_state_file(), orig_cookies)

        fake_login_browser = mock.MagicMock()
        fake_login_browser.get_url.return_value = "https://lib.snu.ac.kr/main"
        fake_login_browser.save_state.side_effect = lambda p: (
            paths.write_private_json(p, {"cookies": [{"name": "unverified", "value": "BAD", "domain": "lib.snu.ac.kr"}]})
            or True
        )
        fake_login_browser.close_role_tab_and_maybe_browser.side_effect = RuntimeError("browser closed abruptly")

        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=fake_login_browser),
            mock.patch.object(auth, "_verify_and_persist_browser_etl_session", return_value=None),
        ):
            with self.assertRaises(RuntimeError):
                auth.auth_save()
        self.assertEqual(paths.read_private_json(paths.browser_state_file()), orig_cookies)

    def test_s2_m02_verify_etl_token_enforces_exact_https_users_self(self) -> None:
        """Stage 2 M-02: `verify_etl_token` rejects HTTP downgrades or non-`/api/v1/users/self` final URLs."""
        import io

        class _FakeSelfResp:
            def __init__(self, final_url: str, body: str, ctype: str = "application/json") -> None:
                self._url = final_url
                self._buf = io.BytesIO(body.encode("utf-8"))
                self.headers = {"Content-Type": ctype}

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        for bad_final_url in (
            "http://myetl.snu.ac.kr/api/v1/users/self",
            "https://myetl.snu.ac.kr/other/endpoint",
            "https://myetl.snu.ac.kr:8443/api/v1/users/self",
            "https://etl.snu.ac.kr/api/v1/users/self",
        ):
            with mock.patch.object(
                auth._SAFE_OPENER,
                "open",
                return_value=_FakeSelfResp(bad_final_url, '{"id": 2, "name": "x"}'),
            ):
                self.assertIsNone(auth.verify_etl_token("cand_tok"))

        with mock.patch.object(
            auth._SAFE_OPENER,
            "open",
            return_value=_FakeSelfResp("https://myetl.snu.ac.kr/api/v1/users/self", 'while(1);{"id": 7, "name": "김서울"}'),
        ):
            prof = auth.verify_etl_token("good_tok")
            self.assertIsNotNone(prof)
            self.assertEqual((prof or {})["name"], "김서울")

    def test_s2_m07_auth_status_succeeds_with_etl_token_without_chrome(self) -> None:
        """Stage 2 M-07: `auth_status()` with `SNU_ETL_TOKEN` succeeds even when Primo raises `RuntimeError`."""
        os.environ["SNU_ETL_TOKEN"] = "good_tok"
        with (
            mock.patch.object(auth, "authed_primo_call", side_effect=RuntimeError("no Chrome installed")),
            mock.patch.object(auth, "verify_etl_token", return_value={"id": 7, "name": "김서울"}),
        ):
            st = auth.auth_status()
            self.assertTrue(st["ok"])
            self.assertTrue(st["authenticated"])
            self.assertFalse(st["primo_authenticated"])
            self.assertTrue(st["etl_authenticated"])
            self.assertEqual(st["user_name"], "김서울")

    def test_s2_m03_m04_error_responses_not_confused_with_empty_lists(self) -> None:
        """Stage 2 M-03 & M-04: Canvas error dicts/empty bodies and AuthRequiredError inside module items MUST raise."""
        with self.assertRaises(ValueError):
            auth.parse_canvas_json("")

        with mock.patch.object(etl, "_myetl_request_raw", return_value=({"errors": [{"message": "bad"}]}, None)):
            with self.assertRaises(RuntimeError):
                etl.etl_courses()

        # M-04: `AuthRequiredError` inside fallback `/modules/<id>/items` fetch must NOT be swallowed as empty module
        def _fake_req_raw(path_q: str, *, allow_refresh: bool = True):
            if path_q.startswith("api/v1/courses/13?"):
                return ({"id": 13, "name": "자료구조"}, None)
            if "/modules?" in path_q:
                return ([{"id": 1, "name": "1주차"}], None)  # no inline `items` -> triggers fallback fetch
            if "/modules/1/items" in path_q:
                raise auth.AuthRequiredError("SSO expired mid-fetch")
            return ([], None)

        with mock.patch.object(etl, "_myetl_request_raw", side_effect=_fake_req_raw):
            with self.assertRaises(auth.AuthRequiredError):
                etl.etl_materials("13", include_files=False)

        # M-04: Numeric course lookup must propagate `AuthRequiredError`, while `_CanvasForbiddenError` falls back cleanly
        with mock.patch.object(etl, "_myetl_get_json", side_effect=auth.AuthRequiredError("expired")):
            with self.assertRaises(auth.AuthRequiredError):
                etl._resolve_course_target("13")

    def test_s2_m05_upcoming_course_cap_truncation_and_server_buckets(self) -> None:
        """Stage 2 M-05: `etl_upcoming` sets `truncated`/`partial` above 25 courses and uses `bucket=upcoming`."""
        import datetime as dt

        now_utc = dt.datetime.now(dt.timezone.utc)
        due_soon = (now_utc + dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        many_courses = [
            {"id": i, "name": f"과목 {i}", "course_code": f"C{i}", "term": {"name": "2026-2"}}
            for i in range(1, 28)
        ]
        seen_queries: list[str] = []

        def _fake_paginated_meta(path_q: str, *, max_items: int = 100):
            seen_queries.append(path_q)
            if path_q.startswith("api/v1/courses?"):
                return (many_courses, False)
            if "bucket=upcoming" in path_q and "/courses/27/" in path_q:
                return (
                    [
                        {
                            "id": 901,
                            "name": "트리 구현 과제",
                            "due_at": due_soon,
                            "points_possible": 100,
                            "submission_types": ["online_upload"],
                            "submission": {"workflow_state": "unsubmitted"},
                        }
                    ],
                    False,
                )
            return ([], False)

        with mock.patch.object(etl, "_myetl_paginated_list_with_meta", side_effect=_fake_paginated_meta):
            up = etl.etl_upcoming(days=7, include_submitted=False)
            self.assertEqual(up["checked_courses_count"], 25)
            self.assertEqual(len(up["unchecked_courses"]), 2)
            self.assertTrue(up["truncated"])
            self.assertTrue(up["partial"])
            self.assertEqual(up["count"], 1)
            self.assertTrue(any("bucket=upcoming" in q for q in seen_queries))

    def test_s2_l04_notices_time_window_and_course_truncation(self) -> None:
        """Stage 2 L-04: `etl_notices` passes `start_date`/`end_date` and flags `truncated` when >25 courses."""
        many_courses = [{"id": i, "name": f"과목 {i}"} for i in range(1, 28)]
        seen_queries: list[str] = []

        def _fake_paginated_meta(path_q: str, *, max_items: int = 100):
            seen_queries.append(path_q)
            if path_q.startswith("api/v1/courses?"):
                return (many_courses, False)
            return ([], False)

        with mock.patch.object(etl, "_myetl_paginated_list_with_meta", side_effect=_fake_paginated_meta):
            noti = etl.etl_notices(days=90)
            self.assertTrue(noti["truncated"])
            self.assertTrue(any("start_date=" in q and "end_date=" in q for q in seen_queries))

    def test_s2_l06_materials_query_finds_files_beyond_60th_entry(self) -> None:
        """Stage 2 L-06: `etl_materials(..., query=...)` locates matching files beyond the 60th entry."""
        files_70 = [
            {"id": 1000 + idx, "display_name": (f"기말기출_{idx}.pdf" if idx == 65 else f"자료_{idx}.pdf")}
            for idx in range(1, 71)
        ]
        seen_queries: list[str] = []

        def _fake_paginated_meta(path_q: str, *, max_items: int = 100):
            seen_queries.append(path_q)
            if "/files?" in path_q:
                return (files_70, False)
            return ([], False)

        with (
            mock.patch.object(etl, "_myetl_paginated_list_with_meta", side_effect=_fake_paginated_meta),
            mock.patch.object(etl, "_myetl_get_json", return_value={"id": 1, "name": "과목 1"}),
        ):
            mats = etl.etl_materials("1", query="기말기출", limit=10)
            self.assertEqual(mats["files_count"], 1)
            self.assertEqual(mats["files"][0]["file_id"], 1065)
            self.assertTrue(any("search_term=" in q for q in seen_queries))

    def test_s2_m08_windows_forward_slash_unc_and_superscript_devices_blocked(self) -> None:
        """Stage 2 M-08: Block `//server/share`, `\\\\server\\share`, `COM¹.pdf`, `LPT².pdf`, and ADS before exists()."""
        with mock.patch.object(Path, "exists", side_effect=AssertionError("Filesystem touched!")):
            for bad_local in (
                "//attacker.example/share/slide.pdf",
                r"\\attacker.example\share\slide.pdf",
                "COM\u00b9.pdf",
                "COM\u00b2.pdf",
                "LPT\u00b3.pdf",
                "CON .pdf",
                "slide.pdf:Zone.Identifier",
            ):
                with self.assertRaises(security.SecurityPolicyError, msg=f"Allowed {bad_local!r}"):
                    security.resolve_pdf_input_target(bad_local, allow_arbitrary_local=True)
                with self.assertRaises(security.SecurityPolicyError, msg=f"Allowed out {bad_local!r}"):
                    security.validate_cli_attachment_output_path(bad_local)

    def test_s2_m06_l05_download_truncation_magic_bytes_and_png_inline_vs_attachment(self) -> None:
        """Stage 2 M-06 & L-05: Reject truncated Content-Length/bad magic bytes; downloads/*.png served as attachment."""
        import io

        os.environ["SNU_ETL_TOKEN"] = "mock_token_ok"

        class _FakeStreamResp:
            def __init__(self, body: bytes, ctype: str, declared_len: int | None = None, status: int = 200) -> None:
                self._buf = io.BytesIO(body)
                self.status = status
                cl = len(body) if declared_len is None else declared_len
                self.headers = {"Content-Type": ctype, "Content-Length": str(cl)}

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        pptx_bytes = b"PK\x03\x04valid_pptx_zip_payload_bytes"
        existing_dest = paths.downloads_dir() / "1주차_실습슬라이드_etl556.pptx"
        existing_dest.write_bytes(pptx_bytes)

        # 1. Truncated stream (Content-Length: 100, actual: 26 bytes) MUST fail and preserve existing file!
        with (
            mock.patch.object(
                etl,
                "_myetl_get_json",
                return_value={
                    "id": 556,
                    "display_name": "1주차_실습슬라이드.pptx",
                    "content-type": "application/octet-stream",
                    "url": "https://myetl.snu.ac.kr/files/556/download?download_frd=1",
                },
            ),
            mock.patch.object(
                etl._SAFE_OPENER,
                "open",
                return_value=_FakeStreamResp(b"PK\x03\x04truncated", "application/octet-stream", declared_len=100),
            ),
        ):
            with self.assertRaises(RuntimeError):
                etl.etl_download("556")
        self.assertEqual(existing_dest.read_bytes(), pptx_bytes)

        # 2. Bad magic signature (2-byte garbage for `.pptx` or `.png`) MUST fail before write!
        with (
            mock.patch.object(
                etl,
                "_myetl_get_json",
                return_value={
                    "id": 558,
                    "display_name": "corrupt.png",
                    "content-type": "image/png",
                    "url": "https://myetl.snu.ac.kr/files/558/download?download_frd=1",
                },
            ),
            mock.patch.object(
                etl._SAFE_OPENER,
                "open",
                return_value=_FakeStreamResp(b"NOPE", "image/png"),
            ),
        ):
            with self.assertRaises(RuntimeError):
                etl.etl_download("558")

        # 3. Valid downloaded PNG in `downloads/` MUST be served as `attachment`, while valid PNG in `views/` is `inline`!
        valid_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        dl_png = paths.downloads_dir() / "diagram_etl559.png"
        dl_png.write_bytes(valid_png)
        vw_png = paths.views_dir() / "page1.png"
        vw_png.write_bytes(valid_png)

        _, dl_disp = mcp_server._safe_media_headers_for_file(dl_png)
        _, vw_disp = mcp_server._safe_media_headers_for_file(vw_png)
        self.assertTrue(dl_disp.startswith("attachment;"))
        self.assertTrue(vw_disp.startswith("inline;"))

        # 4. Complete PDF lecture download + `library_pdf_toc("etl:555")` + PPTX remote `/files/...` serving
        pdf_bytes = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
        with (
            mock.patch.object(
                etl,
                "_myetl_get_json",
                return_value={
                    "id": 555,
                    "display_name": "1주차, 강의안...최종.pdf",
                    "content-type": "application/pdf",
                    "url": "https://myetl.snu.ac.kr/files/555/download?download_frd=1&verifier=HIDDEN",
                },
            ),
            mock.patch.object(
                etl._SAFE_OPENER,
                "open",
                return_value=_FakeStreamResp(pdf_bytes, "application/pdf"),
            ),
        ):
            toc_res = library.library_pdf_toc("etl:555", allow_arbitrary_local=False)
            self.assertTrue(toc_res["ok"])
            self.assertTrue(toc_res["pdf_filename"].endswith("_etl555.pdf"))

        sec = mcp_server.get_or_create_connector_secrets()
        base, _ = self._start_test_server(require_auth=True, access_mode="personal-read")
        remote_pptx = mcp_server.sanitize_remote_result(
            {"ok": True, "file_path": str(existing_dest)},
            base_url=base,
            file_secret=sec["file_secret"],
            include_openai_files=True,
        )
        self.assertEqual(len(remote_pptx["openaiFileResponse"]), 1)
        with urllib.request.urlopen(remote_pptx["file_download_url"], timeout=5) as r_att:
            self.assertTrue((r_att.headers.get("Content-Disposition") or "").startswith("attachment;"))
            self.assertIn("sandbox", r_att.headers.get("Content-Security-Policy") or "")
            self.assertEqual(r_att.read(), pptx_bytes)

    def test_s2_r2_restored_coverage_token_preserve_link_ssrf_ambiguity_and_files_403(self) -> None:
        """Stage 2 N2-01: Restored assertions for token preservation, stdin CLI, Link SSRF, ambiguity, and Files 403."""
        import io

        with mock.patch.object(auth, "verify_etl_token", return_value={"id": 101, "name": "테스트학생"}):
            saved_ok = auth.set_etl_token("valid_canvas_tok_1")
            self.assertTrue(saved_ok["ok"])
            self.assertNotIn("valid_canvas_tok_1", json.dumps(saved_ok))
        with mock.patch.object(auth, "verify_etl_token", return_value=None):
            with self.assertRaises(auth.AuthRequiredError):
                auth.set_etl_token("bad_tok")
        self.assertEqual(auth.get_configured_etl_token(), ("valid_canvas_tok_1", "file"))

        with (
            mock.patch.object(auth, "verify_etl_token", return_value={"id": 101, "name": "테스트학생"}),
            mock.patch.object(sys, "stdin", io.StringIO("stdin_tok_2\n")),
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["auth", "etl-token", "--stdin", "--json"]), 0)
            self.assertNotIn("stdin_tok_2", out.getvalue())
        self.assertEqual(auth.get_configured_etl_token(), ("stdin_tok_2", "file"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["auth", "etl-token", "--clear", "--json"]), 0)
        self.assertTrue(json.loads(out.getvalue())["cleared"])
        self.assertEqual(auth.get_configured_etl_token(), (None, "none"))

        with self.assertRaises(security.SecurityPolicyError):
            etl._parse_next_link_header('<https://evil.example.com/api/v1/courses?page=2>; rel="next"')

        fake_courses = [
            {"id": 11, "name": "공학수학 1", "course_code": "M101", "term": {"name": "2026-2"}},
            {"id": 12, "name": "이산수학", "course_code": "M102", "term": {"name": "2026-2"}},
            {"id": 13, "name": "자료구조", "course_code": "CS201", "term": {"name": "2026-2"}},
        ]
        with mock.patch.object(etl, "_myetl_paginated_list_with_meta", return_value=(fake_courses, False)):
            with self.assertRaises(security.InputValidationError):
                etl._resolve_course_target("수학")
            with self.assertRaises(security.InputValidationError):
                etl._resolve_course_target("²")
            self.assertEqual(etl._resolve_course_target("자료구조")["course_id"], 13)

        def _fake_mats_meta(path_q: str, *, max_items: int = 100):
            if "/modules?" in path_q:
                return (
                    [
                        {
                            "id": 1,
                            "name": "1주차",
                            "items": [{"id": 10, "title": "1주차.pdf", "type": "File", "content_id": 555}],
                        }
                    ],
                    False,
                )
            if "/files?" in path_q:
                raise etl._CanvasForbiddenError("Files tab disabled")
            return ([], False)

        with (
            mock.patch.object(etl, "_myetl_get_json", return_value={"id": 13, "name": "자료구조"}),
            mock.patch.object(etl, "_myetl_paginated_list_with_meta", side_effect=_fake_mats_meta),
        ):
            mats = etl.etl_materials("13")
            self.assertTrue(mats["files_tab_restricted"])
            self.assertEqual(mats["files_count"], 1)
            self.assertEqual(mats["files"][0]["file_id"], 555)

    def test_s2_r3_h3_01_encoded_param_names_double_encoding_and_fragments(self) -> None:
        """Stage 2 H2-01, H2-02, H3-01: Referer query strip + encoded param names, double encoding, and `#access_token=`."""
        self.assertEqual(
            security.safe_same_origin_referer(
                "https://myetl.snu.ac.kr/files/3?verifier=SECRET",
                "https://cdn.publisher.org/paper.pdf",
            ),
            "",
        )
        self.assertEqual(
            security.safe_same_origin_referer(
                "https://publisher.org/article/1?verifier=SECRET&token=ABC#sec",
                "https://publisher.org/article/1.pdf",
            ),
            "https://publisher.org/article/1",
        )

        for secret_url in (
            "https://example.org/a?verifier=TEST_SECRET",
            "https://example.org/a%3Fverifier%3DTEST_SECRET",
            "https://example.org/a?X-Amz-Signature=TEST_SECRET",
            "https://example.org/a?%76erifier=TEST_SECRET",
            "https://example.org/a%253Fverifier%253DTEST_SECRET",
            "https://example.org/a%253F%2576erifier%253DTEST_SECRET",
            "https://example.org/cb#access_token=TEST_SECRET&token_type=bearer",
            "https://example.org/cb#/oauth?access_token=TEST_SECRET",
            "https://libproxy.snu.ac.kr/link.n2s?url=https%253A%252F%252Fmyetl.snu.ac.kr%252Ffiles%252F9%253F%2576erifier%253DTEST_SECRET",
        ):
            cleaned = security.sanitize_url_for_remote(secret_url)
            self.assertNotIn("TEST_SECRET", cleaned, msg=f"Leaked in {secret_url} -> {cleaned}")

    def test_s2_r3_library_raw_vs_redacted_urls_in_download_webview_and_non_png_mcp(self) -> None:
        """Stage 2 M2-01 & L2-05: `library_download` & `library_web_view` keep raw URLs internally; non-PNG omitted in MCP."""
        fake_rec = {
            "record_id": "82SNU_TEST",
            "title": "테스트 논문",
            "online_links": ["https://publisher.org/paper.pdf?%76erifier=LIVE_TOK&X-Amz-Signature=LIVE_SIG#access_token=FRAG_TOK"],
            "uresolver_links": [],
            "url": "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/fulldisplay?docid=82SNU_TEST",
        }
        with (
            mock.patch.object(library, "fetch_record_by_id", return_value=fake_rec),
            mock.patch.object(security, "validate_external_url", side_effect=lambda u: u),
        ):
            pub_res = library.library_resolve("82SNU_TEST")
            pub_json = json.dumps(pub_res, ensure_ascii=False)
            for tok_piece in ("LIVE_TOK", "LIVE_SIG", "FRAG_TOK"):
                self.assertNotIn(tok_piece, pub_json)

            seen_download_urls: list[str] = []

            def _fake_try_pdf(opener, url, dest, referer=""):
                seen_download_urls.append(url)
                dest.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n")
                return (True, url, "")

            with mock.patch.object(library, "_try_http_pdf_download", side_effect=_fake_try_pdf):
                dl_ok = library.library_download("82SNU_TEST")
                self.assertTrue(dl_ok["ok"])
                self.assertIn("LIVE_TOK", seen_download_urls[0])
                self.assertNotIn("LIVE_TOK", dl_ok["source_url"])

            fake_wv_browser = mock.MagicMock()
            fake_wv_browser.get_url.return_value = "https://publisher.org/paper.pdf?verifier=LIVE_TOK"
            fake_wv_browser.eval_js.return_value = "본문 텍스트"
            with mock.patch.object(library, "get_browser_adapter", return_value=fake_wv_browser):
                wv_ok = library.library_web_view("82SNU_TEST", action="text")
                self.assertTrue(wv_ok["ok"])
                opened_arg = fake_wv_browser.open_url.call_args.args[0]
                self.assertIn("LIVE_TOK", opened_arg)
                self.assertNotIn("LIVE_TOK", wv_ok["url"])

        # L2-05: Non-PNG file in `views/` MUST NOT be base64-embedded as `image/png` in MCP tools/call
        bad_png = paths.views_dir() / "not_really.png"
        bad_png.write_bytes(b"NOT_A_PNG_HEADER_123456")
        with mock.patch.object(
            library,
            "library_pdf_view",
            return_value={"ok": True, "images": [str(bad_png)], "text": "ok"},
        ):
            resp_img = mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 77,
                    "method": "tools/call",
                    "params": {"name": "library_pdf_view", "arguments": {"target": "etl:1"}},
                }
            )
            assert resp_img is not None
            types = [c["type"] for c in resp_img["result"]["content"]]
            self.assertEqual(types, ["text"])

    def test_s2_r3_m3_01_m3_02_unified_error_and_status_sanitization(self) -> None:
        """Stage 2 M2-06, M3-01, M3-02: Stdio MCP, HTTP MCP, CLI errors, and `auth_status()` all redact tokens & paths."""
        import io

        with mock.patch.object(etl, "_fetch_enrolled_courses_with_meta", return_value=([], False)):
            stdio_err = mcp_server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 88,
                    "method": "tools/call",
                    "params": {
                        "name": "etl_materials",
                        "arguments": {"course": "https://example.org/a?verifier=STDIO_SEC"},
                    },
                },
                is_http=False,
            )
            assert stdio_err is not None
            self.assertTrue(stdio_err["result"]["isError"])
            self.assertNotIn("STDIO_SEC", stdio_err["result"]["content"][0]["text"])

        with (
            mock.patch.object(
                auth,
                "authed_primo_call",
                side_effect=RuntimeError("failed /Users/Fake User/Library/Application Support/snu/auth.json"),
            ),
            mock.patch.object(
                auth,
                "verify_etl_token",
                return_value={"id": 7, "name": "user https://myetl.snu.ac.kr/f?verifier=NAME_SEC"},
            ),
        ):
            os.environ["SNU_ETL_TOKEN"] = "tok_for_name_test"
            st_direct = auth.auth_status()
            self.assertNotIn("NAME_SEC", json.dumps(st_direct, ensure_ascii=False))
            os.environ.pop("SNU_ETL_TOKEN", None)

            st_fail = auth.auth_status()
            self.assertFalse(st_fail["ok"])
            self.assertNotIn("Fake User", st_fail["message"])
            self.assertNotIn("Application Support", st_fail["message"])

        # CLI `main()` uncaught exception with spaced macOS path + URL token in `--json` mode
        buf_out = io.StringIO()
        with (
            mock.patch.object(
                auth,
                "auth_status",
                side_effect=RuntimeError(
                    "/Users/Fake User/Library/Application Support/snu/auth.json https://example.org/a?verifier=CLI_SEC"
                ),
            ),
            mock.patch.object(sys, "stdout", buf_out),
        ):
            rc = cli.main(["auth", "status", "--json"])
            self.assertEqual(rc, 1)
        cli_err_out = buf_out.getvalue()
        self.assertNotIn("Fake User", cli_err_out)
        self.assertNotIn("Application Support", cli_err_out)
        self.assertNotIn("CLI_SEC", cli_err_out)

    def test_s2_r3_m3_03_auth_save_candidate_branch_requires_save_state(self) -> None:
        """Stage 2 M2-03: Candidate fallback branch fails closed without calling `refresh_user_jwt` if `save_state` fails."""
        b_fail = mock.MagicMock()
        b_fail.get_url.return_value = "https://lib.snu.ac.kr/"
        b_fail.save_state.return_value = False
        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=b_fail),
            mock.patch.object(auth, "_verify_and_persist_browser_etl_session", return_value=None),
            mock.patch.object(auth, "refresh_user_jwt") as m_refresh,
        ):
            with self.assertRaises(auth.AuthRequiredError):
                auth.auth_save()
            m_refresh.assert_not_called()

    def test_s2_r3_m3_03_auth_save_direct_jwt_branch_requires_save_state(self) -> None:
        """Stage 2 M3-03: Direct Primo JWT branch fails closed without writing `auth.json` if `save_state` fails."""
        b_direct_fail = mock.MagicMock()
        b_direct_fail.get_url.return_value = "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account"
        b_direct_fail.eval_js.return_value = "eyJ.eyJ.sig"
        b_direct_fail.save_state.return_value = False
        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=b_direct_fail),
            mock.patch.object(auth, "verify_candidate_user_jwt", return_value={"userName": "김서울"}),
        ):
            with self.assertRaises(auth.AuthRequiredError):
                auth.auth_save()
        self.assertFalse(paths.auth_file().exists())

    def test_s2_exact_myetl_self_url_validator(self) -> None:
        """Stage 2: `_is_exact_myetl_self_url` only accepts the canonical `/api/v1/users/self` URL."""
        for non_exact in (
            "https://myetl.snu.ac.kr//api/v1/users/self",
            "https://myetl.snu.ac.kr/api/v1/users/self/",
            "https://myetl.snu.ac.kr/api/v1/users/self;param=1",
            "https://myetl.snu.ac.kr/api/v1/users/self?foo=1",
            "https://myetl.snu.ac.kr/api/v1/users/self#frag",
        ):
            self.assertFalse(auth._is_exact_myetl_self_url(non_exact), msg=f"Accepted {non_exact}")
        self.assertTrue(auth._is_exact_myetl_self_url("https://myetl.snu.ac.kr/api/v1/users/self"))

    def test_s2_r3_l3_01_linux_dot_local_views_and_downloads_out_dir_allowed(self) -> None:
        """Stage 2 L3-01: Allow `~/.local/share/snu/views` and `downloads` on `--out-dir` while blocking hidden subdirs."""
        dot_local_data = Path(self._tmp.name) / ".local" / "share" / "snu"
        old_dd = os.environ["SNU_DATA_DIR"]
        try:
            os.environ["SNU_DATA_DIR"] = str(dot_local_data)
            vw = paths.views_dir()
            dl = paths.downloads_dir()
            self.assertEqual(security.validate_cli_output_dir(str(vw)), vw.resolve())
            self.assertEqual(
                security.validate_cli_pdf_output_path(str(dl / "slide.pdf")),
                (dl / "slide.pdf").resolve(),
            )
            with self.assertRaises(security.SecurityPolicyError):
                security.validate_cli_output_dir(str(vw / ".hidden"))
            with self.assertRaises(security.SecurityPolicyError):
                security.validate_cli_output_dir(str(dot_local_data))
        finally:
            os.environ["SNU_DATA_DIR"] = old_dd

    def test_s2_r3_l3_02_etl_only_cli_status_human_label(self) -> None:
        """Stage 2 L3-02: When Primo fails and only eTL token succeeds, human CLI output states eTL-only."""
        import io

        os.environ["SNU_ETL_TOKEN"] = "tok_etl_only"
        buf = io.StringIO()
        with (
            mock.patch.object(auth, "authed_primo_call", side_effect=auth.AuthRequiredError("no primo")),
            mock.patch.object(auth, "verify_etl_token", return_value={"id": 9, "name": "이학생"}),
            mock.patch.object(sys, "stdout", buf),
        ):
            rc = cli.main(["auth", "status"])
            self.assertEqual(rc, 0)
        human_txt = buf.getvalue()
        self.assertIn("eTL 단독 인증됨", human_txt)
        self.assertNotIn("통합 로그인 연결됨", human_txt)

    def test_s2_cookie_https_only_policy(self) -> None:
        """Stage 2 M2-02: Saved browser cookies are never sent over plaintext HTTP and `require_https` blocks `http://`."""
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"name": "sid", "value": "sec", "domain": "myetl.snu.ac.kr", "path": "/", "secure": False}]},
        )
        strict_cookie_op = auth.build_cookie_opener_from_state(require_https=True)
        cookie_proc = next(h for h in strict_cookie_op.handlers if isinstance(h, urllib.request.HTTPCookieProcessor))
        http_req = urllib.request.Request("http://myetl.snu.ac.kr/api/v1/users/self")
        cookie_proc.http_request(http_req)
        self.assertIsNone(http_req.get_header("Cookie"))
        with self.assertRaises(security.SecurityPolicyError):
            strict_cookie_op.open("http://myetl.snu.ac.kr/api/v1/users/self", timeout=2)

    def test_s2_ole2_8byte_magic_validation(self) -> None:
        """Stage 2 M2-04: Require full 8-byte OLE2 Compound File magic for legacy `.doc`/`.ppt`/`.xls`/`.hwp`."""
        with self.assertRaises(RuntimeError):
            etl._validate_attachment_magic_bytes(".doc", b"\xd0\xcf\x11\xe0" + b"0" * 32)
        etl._validate_attachment_magic_bytes(".doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"0" * 32)

    def test_s2_library_http206_partial_pdf_rejection(self) -> None:
        """Stage 2 M2-04: Reject HTTP 206 partial PDF responses during direct library PDF downloads."""

        class _Partial206Resp:
            status = 206
            headers = {"Content-Type": "application/pdf", "Content-Length": "20"}

            def geturl(self) -> str:
                return "https://publisher.org/p.pdf"

            def read(self, n: int = -1) -> bytes:
                return b"%PDF-1.4\n%%EOF\n"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        fake_op = mock.MagicMock()
        fake_op.open.return_value = _Partial206Resp()
        with mock.patch.object(security, "validate_external_url", side_effect=lambda u: u):
            with self.assertRaises(RuntimeError):
                library._try_http_pdf_download(fake_op, "https://publisher.org/p.pdf", Path(self._tmp.name) / "x.pdf")

    def test_s2_windows_mixed_slash_unc_and_out_dir_validation(self) -> None:
        """Stage 2 M2-05: Block `/\\server\\share` and `\\/server/share` mixed-slash UNC paths before `Path.exists()`."""
        with mock.patch.object(Path, "exists", side_effect=AssertionError("Filesystem touched!")):
            for mixed_unc in ("/\\attacker.example\\share\\a.pdf", "\\/attacker.example/share/a.pdf"):
                with self.assertRaises(security.SecurityPolicyError):
                    security.resolve_pdf_input_target(mixed_unc, allow_arbitrary_local=True)
                with self.assertRaises(security.SecurityPolicyError):
                    security.validate_cli_output_dir(mixed_unc)

    def test_s2_empty_courses_notices_preserves_truncation_flag(self) -> None:
        """Stage 2 L2-04: When all fetched courses are restricted, `etl_notices` still preserves `truncated=True`."""
        restricted_only = [{"id": 1, "name": "비공개", "access_restricted_by_date": True}]
        with mock.patch.object(etl, "_myetl_paginated_list_with_meta", return_value=(restricted_only, True)):
            empty_noti = etl.etl_notices()
            self.assertEqual(empty_noti["count"], 0)
            self.assertTrue(empty_noti["truncated"])

    def test_s2_r4_h4_01_mixed_plain_and_encoded_equals_query_redaction(self) -> None:
        """Stage 2 Round 4 H4-01: Redact secrets when plain `=` and encoded `%3D`/`%253D` parameters are mixed."""
        for mixed_url in (
            "https://example.org/a?safe=a&verifier%3DTEST_SECRET",
            "https://example.org/a?safe=a&%76erifier%253DTEST_SECRET",
            "https://example.org/a?safe=a%26verifier%3DTEST_SECRET",
            "https://example.org/a#safe=1&access_token%3DTEST_SECRET",
        ):
            cleaned = security.sanitize_url_for_remote(mixed_url)
            self.assertNotIn("TEST_SECRET", cleaned, msg=f"Leaked in {mixed_url} -> {cleaned}")

    def test_s2_r4_h4_02_etl_login_invalidates_stale_primo_jwt(self) -> None:
        """Stage 2 Round 4 H4-02: eTL browser session commit invalidates any stale Primo `auth.json` from a prior account."""
        paths.write_private_json(paths.auth_file(), {"jwt": "account_A.jwt.token", "saved_at": 1})
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"name": "sid", "value": "ACCOUNT_A", "domain": "myetl.snu.ac.kr"}]},
        )
        b_etl = mock.MagicMock()
        b_etl.save_state.side_effect = lambda p: (
            paths.write_private_json(p, {"cookies": [{"name": "sid", "value": "ACCOUNT_B", "domain": "myetl.snu.ac.kr"}]})
            or True
        )
        with mock.patch.object(auth, "verify_etl_cookie_opener", return_value={"id": 22, "name": "학생B"}):
            ver_b = auth._verify_and_persist_browser_etl_session(b_etl)
        self.assertIsNotNone(ver_b)
        self.assertFalse(paths.auth_file().exists())
        self.assertEqual(
            (paths.read_private_json(paths.browser_state_file()) or {})["cookies"][0]["value"],
            "ACCOUNT_B",
        )

    def test_s2_r4_m4_02_primo_auth_write_failure_rolls_back_cookies(self) -> None:
        """Stage 2 Round 4 M4-02: If writing `auth.json` fails after replacing `browser_state.json`, cookies roll back."""
        auth_a = {"jwt": "account_A.jwt.token", "saved_at": 1}
        cookies_a = {"cookies": [{"name": "sid", "value": "ACCOUNT_A", "domain": ".snu.ac.kr"}]}
        paths.write_private_json(paths.auth_file(), auth_a)
        paths.write_private_json(paths.browser_state_file(), cookies_a)

        b_primo = mock.MagicMock()
        b_primo.save_state.side_effect = lambda p: (
            paths.write_private_json(p, {"cookies": [{"name": "sid", "value": "ACCOUNT_B", "domain": ".snu.ac.kr"}]})
            or True
        )
        real_write_json = paths.write_private_json

        def _fail_on_auth_write(target_p: Path, payload: dict):
            if target_p == paths.auth_file():
                raise OSError("disk full writing auth.json")
            return real_write_json(target_p, payload)

        with mock.patch.object(paths, "write_private_json", side_effect=_fail_on_auth_write):
            with self.assertRaises(OSError):
                paths.commit_primo_session_pair(b_primo, "account_B.jwt.token")

        self.assertEqual(paths.read_private_json(paths.auth_file()), auth_a)
        self.assertEqual(paths.read_private_json(paths.browser_state_file()), cookies_a)

    def test_s2_r4_m4_01_malformed_ipv6_url_error_redaction(self) -> None:
        """Stage 2 Round 4 M4-01: Malformed `https://[bad?verifier=...` never raises `ValueError` during sanitization."""
        malformed = "bad https://[bad?verifier=MAL_SECRET#access_token=FRAG_SECRET"
        cleaned = security.sanitize_error_text(malformed)
        self.assertNotIn("MAL_SECRET", cleaned)
        self.assertNotIn("FRAG_SECRET", cleaned)

    def test_s2_r4_m4_01_cli_json_malformed_url_error_redaction(self) -> None:
        """Stage 2 Round 4 M4-01: CLI `--json` error output safely redacts malformed URLs without crashing."""
        import io

        malformed = "bad https://[bad?verifier=MAL_SECRET#access_token=FRAG_SECRET"
        buf = io.StringIO()
        with (
            mock.patch.object(auth, "auth_status", side_effect=RuntimeError(malformed)),
            mock.patch.object(sys, "stdout", buf),
        ):
            self.assertEqual(cli.main(["auth", "status", "--json"]), 1)
        self.assertNotIn("MAL_SECRET", buf.getvalue())

    def test_s2_r4_m4_01_unknown_mcp_tool_and_method_safe_errors(self) -> None:
        """Stage 2 Round 4 M4-01 & Round 5 L5-02: Unknown MCP tool/method errors never echo caller-supplied secrets."""
        r_bad_tool = mcp_server.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {"name": "/Users/Fake User/private?verifier=TOOL_SECRET Bearer RAW_TOK", "arguments": {}},
            }
        )
        assert r_bad_tool is not None
        self.assertNotIn("Fake User", r_bad_tool["error"]["message"])
        self.assertNotIn("TOOL_SECRET", r_bad_tool["error"]["message"])
        self.assertNotIn("RAW_TOK", r_bad_tool["error"]["message"])

        r_bad_method = mcp_server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 92, "method": "custom?verifier=METHOD_SECRET Bearer RAW_TOK"}
        )
        assert r_bad_method is not None
        self.assertNotIn("METHOD_SECRET", r_bad_method["error"]["message"])
        self.assertNotIn("RAW_TOK", r_bad_method["error"]["message"])

    def test_s2_r4_l4_01_interactive_login_waits_when_save_state_fails(self) -> None:
        """Stage 2 Round 4 L4-01: `interactive_login` must call `self.wait(1.5)` even when `commit_primo_session_pair` fails."""
        ad = browser_mod.LocalCDPBrowserAdapter(headless=False, keep_alive=False)
        ticks = [0.0, 0.5, 9999.0]
        with (
            mock.patch.object(ad, "_ensure_started", return_value=9222),
            mock.patch.object(ad, "load_state", return_value=True),
            mock.patch.object(ad, "open_url"),
            mock.patch.object(
                ad,
                "get_url",
                return_value="https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account",
            ),
            mock.patch.object(ad, "eval_js", return_value="eyJ.eyJ.sig"),
            mock.patch.object(paths, "commit_primo_session_pair", return_value=False),
            mock.patch.object(ad, "wait") as m_wait,
            mock.patch("time.monotonic", side_effect=lambda: ticks.pop(0) if len(ticks) > 1 else ticks[0]),
        ):
            res = ad.interactive_login(
                "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account",
                minutes=1,
                wait_for_completion=True,
                verify_token_fn=lambda _t: {"userName": "김서울"},
            )
            self.assertFalse(res["authenticated"])
            m_wait.assert_called_once_with(1.5)

    def test_s2_r2_no_auth_blocks_external_public_url(self) -> None:
        """Stage 2 H2-03: `--no-auth` rejects any non-loopback `--public-url`."""
        with self.assertRaises(RuntimeError):
            mcp_server.create_http_connector_server(
                host="127.0.0.1",
                port=0,
                public_url="https://public-tunnel.example.com",
                require_auth=False,
            )

    def test_s2_r2_unknown_access_mode_raises_value_error(self) -> None:
        """Stage 2 L2-02: Unknown access mode raises `ValueError`."""
        with self.assertRaises(ValueError):
            registry.is_tool_allowed_in_mode(registry.TOOL_MAP["etl_public"], "bogus")

    def test_s2_r2_null_mcp_tool_arguments_returns_invalid_params(self) -> None:
        """Stage 2 L2-06: `tools/call` with `arguments: null` returns `-32602` instead of substituting `{}`."""
        r_null_args = mcp_server.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {"name": "etl_courses", "arguments": None},
            }
        )
        assert r_null_args is not None
        self.assertEqual(r_null_args["error"]["code"], -32602)

    def test_s2_r2_mcp_stdio_survives_oversized_int_and_lone_surrogate(self) -> None:
        """Stage 2 M2-07: Stdio MCP server survives >4300-digit integer DoS and lone UTF-16 surrogate `\\ud800`."""
        huge_int_body = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":' + (b"9" * 5000) + b"}}"
        surrogate_body = b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}'
        normal_body = b'{"jsonrpc":"2.0","id":2,"method":"ping"}'

        proc = subprocess.Popen(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "snu"), "mcp", "--access-mode", "public"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(os.environ, SNU_DATA_DIR=self._tmp.name),
        )
        out_b, err_b = proc.communicate(
            huge_int_body + b"\n" + surrogate_body + b"\n" + normal_body + b"\n", timeout=10
        )
        self.assertEqual(proc.returncode, 0, msg=err_b.decode("utf-8", "replace"))
        mcp_lines = [json.loads(ln.decode("utf-8")) for ln in out_b.strip().splitlines()]
        self.assertEqual(len(mcp_lines), 3)
        self.assertEqual(mcp_lines[0]["error"]["code"], -32700)
        self.assertEqual(mcp_lines[2]["result"], {})

    def test_s2_r2_mcp_http_survives_oversized_int_and_lone_surrogate(self) -> None:
        """Stage 2 M2-07: HTTP `/mcp` server survives >4300-digit integer DoS and lone UTF-16 surrogate `\\ud800`."""
        huge_int_body = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":' + (b"9" * 5000) + b"}}"
        surrogate_body = b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}'
        normal_body = b'{"jsonrpc":"2.0","id":2,"method":"ping"}'

        sec = mcp_server.get_or_create_connector_secrets()
        base, _ = self._start_test_server(require_auth=True, access_mode="public")
        hdrs = {"Authorization": f"Bearer {sec['bearer_token']}", "Content-Type": "application/json"}

        req_huge = urllib.request.Request(f"{base}/mcp", data=huge_int_body, headers=hdrs, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx_huge:
            urllib.request.urlopen(req_huge, timeout=5)
        self.assertEqual(ctx_huge.exception.code, 400)

        req_sur = urllib.request.Request(f"{base}/mcp", data=surrogate_body, headers=hdrs, method="POST")
        with urllib.request.urlopen(req_sur, timeout=5) as r_sur:
            self.assertEqual(r_sur.status, 200)
            self.assertEqual(json.loads(r_sur.read().decode("utf-8"))["result"], {})

        req_ok = urllib.request.Request(f"{base}/mcp", data=normal_body, headers=hdrs, method="POST")
        with urllib.request.urlopen(req_ok, timeout=5) as r_ok:
            self.assertEqual(json.loads(r_ok.read().decode("utf-8"))["id"], 2)

    def test_s2_r5_m5_01_mixed_encoded_fragment_padding_and_ampersand_redaction(self) -> None:
        """Stage 2 Round 5 M5-01: Redact encoded `=` combined with `%23` fragments, `==` padding, or `%26` params."""
        cases = (
            "https://example.org/a?safe=a&verifier%3DTEST_SECRET%23section",
            "https://example.org/a?safe=a&verifier%3DTEST_SECRET==",
            "https://example.org/a?verifier%3DTEST_SECRET%26safe=a",
            "https://example.org/a?safe=a&%76erifier%253DTEST_SECRET%2523section",
            "https://nsso.snu.ac.kr/sso?next=https%3A%2F%2Fmyetl.snu.ac.kr%2Ffiles%2F3%3Fsafe%3Da%26verifier%253DTEST_SECRET%2523sec",
        )
        for u in cases:
            self.assertNotIn("TEST_SECRET", security.sanitize_url_for_remote(u), msg=u)
            self.assertNotIn("TEST_SECRET", security.sanitize_urls_in_text(f"Link: {u}"), msg=u)
        safe_prose = "강의 안내: state=1, code=001, key=abc, https://example.org/a?page=1&b64=YWJj==#sec"
        self.assertEqual(security.sanitize_urls_in_text(safe_prose), safe_prose)

    def test_s2_r5_m5_02_etl_commit_aborts_before_cookie_replace_if_auth_unlink_fails(self) -> None:
        """Stage 2 Round 5 M5-02: If unlinking prior `auth.json` fails, `browser_state.json` is NEVER replaced."""
        auth_a = {"jwt": "account_A.jwt.token", "saved_at": 1}
        cookies_a = {"cookies": [{"name": "sid", "value": "ACCOUNT_A", "domain": "myetl.snu.ac.kr"}]}
        paths.write_private_json(paths.auth_file(), auth_a)
        paths.write_private_json(paths.browser_state_file(), cookies_a)

        b_etl = mock.MagicMock()
        b_etl.save_state.side_effect = lambda p: (
            paths.write_private_json(p, {"cookies": [{"name": "sid", "value": "ACCOUNT_B", "domain": "myetl.snu.ac.kr"}]})
            or True
        )
        real_unlink = Path.unlink

        def _deny_auth_unlink(self_path: Path, *args, **kwargs):
            if self_path == paths.auth_file():
                raise PermissionError("cannot unlink auth.json")
            return real_unlink(self_path, *args, **kwargs)

        with (
            mock.patch.object(auth, "verify_etl_cookie_opener", return_value={"id": 22, "name": "학생B"}),
            mock.patch.object(Path, "unlink", autospec=True, side_effect=_deny_auth_unlink),
        ):
            with self.assertRaises(PermissionError):
                auth._verify_and_persist_browser_etl_session(b_etl)

        self.assertEqual(paths.read_private_json(paths.auth_file()), auth_a)
        self.assertEqual(paths.read_private_json(paths.browser_state_file()), cookies_a)

    def test_s2_r5_m5_02_etl_commit_restores_auth_if_cookie_replace_fails(self) -> None:
        """Stage 2 Round 5 M5-02: If `os.replace` fails after unlinking `auth.json`, prior `auth.json` is restored."""
        auth_a = {"jwt": "account_A.jwt.token", "saved_at": 1}
        cookies_a = {"cookies": [{"name": "sid", "value": "ACCOUNT_A", "domain": "myetl.snu.ac.kr"}]}
        paths.write_private_json(paths.auth_file(), auth_a)
        paths.write_private_json(paths.browser_state_file(), cookies_a)

        tmp_cand = Path(self._tmp.name) / "cand_b.json"
        paths.write_private_json(
            tmp_cand, {"cookies": [{"name": "sid", "value": "ACCOUNT_B", "domain": "myetl.snu.ac.kr"}]}
        )
        real_replace = os.replace

        def _fail_state_replace(src, dst):
            if Path(dst) == paths.browser_state_file():
                raise OSError("replace failed")
            return real_replace(src, dst)

        with mock.patch("os.replace", side_effect=_fail_state_replace):
            with self.assertRaises(OSError):
                paths.commit_etl_browser_state(tmp_cand, invalidate_primo_jwt=True)

        self.assertEqual(paths.read_private_json(paths.auth_file()), auth_a)
        self.assertEqual(paths.read_private_json(paths.browser_state_file()), cookies_a)

    def test_s2_r5_l5_01_empty_or_invalid_temp_browser_state_rejected(self) -> None:
        """Stage 2 Round 5 L5-01 & Round 6 L6-02: Empty, malformed JSON, or invalid cookie element state files are rejected."""
        auth_a = {"jwt": "account_A.jwt.token", "saved_at": 1}
        cookies_a = {"cookies": [{"name": "sid", "value": "ACCOUNT_A", "domain": ".snu.ac.kr"}]}
        paths.write_private_json(paths.auth_file(), auth_a)
        paths.write_private_json(paths.browser_state_file(), cookies_a)

        for raw_invalid in (
            None,  # 0-byte file untouched
            "{",
            "[]",
            "{}",
            '{"cookies": {}}',
            '{"cookies": [null]}',
            '{"cookies": [{}]}',
            '{"cookies": [{"name": "", "value": "x", "domain": ".snu.ac.kr"}]}',
        ):
            b_bad = mock.MagicMock()
            if raw_invalid is None:
                b_bad.save_state.return_value = True
            else:
                b_bad.save_state.side_effect = (
                    lambda p, content=raw_invalid: Path(p).write_text(content, encoding="utf-8") or True
                )
            self.assertFalse(paths.commit_primo_session_pair(b_bad, "account_B.jwt.token"), msg=str(raw_invalid))
            self.assertEqual(paths.read_private_json(paths.auth_file()), auth_a)
            self.assertEqual(paths.read_private_json(paths.browser_state_file()), cookies_a)

    def test_s2_r5_l5_02_http_log_and_error_responses_mask_encoded_tool_paths_and_headers(self) -> None:
        """Stage 2 Round 5 L5-02: HTTP access logs and 400/404 responses never echo encoded secrets or Bearer tokens."""
        import io

        san_log = mcp_server._sanitize_log_path('POST /api/tools/x%3Fverifier%3DLOG_SECRET HTTP/1.1')
        self.assertNotIn("LOG_SECRET", san_log)
        self.assertIn("/api/tools/<unknown>", san_log)

        sec = mcp_server.get_or_create_connector_secrets()
        base, _ = self._start_test_server(require_auth=True, access_mode="public")
        stderr_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_buf):
            req_bad_tool = urllib.request.Request(
                f"{base}/api/tools/x%3Fverifier%3DLOG_SECRET",
                data=b"{}",
                headers={"Authorization": f"Bearer {sec['bearer_token']}", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                urllib.request.urlopen(req_bad_tool, timeout=5)
            self.assertEqual(ctx_404.exception.code, 404)
            body_404 = ctx_404.exception.read().decode("utf-8", "replace")

            req_bad_ver = urllib.request.Request(
                f"{base}/mcp",
                data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                headers={
                    "Authorization": f"Bearer {sec['bearer_token']}",
                    "Content-Type": "application/json",
                    "MCP-Protocol-Version": "Bearer VER_SECRET",
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_400:
                urllib.request.urlopen(req_bad_ver, timeout=5)
            self.assertEqual(ctx_400.exception.code, 400)
            body_400 = ctx_400.exception.read().decode("utf-8", "replace")

        self.assertNotIn("LOG_SECRET", body_404)
        self.assertNotIn("LOG_SECRET", stderr_buf.getvalue())
        self.assertNotIn("VER_SECRET", body_400)

    def test_s2_r6_m6_01_semicolon_inside_secret_value_completely_redacted(self) -> None:
        """Stage 2 Round 6 M6-01: Semicolons inside parameter values never truncate secret redaction."""
        for semi_url in (
            "https://example.org/a?safe=a&verifier%3Dabc%3BTEST_SECRET",
            "https://example.org/a?safe=a&verifier%3D%3BTEST_SECRET==%23section",
            "?safe=a&verifier%3Dabc%3BTEST_SECRET",
            "?safe=a&verifier%3D%3BTEST_SECRET==%23section",
            "https://example.org/a?safe=a&amp;verifier=abc;TEST_SECRET",
            "https://example.org/app;jsessionid=TEST_SECRET/home?safe=1",
        ):
            self.assertNotIn("TEST_SECRET", security.sanitize_url_for_remote(semi_url), msg=semi_url)
            self.assertNotIn("TEST_SECRET", security.deep_sanitize_output({"u": semi_url})["u"], msg=semi_url)

    def test_s2_r6_l6_01_http_log_masks_single_quote_and_arbitrary_chars_in_unknown_routes(self) -> None:
        """Stage 2 Round 6 L6-01: Single quotes or arbitrary characters in HTTP request paths never leak into logs."""
        import io

        for raw_line in (
            "POST /api/tools/x%3Fverifier%3D'Bearer%20QUOTE_SECRET HTTP/1.1",
            'POST /api/tools/x"QUOTE_SECRET HTTP/1.1',
            "GET /random/path'QUOTE_SECRET?token=QUOTE_SECRET HTTP/1.1",
        ):
            masked = mcp_server._sanitize_log_path(raw_line)
            self.assertNotIn("QUOTE_SECRET", masked, msg=f"{raw_line} -> {masked}")

        sec = mcp_server.get_or_create_connector_secrets()
        base, _ = self._start_test_server(require_auth=True, access_mode="public")
        stderr_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_buf):
            req = urllib.request.Request(
                f"{base}/api/tools/x%3Fverifier%3D'Bearer%20QUOTE_SECRET",
                data=b"{}",
                headers={"Authorization": f"Bearer {sec['bearer_token']}", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 404)
        self.assertNotIn("QUOTE_SECRET", stderr_buf.getvalue())

    def test_s2_r6_l6_03_repeated_hash_fragments_never_trigger_recursion_error(self) -> None:
        """Stage 2 Round 6 L6-03: Arbitrary repeated `#` fragments complete linearly without `RecursionError`."""
        heavy_hashes = "https://example.org/a?safe=1" + ("#sec" * 2000) + "#access_token=HASH_SECRET"
        out = security.sanitize_url_for_remote(heavy_hashes)
        self.assertNotIn("HASH_SECRET", out)
        pure_hashes = "#" * 5000
        self.assertEqual(security.sanitize_url_for_remote(pure_hashes), pure_hashes)

    def test_s2_r7_m7_01_relative_matrix_params_and_encoded_question_mark_in_secret_redacted(self) -> None:
        """Stage 2 Round 7 M7-01: Relative matrix parameters and `%3F` inside secret values are completely redacted."""
        for u in (
            "/app;verifier=TEST_SECRET/home",
            "/app;jsessionid=TEST_SECRET/home",
            "/app%3Bjsessionid%3DTEST_SECRET/home",
            "app;jsessionid=TEST_SECRET/home",
            "?safe=a&verifier%3Dabc%3BTEST_SECRET%3Fmore",
            "https://example.org/a?safe=a&verifier%3Dabc%3BTEST_SECRET%3Fmore%23sec",
            "Redirect target: /app;jsessionid=TEST_SECRET/home?safe=1",
        ):
            rem = mcp_server.sanitize_remote_result({"url": u}, base_url="https://example.org")
            self.assertNotIn("TEST_SECRET", rem["url"], msg=f"{u} -> {rem['url']}")

    def test_s2_r7_l7_01_nonstandard_http_request_lines_and_errors_never_leak_to_logs_or_body(self) -> None:
        """Stage 2 Round 7 L7-01: Lowercase methods, multi-digit HTTP versions, and malformed lines never log secrets."""
        import io
        import socket as sock_mod

        base, srv = self._start_test_server(require_auth=True, access_mode="public")
        host, port = srv.server_address[0], srv.server_address[1]
        stderr_buf = io.StringIO()
        raw_payloads = (
            b"get /api/tools/QUOTE_SECRET HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            b"GET /api/tools/QUOTE_SECRET HTTP/1.10\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            b"GARBAGE_QUOTE_SECRET\r\n\r\n",
            b"GET /api/tools/QUOTE_SECRET EXTRA_QUOTE_SECRET HTTP/1.1\r\n\r\n",
        )
        with mock.patch.object(sys, "stderr", stderr_buf):
            for raw_req in raw_payloads:
                with sock_mod.create_connection((host, port), timeout=5) as s:
                    s.sendall(raw_req)
                    chunks = []
                    while True:
                        data = s.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                resp_txt = b"".join(chunks).decode("utf-8", "replace")
                self.assertNotIn("QUOTE_SECRET", resp_txt, msg=repr(raw_req))
        self.assertNotIn("QUOTE_SECRET", stderr_buf.getvalue())

    def test_s2_r8_m8_01_slashless_relative_matrix_in_prose_and_encoded_query_tails_redacted(self) -> None:
        """Stage 2 Round 8 M8-01: Slashless relative matrix paths in prose and `%3F...==` tails are redacted."""
        prose_res = mcp_server.sanitize_remote_result(
            {"message_text": etl.strip_html("<p>안내 app;jsessionid=TEST_SECRET/home 확인</p>")},
            base_url="https://example.org",
        )
        self.assertNotIn("TEST_SECRET", prose_res["message_text"])
        for u in (
            "안내 app;jsessionid=TEST_SECRET/home 확인",
            "안내 app%3Bjsessionid%3DTEST_SECRET/home 확인",
            "/files/3;verifier=abc;TEST_SECRET%3Fmore==",
            "/files/3%3Bverifier%3Dabc%3BTEST_SECRET%3FSECRET_TAIL==",
            "안내 /files/3%3Bverifier%3Dabc%3BTEST_SECRET%3FSECRET_TAIL== 확인",
        ):
            rem = mcp_server.sanitize_remote_result({"v": u}, base_url="https://example.org")
            self.assertNotIn("TEST_SECRET", rem["v"], msg=f"{u} -> {rem['v']}")
            self.assertNotIn("SECRET_TAIL", rem["v"], msg=f"{u} -> {rem['v']}")

    def test_s2_r8_l8_01_numeric_malformed_http_request_line_never_logged_verbatim(self) -> None:
        """Stage 2 Round 8 L8-01: Pure-digit malformed HTTP request lines log as `<invalid-request>`."""
        import io
        import socket as sock_mod

        self.assertEqual(mcp_server._sanitize_log_path("1234567890123456"), "<invalid-request>")
        _, srv = self._start_test_server(require_auth=True, access_mode="public")
        host, port = srv.server_address[0], srv.server_address[1]
        stderr_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_buf):
            with sock_mod.create_connection((host, port), timeout=5) as s:
                s.sendall(b"1234567890123456\r\n\r\n")
                s.recv(4096)
        self.assertNotIn("1234567890123456", stderr_buf.getvalue())
        self.assertIn('"<invalid-request>" 400', stderr_buf.getvalue())

    def test_s2_r8_l8_02_long_slash_paths_complete_in_sub_millisecond_linear_time(self) -> None:
        """Stage 2 Round 8 L8-02: Long slash paths `'/a' * 8000` sanitize in linear O(n) time (<20ms)."""
        long_path = "/a" * 8000
        out = ""
        elapsed_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            out = security.sanitize_urls_in_text(long_path)
            elapsed_ms = min(elapsed_ms, (time.perf_counter() - t0) * 1000.0)
        self.assertEqual(out, long_path)
        self.assertLess(elapsed_ms, 20.0)

    def test_s2_r8_n8_01_repeated_sanitization_is_strictly_idempotent(self) -> None:
        """Stage 2 Round 8 N8-01: Re-sanitizing already-sanitized strings never duplicates `<redacted>`."""
        for raw in (
            "/app;jsessionid=TEST_SECRET/home",
            "/app;jsessionid=TEST_SECRET",
            "안내 app;jsessionid=TEST_SECRET/home 확인",
            "https://example.org/a?safe=a&verifier%3DTEST_SECRET%23sec",
            "<https://example.org/a?verifier=TEST_SECRET>",
        ):
            once = security.sanitize_urls_in_text(raw)
            twice = security.sanitize_urls_in_text(once)
            self.assertNotIn("TEST_SECRET", once)
            self.assertEqual(twice, once, msg=f"{raw} -> {once} -> {twice}")
            self.assertNotIn("<redacted><redacted>", twice)

    def test_s2_r9_m9_01_adjacent_angle_bracket_and_comma_joined_links_redacted(self) -> None:
        """Stage 2 Round 9 M9-01: Multiple links joined without spaces via `<...>,<...>` or `,https://` redact all secrets."""
        cases = (
            "안내 <https://example.org/a?preview>,<https://example.org/files/3?verifier=TEST_SECRET> 확인",
            "안내 <https://example.org/a?preview>,<https://example.org/files/3;jsessionid=TEST_SECRET/home> 확인",
            "<https://example.org/a?verifier=TEST_SECRET><https://example.org/b?access_token=SECOND_SECRET>",
            "안내 https://example.org/a?preview,https://example.org/files/3?verifier=TEST_SECRET 확인",
            "안내 https://example.org/a?verifier=TEST_SECRET;https://example.org/files/3;jsessionid=SECOND_SECRET/home 확인",
        )
        for raw in cases:
            once = security.sanitize_urls_in_text(raw)
            twice = security.sanitize_urls_in_text(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{raw} -> {once}")
            self.assertNotIn("SECOND_SECRET", once, msg=f"{raw} -> {once}")
            self.assertEqual(twice, once, msg=f"Idempotence failed: {once} -> {twice}")

        html_in = "<p>안내 &lt;https://example.org/a?preview&gt;,&lt;https://example.org/files/3?verifier=TEST_SECRET&gt; 확인</p>"
        rem = mcp_server.sanitize_remote_result(
            {"message_text": etl.strip_html(html_in)},
            base_url="https://example.org",
        )
        self.assertNotIn("TEST_SECRET", rem["message_text"])

    def test_s2_r9_l9_01_repeated_angle_brackets_complete_in_linear_time(self) -> None:
        """Stage 2 Round 9 L9-01: `\"<\" * 16000 + \"?verifier=TEST\"` sanitizes in O(n) linear time (<20ms)."""
        heavy_lt = ("<" * 16000) + "?verifier=TEST_SECRET"
        out = ""
        elapsed_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            out = security.sanitize_urls_in_text(heavy_lt)
            elapsed_ms = min(elapsed_ms, (time.perf_counter() - t0) * 1000.0)
        self.assertNotIn("TEST_SECRET", out)
        self.assertEqual(security.sanitize_urls_in_text(out), out)
        self.assertLess(elapsed_ms, 20.0)

    def test_s2_r9_l9_02_prose_trailing_semicolons_and_fractions_preserved(self) -> None:
        """Stage 2 Round 9 L9-02: Prose `state=1;`, `code=001;`, `key=abc;`, and `state=1/2` are never over-redacted."""
        for prose in (
            "안내 state=1 확인",
            "안내 state=1; 확인",
            "안내 code=001; 확인",
            "안내 key=abc; 확인",
            "안내 state=1/2 확인",
        ):
            self.assertEqual(security.sanitize_urls_in_text(prose), prose, msg=prose)

    def test_s2_r10_m10_01_high_confidence_auth_params_redacted_in_prose_and_wrappers(self) -> None:
        """Stage 2 Round 10 M10-01: High-confidence auth tokens (`access_token%3D...`, `<...>`, `\"...\"`, `verifier=...;`) redact."""
        for raw in (
            "안내 access_token%3DTEST_SECRET 확인",
            "안내 files/3/access_token=TEST_SECRET 확인",
            "<access_token=TEST_SECRET>",
            '"access_token=TEST_SECRET"',
            "안내 <access_token=TEST_SECRET> 확인",
            '안내 "access_token=TEST_SECRET" 확인',
            "안내 verifier=TEST_SECRET; 확인",
        ):
            once = security.sanitize_urls_in_text(raw)
            twice = security.sanitize_urls_in_text(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{raw} -> {once}")
            self.assertEqual(twice, once, msg=f"{once} -> {twice}")

        rem = mcp_server.sanitize_remote_result(
            {"message_text": etl.strip_html("<p>안내 access_token%3DTEST_SECRET 확인</p>")},
            base_url="https://example.org",
        )
        self.assertNotIn("TEST_SECRET", rem["message_text"])

    def test_s2_r10_l10_01_repeated_trailing_punctuation_completes_in_linear_time(self) -> None:
        """Stage 2 Round 10 L10-01: `\"?verifier=TEST\" + \",\" * 64000` sanitizes in O(n) linear time (<25ms)."""
        heavy_commas = "?verifier=TEST_SECRET" + ("," * 64000)
        out = ""
        elapsed_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            out = security.sanitize_urls_in_text(heavy_commas)
            elapsed_ms = min(elapsed_ms, (time.perf_counter() - t0) * 1000.0)
        self.assertNotIn("TEST_SECRET", out)
        self.assertTrue(out.endswith("," * 64000))
        self.assertLess(elapsed_ms, 25.0)

    def test_s2_r11_m11_01_encoded_whitespace_and_quote_boundaries_inside_params_redacted(self) -> None:
        """Stage 2 Round 11 M11-01: Encoded `%09`, `%0A`, `%0D`, `%22`, `%27`, `%20` boundaries redact secrets."""
        for sep_enc in ("%09", "%0A", "%0D", "%22", "%27", "%20"):
            u = f"https://example.org/?next=files%2F3{sep_enc}access_token%3DTEST_SECRET"
            once = security.sanitize_url_for_remote(u)
            twice = security.sanitize_url_for_remote(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{u} -> {once}")
            self.assertEqual(twice, once, msg=f"{once} -> {twice}")
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(f"<p>링크 {u}</p>")},
                base_url="https://example.org",
            )
            self.assertNotIn("TEST_SECRET", rem["message_text"])

    def test_s2_r11_l11_01_repeated_trailing_semicolons_complete_in_linear_time(self) -> None:
        """Stage 2 Round 11 L11-01: `\"안내 verifier=TEST\" + \";\" * 64000 + \" 확인\"` runs in O(n) time (<35ms)."""
        heavy_semis = "안내 verifier=TEST_SECRET" + (";" * 64000) + " 확인"
        out = ""
        elapsed_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            out = security.sanitize_urls_in_text(heavy_semis)
            elapsed_ms = min(elapsed_ms, (time.perf_counter() - t0) * 1000.0)
        self.assertNotIn("TEST_SECRET", out)
        self.assertIn(";" * 64000, out)
        self.assertLess(elapsed_ms, 35.0)

    def test_s2_r11_quoted_values_and_parenthesized_auth_tokens_redacted(self) -> None:
        """Stage 2 Round 11 bonus: `access_token=\"TEST\"`, `password='TEST'`, and `(access_token=TEST)` redact cleanly."""
        for raw in (
            '안내 access_token="TEST_SECRET" 확인',
            "안내 password='TEST_SECRET' 확인",
            "안내 (access_token=TEST_SECRET) 확인",
            "안내 [access_token=TEST_SECRET] 확인",
            "안내 (https://example.org/a?verifier=TEST_SECRET) 확인",
        ):
            once = security.sanitize_urls_in_text(raw)
            twice = security.sanitize_urls_in_text(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{raw} -> {once}")
            self.assertEqual(twice, once, msg=f"{once} -> {twice}")
        safe = '안내 state="ready" code=\'001\' (state=1) 확인'
        self.assertEqual(security.sanitize_urls_in_text(safe), safe)

    def test_s2_r12_m12_01_slashless_prefix_all_33_boundaries_and_mid_parentheses_redacted(self) -> None:
        """Stage 2 Round 12 M12-01: All 29 Unicode whitespace + quote/angle/bracket boundaries after `notice` or `files/3` redact."""
        ws_chars = [chr(i) for i in range(0x110000) if chr(i).isspace()]
        self.assertEqual(len(ws_chars), 29)
        for ch in [*ws_chars, '"', "'", "<", ">"]:
            enc_sep = urllib.parse.quote(ch, safe="")
            for prefix in ("notice", "files%2F3"):
                u = f"https://example.org/?next={prefix}{enc_sep}access_token%3DTEST_SECRET"
                rem = mcp_server.sanitize_remote_result(
                    {"message_text": etl.strip_html(f"<p>링크 {u}</p>")},
                    base_url="https://example.org",
                )
                self.assertNotIn("TEST_SECRET", rem["message_text"], msg=f"{prefix} + {ch!r}: {rem['message_text']}")

        for mid_u in (
            "https://example.org/?next=files%2F3%28access_token%3DTEST_SECRET%29",
            "https://example.org/?next=notice%28access_token%3DTEST_SECRET%29",
            "https://example.org/?next=notice%5Baccess_token%3DTEST_SECRET%5D",
            "안내 files/3(access_token=TEST_SECRET) 확인",
            "안내 notice(access_token=TEST_SECRET) 확인",
            "안내 notice[access_token=TEST_SECRET] 확인",
            "https://example.org/a?verifier=TEST_SECRET(PART2_SECRET)",
        ):
            rem = mcp_server.sanitize_remote_result({"message_text": mid_u}, base_url="https://example.org")
            self.assertNotIn("TEST_SECRET", rem["message_text"], msg=mid_u)
            self.assertNotIn("PART2_SECRET", rem["message_text"], msg=mid_u)
            self.assertEqual(
                security.sanitize_urls_in_text(rem["message_text"]),
                rem["message_text"],
            )

        safe_mid = "안내 notice(state=1) files/3(code=001) 확인"
        self.assertEqual(security.sanitize_urls_in_text(safe_mid), safe_mid)

    def test_s2_r12_l12_01_empty_param_html_attributes_and_adjacent_links_preserved(self) -> None:
        """Stage 2 Round 12 L12-01: Empty secret params inside HTML `href=\"...?verifier=\"` never consume next HTML attributes."""
        h1 = '<a href="https://example.org/a?verifier=" title="자료">링크</a>'
        self.assertEqual(
            security.sanitize_urls_in_text(h1),
            '<a href="https://example.org/a?verifier=<redacted>" title="자료">링크</a>',
        )
        h2 = '<a href="https://example.org/a?verifier=">자료</a> <a href="https://example.org/b">추가</a>'
        self.assertEqual(
            security.sanitize_urls_in_text(h2),
            '<a href="https://example.org/a?verifier=<redacted>">자료</a> <a href="https://example.org/b">추가</a>',
        )
        h3 = '<a data-info="foo verifier=" title="자료">링크</a>'
        self.assertIn('title="자료">링크</a>', security.sanitize_urls_in_text(h3))

    def test_s2_r13_m13_01_quoted_secrets_with_apostrophes_url_prefixes_and_angle_chars_redacted(self) -> None:
        """Stage 2 Round 13 M13-01: Apostrophes (`don't`), `?access_token=\"...\"`, and `>` inside quoted secrets redact."""
        for raw in (
            "don't share password='TEST_SECRET'",
            '?access_token="TEST_SECRET"',
            '?state="TEST_SECRET"',
            'password="abc>TEST_SECRET"',
            "<p>don't share password=\"abc>TEST_SECRET\"</p>",
        ):
            once = security.sanitize_urls_in_text(raw)
            twice = security.sanitize_urls_in_text(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{raw} -> {once}")
            self.assertEqual(twice, once, msg=f"{once} -> {twice}")
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(raw)},
                base_url="https://example.org",
            )
            self.assertNotIn("TEST_SECRET", rem["message_text"], msg=raw)

    def test_s2_r13_m13_02_nonstandard_param_keys_and_whitespace_padded_keys_redact_nested_secrets(self) -> None:
        """Stage 2 Round 13 M13-02: `next+url=...`, `next:link=...`, `access_token%20=...`, and `next=access_token%20%3D...` redact."""
        for raw in (
            "https://example.org/?next+url=https://example.org/?access_token=TEST_SECRET",
            "https://example.org/?next:link=https://example.org/?access_token=TEST_SECRET",
            "https://example.org/?next+url=https%3A%2F%2Fexample.org%2F%3Faccess_token%3DTEST_SECRET",
            "https://example.org/?access_token%20=TEST_SECRET",
            "https://example.org/?next=access_token%20%3DTEST_SECRET",
        ):
            once = security.sanitize_url_for_remote(raw)
            twice = security.sanitize_url_for_remote(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{raw} -> {once}")
            self.assertEqual(twice, once, msg=f"{once} -> {twice}")
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(f"<p>{raw}</p>")},
                base_url="https://example.org",
            )
            self.assertNotIn("TEST_SECRET", rem["message_text"], msg=raw)

    def test_s2_r13_l13_01_standalone_label_parentheses_preserve_ambiguous_prose_keys(self) -> None:
        """Stage 2 Round 13 L13-01: Standalone `notice(state=1)` preserves `state=1`, while `state=1` and `notice(access_token=...)` redact."""
        self.assertEqual(security.sanitize_urls_in_text("notice(state=1)"), "notice(state=1)")
        self.assertEqual(security.sanitize_urls_in_text("files/3(code=001)"), "files/3(code=001)")
        self.assertEqual(security.sanitize_urls_in_text("state=1"), "state=<redacted>")
        self.assertEqual(
            security.sanitize_urls_in_text("notice(access_token=TEST_SECRET)"),
            "notice(access_token=<redacted>)",
        )

    def test_s2_r14_m14_01_math_less_than_and_apostrophe_before_quoted_password_redacted(self) -> None:
        """Stage 2 Round 14 M14-01: Math `<` (`x < 5`) + English contractions (`don't`) never block quoted password redaction."""
        html = "<p>x &lt; 5, don't share password='TEST_SECRET'</p>"
        rem = mcp_server.sanitize_remote_result(
            {"message_text": etl.strip_html(html)},
            base_url="https://example.org",
        )
        self.assertEqual(rem["message_text"], "x < 5, don't share password=<redacted>")
        self.assertEqual(
            security.sanitize_urls_in_text('msg="x < 5, don\'t share password=\'TEST_SECRET\'"'),
            'msg="x < 5, don\'t share password=<redacted>"',
        )

    def test_s2_r14_m14_02_encoded_whitespace_key_with_quoted_secret_redacted(self) -> None:
        """Stage 2 Round 14 M14-02: Encoded space/key + quoted secret (`?access_token%20=\"TEST\"`) redacts completely."""
        for raw in (
            'https://example.org/?access_token%20="TEST_SECRET"',
            'https://example.org/?%61ccess_token%20=%20"TEST_SECRET"',
            'https://example.org/?access_token%3D"TEST_SECRET"',
            'foo%20access_token="TEST_SECRET"',
        ):
            once = security.sanitize_urls_in_text(raw)
            twice = security.sanitize_urls_in_text(once)
            self.assertNotIn("TEST_SECRET", once, msg=f"{raw} -> {once}")
            self.assertEqual(twice, once, msg=f"{once} -> {twice}")
            rem = mcp_server.sanitize_remote_result({"u": raw}, base_url="https://example.org")
            self.assertNotIn("TEST_SECRET", rem["u"], msg=raw)

    def test_s2_r14_m14_03_closing_quote_of_empty_url_param_never_consumes_next_secret(self) -> None:
        """Stage 2 Round 14 M14-03: `\"https://example.org/?verifier=\" password=\"TEST SECRET\"` redacts both cleanly."""
        raw = '"https://example.org/?verifier=" password="TEST_SECRET SECOND_SECRET"'
        out = security.sanitize_urls_in_text(raw)
        self.assertEqual(out, '"https://example.org/?verifier=<redacted>" password=<redacted>')
        rem = mcp_server.sanitize_remote_result({"message_text": raw}, base_url="https://example.org")
        self.assertEqual(rem["message_text"], '"https://example.org/?verifier=<redacted>" password=<redacted>')

    def test_s2_r14_l14_01_greater_than_inside_html_attribute_preserves_sibling_attributes(self) -> None:
        """Stage 2 Round 14 L14-01: `>` inside `data-info=\"1 > 0\"` never drops `title=\"자료\"` after `href=\"...?verifier=\"`."""
        html = '<a data-info="1 > 0" href="https://example.org/a?verifier=" title="자료">링크</a>'
        self.assertEqual(
            security.sanitize_urls_in_text(html),
            '<a data-info="1 > 0" href="https://example.org/a?verifier=<redacted>" title="자료">링크</a>',
        )

    def test_s2_r15_m15_01_inch_unit_and_stray_quote_before_password_redacted(self) -> None:
        """Stage 2 Round 15 M15-01: `24\"` inch notation or stray unclosed `\"` never exposes following `password=\"...\"`."""
        for html_in, expected in (
            ('<p>24&quot; monitor password="TEST_SECRET"</p>', '24" monitor password=<redacted>'),
            ('<p>5\'11" height password=\'TEST_SECRET\'</p>', '5\'11" height password=<redacted>'),
            ('<p>stray &quot; monitor password="TEST_SECRET"</p>', 'stray " monitor password=<redacted>'),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r15_m15_02_html_nbsp_and_unicode_whitespace_around_equals_redacted(self) -> None:
        """Stage 2 Round 15 M15-02: `&nbsp;` (`U+00A0`) and all inline Unicode whitespace around `=` redact quoted secrets."""
        for html_in in (
            '<p>password=&nbsp;"TEST_SECRET"</p>',
            '<p>password&nbsp;=&nbsp;"TEST_SECRET"</p>',
            '<p>password\u3000=\u2003"TEST_SECRET"</p>',
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], "password=<redacted>")

    def test_s2_r15_l15_01_encoded_whitespace_both_before_and_after_key_redacted(self) -> None:
        """Stage 2 Round 15 L15-01: `foo%20access_token%20=\"TEST\"` preserves `foo%20` and redacts `access_token=<redacted>`."""
        self.assertEqual(
            security.sanitize_urls_in_text('foo%20access_token%20="TEST_SECRET"'),
            "foo%20access_token=<redacted>",
        )

    def test_s2_r16_m16_01_letter_adjacent_opening_double_quote_before_empty_param_and_password(self) -> None:
        """Stage 2 Round 16 M16-01: letter/digit-adjacent opening quotes (`주소\"https://...\"`, `주소'https://...'`) redact both."""
        for html_in, expected in (
            (
                '<p>주소"https://example.org/?verifier=" password="TEST_SECRET SECOND_SECRET"</p>',
                '주소"https://example.org/?verifier=<redacted>" password=<redacted>',
            ),
            (
                '<p>버전2"https://example.org/?verifier=" password="TEST_SECRET SECOND_SECRET"</p>',
                '버전2"https://example.org/?verifier=<redacted>" password=<redacted>',
            ),
            (
                "<p>주소'https://example.org/?verifier=' password='TEST_SECRET SECOND_SECRET'</p>",
                "주소'https://example.org/?verifier=<redacted>' password=<redacted>",
            ),
            (
                "<p>url'https://example.org/?verifier=' password='TEST_SECRET SECOND_SECRET'</p>",
                "url'https://example.org/?verifier=<redacted>' password=<redacted>",
            ),
            (
                '<p>"https://example.org/?verifier="password="TEST_SECRET SECOND_SECRET"</p>',
                '"https://example.org/?verifier=<redacted>"password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r16_m16_02_closed_example_key_equals_quote_never_treated_as_stray_quote(self) -> None:
        """Stage 2 Round 16 M16-02: `예시 \"password=\" 실제 password=\"TEST SECRET\"` never mistakes closed `\"password=\"` for stray."""
        for html_in, expected in (
            (
                '<p>예시 "password=" 실제 password="TEST_SECRET SECOND_SECRET"</p>',
                '예시 "password=<redacted>" 실제 password=<redacted>',
            ),
            (
                "<p>예시 'password=' 실제 password='TEST_SECRET SECOND_SECRET'</p>",
                "예시 'password=<redacted>' 실제 password=<redacted>",
            ),
            (
                '<p>예시 " x password=" 실제 password="TEST_SECRET SECOND_SECRET"</p>',
                '예시 " x password=<redacted>" 실제 password=<redacted>',
            ),
            (
                '<p>예시 "password= " 실제 password="TEST_SECRET SECOND_SECRET"</p>',
                '예시 "password=<redacted> " 실제 password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r16_m16_03_stray_quote_before_url_quoted_secret_redacted_in_linear_time(self) -> None:
        """Stage 2 Round 16 M16-03: stray unclosed quotes before URL/prose secrets redact completely in O(n) time."""
        for html_in, expected in (
            (
                '<p>stray " https://example.org/?password="TEST_SECRET SECOND_SECRET"</p>',
                'stray " https://example.org/?password=<redacted>',
            ),
            (
                "<p>stray ' https://example.org/?password='TEST_SECRET SECOND_SECRET'</p>",
                "stray ' https://example.org/?password=<redacted>",
            ),
            (
                '<p>stray " https://example.org/?state="TEST_SECRET SECOND_SECRET"</p>',
                'stray " https://example.org/?state=<redacted>',
            ),
            (
                '<p>예시 "password=" stray " https://example.org/?password="TEST_SECRET SECOND_SECRET"</p>',
                '예시 "password=<redacted>" stray " https://example.org/?password=<redacted>',
            ),
            (
                '<p>stray " monitor password="TEST_SECRET SECOND_SECRET" stray2 "</p>',
                'stray " monitor password=<redacted> stray2 "',
            ),
            (
                '<p>stray " foo="bar" baz="password=" password="TEST_SECRET SECOND_SECRET" stray2 "</p>',
                'stray " foo="bar" baz="password=<redacted>" password=<redacted> stray2 "',
            ),
            (
                '<p>stray " 공지 "안내문" 예시 "password=" 실제 password="TEST_SECRET SECOND_SECRET"</p>',
                'stray " 공지 "안내문" 예시 "password=<redacted>" 실제 password=<redacted>',
            ),
            (
                '<p>stray " 예시 "password=" https://example.org/?access_token%20="TEST_SECRET SECOND_SECRET"</p>',
                'stray " 예시 "password=<redacted>" https://example.org/?access_token=<redacted>',
            ),
            (
                '<p>stray " 예시 " x password=" https://example.org/?state="TEST_SECRET SECOND_SECRET"</p>',
                'stray " 예시 " x password=<redacted>" https://example.org/?state=<redacted>',
            ),
            (
                '<p>stray " monitor 주소"https://example.org/?verifier=" password="TEST_SECRET SECOND_SECRET"</p>',
                'stray " monitor 주소"https://example.org/?verifier=<redacted>" password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

        adv = ('" x password=" ' * 8000) + 'password="TEST_SECRET"'
        adv_out = ""
        elapsed_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            adv_out = security.sanitize_urls_in_text(adv)
            elapsed_ms = min(elapsed_ms, (time.perf_counter() - t0) * 1000.0)
        self.assertNotIn("TEST_SECRET", adv_out)
        self.assertLess(elapsed_ms, 400.0)

    def test_s2_r17_m17_01_unspaced_stray_quote_before_url_quoted_secret_redacted(self) -> None:
        """Stage 2 Round 17 M17-01: unspaced stray quote glued to URL (`stray \"https://.../?password=\"TEST SECRET\"`) redacts."""
        for html_in, expected in (
            (
                '<p>stray "https://example.org/?password="TEST_SECRET SECOND_SECRET"</p>',
                'stray "https://example.org/?password=<redacted>',
            ),
            (
                "<p>stray 'https://example.org/?password='TEST_SECRET SECOND_SECRET'</p>",
                "stray 'https://example.org/?password=<redacted>",
            ),
            (
                '<p>stray"https://example.org/?password="TEST_SECRET SECOND_SECRET"</p>',
                'stray"https://example.org/?password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r17_m17_02_base64_equals_padded_secrets_and_multi_stray_quotes_redacted(self) -> None:
        """Stage 2 Round 17 M17-02: Base64 `=`/`==` padded tokens and multi-stray quotes with leading-space secrets redact."""
        for html_in, expected in (
            (
                '<p>stray " https://example.org/?access_token="YWJjZGU="</p>',
                'stray " https://example.org/?access_token=<redacted>',
            ),
            (
                '<p>stray " password="abc123="</p>',
                'stray " password=<redacted>',
            ),
            (
                '<p>stray " password="YWJj=="</p>',
                'stray " password=<redacted>',
            ),
            (
                '<p>stray " password=" TEST_SECRET SECOND_SECRET" stray2 "</p>',
                'stray " password=<redacted> stray2 "',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r17_m17_03_secret_ending_with_equals_before_adjacent_text_and_second_quote_redacted(self) -> None:
        """Stage 2 Round 17 M17-03: `password=\" TEST SECRET=\"다음 \"안내\"` redacts secret completely and preserves `\"안내\"`."""
        for html_in, expected in (
            (
                '<p>password=" TEST_SECRET="다음 "안내"</p>',
                'password=<redacted> "안내"',
            ),
            (
                '<p>stray " password=" TEST_SECRET="다음 "안내"</p>',
                'stray " password=<redacted> "안내"',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r17_l17_01_multiline_lf_and_crlf_quote_redaction_runs_in_linear_time(self) -> None:
        """Stage 2 Round 17 L17-01: multi-line `\n` and `\r\n` quote redaction scales linearly without O(n^2) `\\r` scans."""
        for sep in ("\n", "\r\n"):
            doc_20k = sep.join(['password="TEST_SECRET"'] * 20000)
            out_20k = ""
            ms_20k = float("inf")
            for _ in range(3):
                t0 = time.perf_counter()
                out_20k = security.sanitize_urls_in_text(doc_20k)
                ms_20k = min(ms_20k, (time.perf_counter() - t0) * 1000.0)
            self.assertNotIn("TEST_SECRET", out_20k)
            self.assertLess(ms_20k, 600.0)

    def test_s2_r18_m18_01_unspaced_stray_quote_before_url_with_leading_space_secret_redacted(self) -> None:
        """Stage 2 Round 18 M18-01: `stray \"https://.../?password=\" TEST SECRET\"` redacts leading-space secret completely."""
        for html_in, expected in (
            (
                '<p>stray "https://example.org/?password=" TEST_SECRET SECOND_SECRET"</p>',
                'stray "https://example.org/?password=<redacted>',
            ),
            (
                "<p>stray 'https://example.org/?password=' TEST_SECRET SECOND_SECRET'</p>",
                "stray 'https://example.org/?password=<redacted>",
            ),
            (
                '<p>stray " password=" TEST_SECRET SECOND_SECRET "</p>',
                'stray " password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)
        self.assertEqual(
            security.sanitize_urls_in_text('<p>password=&nbsp;"TEST_SECRET SECOND_SECRET"</p>'),
            "<p>password=<redacted></p>",
        )

    def test_s2_r18_m18_02_equals_ending_secret_followed_by_stray_quote_redacted(self) -> None:
        """Stage 2 Round 18 M18-02: `password=\" TEST SECRET=\" 다음 \"` redacts secret and preserves trailing prose."""
        for html_in, expected in (
            (
                '<p>password=" TEST_SECRET=" 다음 "</p>',
                'password=<redacted> 다음 "',
            ),
            (
                '<p>password=" TEST_TOKEN=" 다음 "</p>',
                'password=<redacted> 다음 "',
            ),
            (
                '<p>stray " password=" TEST_SECRET=" 다음 "</p>',
                'stray " password=<redacted> 다음 "',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r18_m18_03_trailing_space_secret_before_glued_text_and_following_quotes_redacted(self) -> None:
        """Stage 2 Round 18 M18-03: `password=\"TEST SECRET \"다음 \"안내\"` and unclosed secret tails redact completely."""
        for html_in, expected in (
            (
                '<p>password="TEST_SECRET "다음 "안내"</p>',
                'password=<redacted> "안내"',
            ),
            (
                '<p>password=" TEST_SECRET "다음 "안내"</p>',
                'password=<redacted> "안내"',
            ),
            (
                '<p>password="TEST_SECRET "다음 password="SECOND_SECRET"</p>',
                'password=<redacted> password=<redacted>',
            ),
            (
                '<p>password="TEST_SECRET UNCLOSED_SECRET</p>',
                'password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r19_m19_01_url_adjacent_stray_quote_with_both_leading_and_trailing_space_secret_redacted(self) -> None:
        """Stage 2 Round 19 M19-01: `stray \"https://.../?password=\" TEST SECRET \"` redacts completely (double & single quotes)."""
        for html_in, expected in (
            (
                '<p>stray "https://example.org/?password=" TEST_SECRET SECOND_SECRET "</p>',
                'stray "https://example.org/?password=<redacted>',
            ),
            (
                "<p>stray 'https://example.org/?password=' TEST_SECRET SECOND_SECRET '</p>",
                "stray 'https://example.org/?password=<redacted>",
            ),
            (
                '<p>"앞문구" stray "https://example.org/?password=" TEST_SECRET SECOND_SECRET "</p>',
                '"앞문구" stray "https://example.org/?password=<redacted>',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r19_m19_02_sensitive_key_inside_secret_value_between_front_and_back_stray_quotes_redacted(self) -> None:
        """Stage 2 Round 19 M19-02: `stray \" password=\" TEST TOKEN=\" 다음 \"` and URL-combined variant redact completely."""
        for html_in, expected in (
            (
                '<p>stray " password=" TEST_SECRET TOKEN=" 다음 "</p>',
                'stray " password=<redacted> 다음 "',
            ),
            (
                '<p>stray " monitor password=" TEST_SECRET=" 다음 "</p>',
                'stray " monitor password=<redacted> 다음 "',
            ),
            (
                '<p>stray "https://example.org/?password=" TEST_SECRET=" 다음 "</p>',
                'stray "https://example.org/?password=<redacted> 다음 "',
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r19_m19_03_unclosed_secret_starting_with_whitespace_or_punctuation_redacted(self) -> None:
        """Stage 2 Round 19 M19-03: unclosed secrets starting with space or `!`/punctuation redact completely."""
        for html_in, expected in (
            (
                '<p>password=" TEST_SECRET SECOND_SECRET</p>',
                'password=<redacted>',
            ),
            (
                "<p>password=' TEST_SECRET SECOND_SECRET</p>",
                "password=<redacted>",
            ),
            (
                '<p>password="!TEST_SECRET SECOND_SECRET</p>',
                'password=<redacted>',
            ),
            (
                "<p>password='!TEST_SECRET SECOND_SECRET</p>",
                "password=<redacted>",
            ),
            (
                '<p>password="FIRST_SECRET "다음 password=" SECOND_SECRET</p>',
                'password=<redacted> password=<redacted>',
            ),
            (
                "<p>password='FIRST_SECRET '다음 password=' SECOND_SECRET</p>",
                "password=<redacted> password=<redacted>",
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)
            self.assertNotIn("SECRET", security.sanitize_urls_in_text(html_in))

    def test_s2_r20_m20_01b_url_adjacent_stray_quote_before_padded_secret_and_glued_following_quote(self) -> None:
        """Stage 2 Round 20 M20-01b: `stray \"https://.../?password=\" TEST SECRET \"다음 \"안내\"` redacts secret completely."""
        for html_in, expected in (
            (
                '<p>stray "https://example.org/?password=" TEST_SECRET "다음 "안내"</p>',
                'stray "https://example.org/?password=<redacted> "안내"',
            ),
            (
                "<p>stray 'https://example.org/?password=' TEST_SECRET '다음 '안내'</p>",
                "stray 'https://example.org/?password=<redacted> '안내'",
            ),
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], expected)

    def test_s2_r20_m20_02_overlapping_secret_redaction_spans_merged_completely(self) -> None:
        """Stage 2 Round 20 M20-02: overlapping secret spans (`password=\" password=\" TEST SECRET\"`) merge without leaks."""
        for html_in in (
            '<p>password=" password=" TEST_SECRET SECOND_SECRET"</p>',
            "<p>password=' password=' TEST_SECRET SECOND_SECRET'</p>",
            '<p>password=" TEST_SECRET TOKEN="다음 password=" NEXT_SECRET END_SECRET</p>',
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertNotIn("SECRET", rem["message_text"])
            self.assertNotIn("NEXT_", rem["message_text"])

    def test_s2_r20_m20_03_html_unescaped_less_than_inside_unclosed_secret_redacted(self) -> None:
        """Stage 2 Round 20 M20-03: `<p>password=\" TEST &lt;SECRET</p>` never mistakes `<SECRET` for an HTML tag."""
        for html_in in (
            '<p>password=" TEST_A &lt;TEST_SECRET</p>',
            '<p>password=" TEST_A &lt;b&gt;TEST_SECRET</p>',
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], "password=<redacted>")
        self.assertEqual(
            security.sanitize_urls_in_text('<p>password=" TEST_SECRET</p>'),
            "<p>password=<redacted></p>",
        )

    def test_s2_r20_m20_04_multiline_quoted_secret_across_br_or_newline_redacted(self) -> None:
        """Stage 2 Round 20 M20-04: `<p>password=\" TEST SECRET<br>SECOND SECRET\"</p>` redacts across line breaks."""
        for html_in in (
            '<p>password=" TEST_SECRET<br>SECOND_SECRET"</p>',
            "<p>password=' TEST_SECRET<br/>SECOND_SECRET<br>THIRD_SECRET'</p>",
        ):
            rem = mcp_server.sanitize_remote_result(
                {"message_text": etl.strip_html(html_in)},
                base_url="https://example.org",
            )
            self.assertEqual(rem["message_text"], "password=<redacted>")
        self.assertEqual(
            security.sanitize_urls_in_text('<p>password=" TEST_SECRET\nSECOND_SECRET"</p>'),
            "<p>password=<redacted></p>",
        )

    # ==========================================================================
    # Stage 3 (`snu portal` & `snu sugang`) Security, Protocol & Parser Tests
    # ==========================================================================

    def test_s3_portal_calendar_academic_year_rollover_and_filters(self) -> None:
        """Stage 3: Academic calendar maps March..Dec to Y, Jan..Feb to Y+1, and validates inputs."""
        sample_html = """
        <div class="this-year"><h3>2026학년도</h3></div>
        <div class="calendar-wrap">
          <div class="work-wrap">
            <div class="month"><span class="month-text">3월</span></div>
            <div class="work-content">
              <div class="work"><p class="day">03(화) ~ 09(월)</p><p class="desc">제1학기 수강신청 변경</p></div>
            </div>
          </div>
          <div class="work-wrap">
            <div class="month"><span class="month-text">1월</span></div>
            <div class="work-content">
              <div class="work"><p class="day">28(목) ~ 02.03.(수)</p><p class="desc">제1학기 수강신청</p></div>
            </div>
          </div>
        </div>
        """
        with mock.patch.object(
            portal,
            "_http_fetch",
            return_value=(sample_html.encode("utf-8"), {}, "https://www.snu.ac.kr/academics/resources/calendar"),
        ):
            res = portal.portal_calendar(year=2026)
            self.assertEqual(res["academic_year"], 2026)
            self.assertEqual(res["count"], 2)
            self.assertEqual(res["events"][0]["start_date"], "2026-03-03")
            self.assertEqual(res["events"][1]["calendar_year"], 2027)
            self.assertEqual(res["events"][1]["start_date"], "2027-01-28")

            jan_only = portal.portal_calendar(year=2026, month=1, query="수강신청")
            self.assertEqual(jan_only["count"], 1)
            self.assertEqual(jan_only["events"][0]["month"], 1)

        for bad_yr in (2010, 2200, True):
            with self.assertRaises(security.InputValidationError):
                portal.portal_calendar(year=bad_yr)  # type: ignore[arg-type]
        for bad_mon in (0, 13, False):
            with self.assertRaises(security.InputValidationError):
                portal.portal_calendar(month=bad_mon)  # type: ignore[arg-type]

    def test_s3_portal_notices_round_robin_all_and_csrf_cookie_isolation(self) -> None:
        """Stage 3: `portal_notices(category='all')` interleaves sources; search extracts ephemeral CSRFToken safely."""
        hdrs = {
            "set-cookie": [
                "JSESSIONID=SAFE_SID_1; Path=/; HttpOnly",
                "BAD_NAME$=x; Path=/",
                "INJECT=bad\r\nHeader:1; Path=/",
            ]
        }
        cookie_hdr = portal._extract_ephemeral_cookie_header(hdrs)
        self.assertEqual(cookie_hdr, "JSESSIONID=SAFE_SID_1")

        board_html = """
        <form name="srhform"><input type="hidden" name="CSRFToken" value="tok_csrf_123" /></form>
        <table><tbody>
          <tr class="notice">
            <td class="col-num">공지</td>
            <td class="col-title"><a href="/snunow/notice/genernal?md=v&amp;bbsidx=179510"><span class="txt">생활관 신청 안내</span></a></td>
            <td class="col-date">2026. 11. 16.</td>
          </tr>
        </tbody></table>
        """
        seen_calls: list[tuple[str, dict[str, str] | None]] = []

        def _fake_fetch(url: str, *, method: str = "GET", data=None, headers=None, timeout: float = 15.0, **_kw):
            seen_calls.append((url, headers))
            if "my.snu.ac.kr" in url:
                body = json.dumps(
                    {
                        "data": {
                            "urgentPostList": [
                                {"POST_SEQ": "27083", "BOARD_ID": "1", "TEXT_TITLE": "네트워크 전환 안내", "CRE_DT": "2026.12.11"}
                            ]
                        }
                    }
                )
                return body.encode("utf-8"), {}, url
            if "sugang.snu.ac.kr" in url:
                sg_html = """
                <div class="cc-table simple bbs-list-con"><table><tbody>
                  <tr class="fixed-post">
                    <td>공지</td>
                    <td><a href="javascript:fnDetail('NOTICE', '6551','999','0','','','')"><span>동계 수강신청 안내</span></a></td>
                    <td>담당자</td><td>2026-10-14</td><td>100</td>
                </tbody></table></div>
                """
                return sg_html.encode("utf-8"), {}, url
            return board_html.encode("utf-8"), hdrs, url

        with mock.patch.object(portal, "_http_fetch", side_effect=_fake_fetch):
            all_res = portal.portal_notices(category="all", limit=6)
            cats = [n["category"] for n in all_res["notices"]]
            self.assertEqual(cats, ["mysnu", "general", "sugang"])

            seen_calls.clear()
            srch_res = portal.portal_notices(category="general", query="생활관")
            self.assertEqual(srch_res["count"], 1)
            self.assertEqual(len(seen_calls), 2)
            self.assertIn("CSRFToken=tok_csrf_123", seen_calls[1][0])
            self.assertEqual((seen_calls[1][1] or {}).get("Cookie"), "JSESSIONID=SAFE_SID_1")

    def test_s3_portal_notices_detail_views_and_secret_redaction(self) -> None:
        """Stage 3: Detail views for `general`, `mysnu`, and `sugang` parse bodies and redact embedded secrets."""
        snunow_detail = """
        <div class="ly-inner board-view">
          <header class="header"><h3 class="title">장학금 안내</h3><p class="date">2026. 12. 01.</p></header>
          <div class="content"><p>링크 https://example.org/doc?verifier=DETAIL_SECRET 확인</p></div>
          <div class="download">
            <a href="/snunow/notice/genernal?md=down&amp;bbsidx=100&amp;fileidx=1"><span class="filename">안내문.pdf<span class="filesize">(120 KB)</span></span></a>
          </div>
        </div>
        """
        mysnu_detail = """
        <div class="view_board mt20">
          <h3><span>마이스누 점검</span></h3>
          <dt>Classification</dt><dd>긴급공지</dd>
          <dt>Created Date</dt><dd>2026.12.11</dd>
          <div class="text_area"><p>임시 password="MYSNU_SECRET" 안내</p></div>
        </div>
        """
        sugang_detail = """
        <div class="bbs-wrap view">
          <span id="title">수강신청 점검</span><span id="writer">정보화본부</span><span id="date">2026-10-14</span>
          <div id="note" class="view-txt">토큰 access_token=SUGANG_SECRET 안내</div>
        </div>
        """

        def _fake_detail_fetch(url: str, **kwargs):
            if "www.snu.ac.kr" in url:
                return snunow_detail.encode("utf-8"), {}, url
            if "my.snu.ac.kr" in url:
                return mysnu_detail.encode("utf-8"), {}, url
            return sugang_detail.encode("utf-8"), {}, url

        with mock.patch.object(portal, "_http_fetch", side_effect=_fake_detail_fetch):
            d1 = portal.portal_notices(notice_id="general:100")["notice"]
            self.assertEqual(d1["title"], "장학금 안내")
            self.assertEqual(len(d1["attachments"]), 1)
            self.assertEqual(d1["attachments"][0]["filename"], "안내문.pdf")
            self.assertNotIn("DETAIL_SECRET", d1["content_text"])

            d2 = portal.portal_notices(notice_id="mysnu:27083")["notice"]
            self.assertEqual(d2["title"], "마이스누 점검")
            self.assertNotIn("MYSNU_SECRET", d2["content_text"])

            d3 = portal.portal_notices(notice_id="sugang:6551")["notice"]
            self.assertEqual(d3["title"], "수강신청 점검")
            self.assertNotIn("SUGANG_SECRET", d3["content_text"])

        with self.assertRaises(security.InputValidationError):
            portal.portal_notices(notice_id="../etc/passwd")

    def test_s3_portal_dining_parser_meal_projection_and_date_validation(self) -> None:
        """Stage 3: Dining table parses menus, operating/peak hours, partner `*` rows, and validates dates."""
        dining_html = """
        <table class="menu-table"><tbody>
          <tr>
            <td class="title">학생회관식당 (880-5543)</td>
            <td class="breakfast">참치김치찌개 : 3,000원<br/>※ 운영시간 : 08:00~09:30</td>
            <td class="lunch">제육콩나물찜 : 6,000원<br/>※ 운영시간 : 11:00~14:00<br/>※ 혼잡시간 : 11:50~12:20</td>
            <td class="dinner"></td>
          </tr>
          <tr>
            <td class="title">* 버거운버거 (878-9288)</td>
            <td class="breakfast"></td>
            <td class="lunch">치즈버거 : 5,500원</td>
            <td class="dinner"></td>
          </tr>
        </tbody></table>
        """
        with mock.patch.object(
            portal,
            "_http_fetch",
            return_value=(dining_html.encode("utf-8"), {}, "https://snuco.snu.ac.kr/foodmenu/?date=2026-12-14"),
        ):
            res = portal.portal_dining(date="2026-12-14", query="학생회관", meal="점심")
            self.assertEqual(res["count"], 1)
            c0 = res["cafeterias"][0]
            self.assertEqual(c0["name"], "학생회관식당")
            self.assertEqual(c0["phone"], "880-5543")
            self.assertIn("lunch", c0)
            self.assertNotIn("breakfast", c0)
            self.assertEqual(c0["lunch"]["hours"], "11:00~14:00")
            self.assertEqual(c0["lunch"]["peak_hours"], "11:50~12:20")

        for bad_date in ("2026-02-30", "2026/12/14", "../passwd"):
            with self.assertRaises(security.InputValidationError):
                portal.portal_dining(date=bad_date)

    def test_s3_portal_and_sugang_domain_allowlists_and_4mib_cap(self) -> None:
        """Stage 3: Both `portal` and `sugang` reject off-domain/HTTP redirects and cap responses at 4 MiB."""
        for bad_url in (
            "http://www.snu.ac.kr/academics/resources/calendar",
            "https://evil.example.com/snunow/notice/genernal",
            "https://shine.snu.ac.kr/com/download/noflt/downloadWebFile.action",  # blocked on portal & sugang AJAX
        ):
            with self.assertRaises(security.SecurityPolicyError):
                portal._assert_allowed_portal_url(bad_url)
            with self.assertRaises(security.SecurityPolicyError):
                sugang._assert_sugang_url(bad_url, allow_shine=False)

        class _RedirectEvilResp:
            def geturl(self) -> str:
                return "https://evil.example.com/phish"

            def read(self, n: int = -1) -> bytes:
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class _OversizedResp:
            headers: dict[str, str] = {}

            def geturl(self) -> str:
                return "https://www.snu.ac.kr/academics/resources/calendar"

            def read(self, n: int = -1) -> bytes:
                return b"A" * (portal.MAX_PORTAL_HTTP_BYTES + 1)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        fake_op = mock.MagicMock()
        fake_op.open.return_value = _RedirectEvilResp()
        with mock.patch.object(security, "build_safe_opener", return_value=fake_op):
            with self.assertRaises(security.SecurityPolicyError):
                portal._http_fetch("https://www.snu.ac.kr/academics/resources/calendar")

        fake_op.open.return_value = _OversizedResp()
        with mock.patch.object(security, "build_safe_opener", return_value=fake_op):
            with self.assertRaises(RuntimeError):
                portal._http_fetch("https://www.snu.ac.kr/academics/resources/calendar")

    def test_s3_sugang_search_html_parser_and_seasonal_auto_fallback(self) -> None:
        """Stage 3: `sugang_search` parses enrollment/quota/cart ratios and falls back from seasonal to regular term."""
        sample_srch_html = """
        <div class="search-result-con"><small><em class="fc-orange">1</em>건의 교과목이 검색되었습니다.</small></div>
        <div class="course-info-list">
          <div class="course-info-item">
            <div class="left">
              <input type="hidden" name="openSchyy"      value="2026" />
              <input type="hidden" name="openShtmFg"     value="U000200002" />
              <input type="hidden" name="openDetaShtmFg" value="U000300001" />
              <input type="hidden" name="sbjtNm"         value="인공지능" />
              <input type="hidden" name="sbjtCd"         value="4190.408" />
              <input type="hidden" name="ltNo"           value="001" />
              <input type="hidden" name="sbjtSubhCd"     value="000" />
            </div>
            <div>
              <div class="course-name">[학사] [전선] <strong>인공지능</strong></div>
              <ul class="course-info">
                <li class="txt"><span>테스트교수</span><span>컴퓨터공학부</span><span>4190.408(001)</span></li>
                <li class="txt">
                  <span>수강신청인원/정원(재학생) <em>63/80 (80)</em></span>
                  <span>총수강인원 <em>70</em></span>
                  <span>학점 <em>3</em></span>
                  <span><span>화(15:30~16:45) 목(15:30~16:45)</span></span>
                </li>
                <li class="state"><span title="외국어강의"></span></li>
              </ul>
              <div class="course-icons"><span class="carts"><em title="장바구니"></em>111</span></div>
            </div>
          </div>
        </div>
        """
        empty_html = '<div class="search-result-con"><small><em class="fc-orange">0</em>건</small></div>'

        def _fake_sugang_fetch(path: str, *, form=None, is_ajax: bool = False, timeout: float = 15.0):
            if "cc100ajax.action" in path:
                return json.dumps(
                    {"currSchyy": "2026", "currShtmFg": "U000200002", "currDetaShtmFg": "U000300002"}
                ).encode("utf-8")
            if (form or {}).get("srchOpenShtm") == "U000200002U000300002":
                return empty_html.encode("utf-8")
            return sample_srch_html.encode("utf-8")

        with mock.patch.object(sugang, "_sugang_fetch", side_effect=_fake_sugang_fetch):
            # Omitted semester -> auto falls back from 겨울학기 to the next regular term (2027 1학기 here)
            res = sugang.sugang_search("4190.408")
            self.assertEqual((res["year"], res["semester_label"]), (2027, "1학기"))
            self.assertEqual(res["auto_fallback_from_seasonal"], "겨울학기")
            self.assertEqual(res["count"], 1)
            c0 = res["courses"][0]
            self.assertEqual(c0["enrolled"], 63)
            self.assertEqual(c0["quota"], 80)
            self.assertEqual(c0["remaining_seats"], 17)
            self.assertEqual(c0["cart_count"], 111)
            self.assertEqual(c0["competition_ratio"], 1.39)

            # Explicit `semester="winter"` -> strictly returns 0 without fallback
            res_win = sugang.sugang_search("4190.408", semester="winter")
            self.assertEqual(res_win["semester_label"], "겨울학기")
            self.assertEqual(res_win["count"], 0)
            self.assertNotIn("auto_fallback_from_seasonal", res_win)

    def test_s3_sugang_syllabus_grading_primo_linkage_and_zero_int_fields(self) -> None:
        """Stage 3: `sugang_syllabus` handles integer `0` empty lists, extracts Primo `record_id`, and strips size suffixes."""
        srch_stub = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 63,
                    "quota": 80,
                    "current_student_quota": 80,
                    "remaining_seats": 17,
                    "total_enrolled": 70,
                    "cart_count": 111,
                    "competition_ratio": 1.39,
                    "is_full": False,
                }
            ],
        }

        def _fake_ajax(path: str, form: dict):
            if "cc101ajax" in path:
                return {
                    "ltTime": ["화(15:30~16:45)"],
                    "ltRoom": ["302-208"],
                    "SCOR": {"tlsnRcnt": 70},
                    "LISTTAB01": {
                        "sbjtCd": "4190.408",
                        "ltNo": "001",
                        "sbjtNm": "인공지능",
                        "univsKorNm": "공과대학",
                        "departmentKorNm": "컴퓨터공학부",
                        "openPnt": 3,
                        "mrksGvMthd": "A~F",
                        "profNm": "테스트교수",
                        "tlsnAplyCapaCnt": 80,
                        "openLtRemk": "1~4일차 주전공만",
                    },
                }
            if "cc107ajax" in path:
                return {"LISTTAB02": {"sbjtSmryCtnt": "인공지능 기초 및 응용"}}
            return {
                "LISTTAB03": {
                    "mrksRelevalYnNm": "상대평가",
                    "profEmail": "prof.example@test.invalid",
                    "genrAiUtlzKorCtnt": "학습 보조 활용 가능",
                },
                "LISTTAB03_LIST_MRKS": {"mid": 30, "final": 30, "homeWork": 40, "homeWorkRemk": "과제 4회"},
                "LISTTAB03_LIST_WEEK_PLAN": 0,  # real server returns integer 0 when empty!
                "LISTTAB03_LIST_TEACHM_BOOK": [
                    {
                        "ltTeachmFgNm": "교재",
                        "ltTeachmNm": "Artificial Intelligence: A Modern Approach",
                        "librryPosessYn": "Y",
                        "ltTeachmLibrryUrl": "https://snu-primo.hosted.exlibrisgroup.com/permalink/f/1l6eo7m/82SNU_INST0000000001",
                    }
                ],
                "LISTTAB03_LIST_ATTACH": [
                    {
                        "korFileNm": "2026_CSE_AI.pdf (112.13KB)",
                        "korAttachNo": "00000000-0000-4000-8000-000000000001",
                        "korAttachDetaNo": 0,
                        "engFileNm": "../evil.pdf (10KB)",
                        "engAttachNo": "../invalid_uuid",
                        "engAttachDetaNo": 0,
                    }
                ],
            }

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_stub),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_fake_ajax),
        ):
            syl = sugang.sugang_syllabus("4190.408")
            self.assertEqual(syl["course"]["title"], "인공지능")
            self.assertEqual(len(syl["grading"]), 3)
            self.assertEqual(syl["weekly_plan"], [])
            # an empty section is named, not silently left out
            self.assertIn("주차별 강의계획", syl["not_provided"])
            self.assertNotIn("성적비중", syl["not_provided"])
            self.assertIn("첨부 강의계획서 파일", syl["not_provided_note"])
            self.assertEqual(syl["textbooks"][0]["library_record_id"], "82SNU_INST0000000001")
            self.assertEqual(len(syl["attachments"]), 1)
            self.assertEqual(syl["attachments"][0]["filename"], "2026_CSE_AI.pdf")
            self.assertEqual(syl["attachments"][0]["size_label"], "112.13KB")

    def test_s3_sugang_disambiguation_and_seats_section_cap(self) -> None:
        """Stage 3: Ambiguous title keywords raise `InputValidationError`; `sugang_seats` caps detail AJAX calls."""
        many_sections = [
            {
                "year": 2026,
                "semester_code": "U000200002U000300001",
                "semester_label": "2학기",
                "course_code": "L0440.000600",
                "section": f"{i:03d}",
                "sub_code": "000",
                "title": "대학 글쓰기 1",
                "degree": "학사",
                "classification": "교양",
                "professor": f"교수{i}",
                "department": "기초교육원",
                "credits": 2,
                "schedule": "월(10:00~11:50)",
                "enrolled": 18,
                "quota": 20,
                "current_student_quota": 20,
                "remaining_seats": 2,
                "total_enrolled": 18,
                "cart_count": 25,
                "competition_ratio": 1.25,
                "is_full": False,
                "flags": [],
            }
            for i in range(1, 15)
        ]
        srch_many = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": many_sections,
        }
        ajax_calls = 0

        def _count_ajax(path: str, form: dict):
            nonlocal ajax_calls
            ajax_calls += 1
            return {"ltRoom": ["8-101"], "LISTTAB01": {"openLtRemk": "제한 없음"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_many),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_count_ajax),
        ):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("대학 글쓰기 1")

            seats = sugang.sugang_seats("L0440.000600")
            self.assertTrue(seats["truncated"])
            self.assertEqual(seats["count"], sugang.MAX_SEAT_DETAIL_SECTIONS)
            self.assertEqual(ajax_calls, sugang.MAX_SEAT_DETAIL_SECTIONS)

    def test_s3_sugang_download_access_tier_magic_bytes_and_signed_url(self) -> None:
        """Stage 3: `sugang_download` is blocked in `public` mode, enforces `%PDF-` / HTTP 206 / length checks, and signs files."""
        r_pub = mcp_server.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {"name": "sugang_download", "arguments": {"course": "4190.408"}},
            },
            access_mode="public",
        )
        assert r_pub is not None
        self.assertEqual(r_pub["error"]["code"], -32602)

        fake_syl = {
            "ok": True,
            "course": {
                "course_code": "4190.408",
                "section": "001",
                "title": "인공지능",
                "year": 2026,
                "semester_label": "2학기",
            },
            "attachments": [
                {
                    "lang": "ko",
                    "filename": "[AI]2026_Syllabus.pdf",
                    "size_label": "10KB",
                    "attach_no": "00000000-0000-4000-8000-000000000001",
                    "detail_no": 0,
                    "download_url": "https://shine.snu.ac.kr/com/download/noflt/downloadWebFile.action?cscLocale=ko_KR&attcFileNo=00000000-0000-4000-8000-000000000001&attcFileDetaNo=0",
                }
            ],
        }
        pdf_bytes = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"

        class _FakeShineResp:
            def __init__(self, body: bytes, *, status: int = 200, ctype: str = "application/octet", cl: str | None = None):
                self.status = status
                self._buf = body
                self._pos = 0
                self.headers = {"Content-Type": ctype}
                if cl is not None:
                    self.headers["Content-Length"] = cl

            def geturl(self) -> str:
                return fake_syl["attachments"][0]["download_url"]

            def read(self, n: int = -1) -> bytes:
                if self._pos >= len(self._buf):
                    return b""
                end = len(self._buf) if n < 0 else min(len(self._buf), self._pos + n)
                chunk = self._buf[self._pos : end]
                self._pos = end
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        fake_op = mock.MagicMock()
        with (
            mock.patch.object(sugang, "sugang_syllabus", return_value=fake_syl),
            mock.patch.object(security, "build_safe_opener", return_value=fake_op),
        ):
            # Reject HTTP 206
            fake_op.open.return_value = _FakeShineResp(pdf_bytes, status=206)
            with self.assertRaises(RuntimeError):
                sugang.sugang_download("4190.408")

            # Reject HTML masquerading as PDF
            fake_op.open.return_value = _FakeShineResp(b"<html>Error</html>", ctype="text/html")
            with self.assertRaises(RuntimeError):
                sugang.sugang_download("4190.408")

            # Reject truncated Content-Length
            fake_op.open.return_value = _FakeShineResp(pdf_bytes, cl=str(len(pdf_bytes) + 50))
            with self.assertRaises(RuntimeError):
                sugang.sugang_download("4190.408")

            # Valid PDF download + remote signed URL generation
            fake_op.open.return_value = _FakeShineResp(pdf_bytes, cl=str(len(pdf_bytes)))
            dl_ok = sugang.sugang_download("4190.408")
            self.assertTrue(dl_ok["is_pdf"])
            self.assertTrue(Path(dl_ok["pdf_path"]).exists())
            rem = mcp_server.sanitize_remote_result(
                dl_ok,
                base_url="https://snu.example.com",
                file_secret="hmac_test_secret",
                include_openai_files=True,
            )
            self.assertIn("pdf_download_url", rem)
            self.assertIn("openaiFileResponse", rem)
            self.assertNotIn("pdf_path", rem)

    def test_s3_cli_portal_and_sugang_commands(self) -> None:
        """Stage 3: CLI subcommands for `snu portal` and `snu sugang` execute cleanly in both human and `--json` modes."""
        import io

        buf = io.StringIO()
        with (
            mock.patch.object(
                portal,
                "portal_calendar",
                return_value={
                    "ok": True,
                    "academic_year": 2026,
                    "academic_year_label": "2026학년도",
                    "month_filter": 3,
                    "query": "",
                    "total_events": 1,
                    "count": 1,
                    "events": [
                        {
                            "academic_year": 2026,
                            "calendar_year": 2026,
                            "month": 3,
                            "month_label": "3월",
                            "date_label": "03(화)",
                            "start_date": "2026-03-03",
                            "title": "제1학기 개강",
                        }
                    ],
                },
            ),
            mock.patch.object(
                portal,
                "portal_dining",
                return_value={
                    "ok": True,
                    "date": "2026-12-14",
                    "day_name": "월요일",
                    "meal_filter": "all",
                    "query": "",
                    "count": 1,
                    "open_count": 1,
                    "cafeterias": [
                        {
                            "name": "학생회관식당",
                            "phone": "880-5543",
                            "is_partner_or_snack": False,
                            "breakfast": {"available": False, "menus": [], "hours": "", "peak_hours": "", "notes": [], "text": ""},
                            "lunch": {"available": True, "menus": ["제육 : 6,000원"], "hours": "11:00~14:00", "peak_hours": "", "notes": [], "text": "제육"},
                            "dinner": {"available": False, "menus": [], "hours": "", "peak_hours": "", "notes": [], "text": ""},
                            "has_any_menu": True,
                        }
                    ],
                },
            ),
            mock.patch.object(
                sugang,
                "sugang_seats",
                return_value={
                    "ok": True,
                    "year": 2026,
                    "semester_code": "U000200002U000300001",
                    "semester_label": "2학기",
                    "query": "4190.408",
                    "count": 1,
                    "open_sections_count": 1,
                    "truncated": False,
                    "sections": [
                        {
                            "course_code": "4190.408",
                            "section": "001",
                            "title": "인공지능",
                            "professor": "테스트교수",
                            "department": "컴퓨터공학부",
                            "degree": "학사",
                            "classification": "전선",
                            "credits": 3,
                            "schedule": "화(15:30~16:45)",
                            "classrooms": ["302-208"],
                            "enrolled": 63,
                            "quota": 80,
                            "current_student_quota": 80,
                            "remaining_seats": 17,
                            "total_enrolled": 70,
                            "cart_count": 111,
                            "competition_ratio": 1.39,
                            "is_full": False,
                            "flags": [],
                            "restrictions": "1~4일차 주전공만",
                        }
                    ],
                },
            ),
            mock.patch.object(sys, "stdout", buf),
        ):
            self.assertEqual(cli.main(["portal", "calendar", "--month", "3"]), 0)
            self.assertEqual(cli.main(["portal", "dining"]), 0)
            self.assertEqual(cli.main(["sugang", "seats", "4190.408"]), 0)
            self.assertEqual(cli.main(["sugang", "seats", "4190.408", "--json"]), 0)
        rendered = buf.getvalue()
        self.assertIn("제1학기 개강", rendered)
        self.assertIn("학생회관식당", rendered)
        self.assertIn("여석 17석", rendered)

    def test_s3_html_parsers_linear_time_on_large_unclosed_inputs(self) -> None:
        """Stage 3: All `portal` and `sugang` `HTMLParser` classes process 50KB pathological HTML linearly (< 200ms)."""
        noisy_html = ("<div><span><table><tr><td class='title col-title breakfast'>" * 900) + "끝"
        elapsed_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            portal.parse_academic_calendar_html(noisy_html, fallback_year=2026)
            portal.parse_snuco_dining_html(noisy_html)
            sugang.parse_sugang_search_html(noisy_html)
            p_sn = portal._SnunowListParser("general", "일반공지")
            p_sn.feed(noisy_html)
            p_sg = portal._SugangNoticeListParser()
            p_sg.feed(noisy_html)
            elapsed_ms = min(elapsed_ms, (time.perf_counter() - t0) * 1000.0)
        self.assertLess(elapsed_ms, 200.0)

    def test_s3_r1_h01_redirect_intermediate_body_bounded_across_all_30x_codes(self) -> None:
        """Stage 3 Round 1 H-01: 301/302/303/307/308 intermediate bodies never call unbounded `fp.read()` and abort >64KiB."""
        for code in (301, 302, 303, 307, 308):
            read_args: list[int | None] = []
            closed_flags: list[bool] = []

            class _Oversized30xStream:
                def read(self, amt: int | None = None) -> bytes:
                    read_args.append(amt)
                    return b"X" * (security.MAX_REDIRECT_BODY_BYTES + 10)

                def close(self) -> None:
                    closed_flags.append(True)

            handler = security.SafeRedirectHandler(require_https=True, allowed_hosts={"www.snu.ac.kr"})
            handler.parent = mock.MagicMock()
            req = urllib.request.Request("https://www.snu.ac.kr/snunow/notice/genernal")
            hdrs = {"location": "https://www.snu.ac.kr/snunow/notice/genernal?page=2"}
            method_fn = getattr(handler, f"http_error_{code}")
            with mock.patch.object(security, "validate_external_url", side_effect=lambda u: u):
                with self.assertRaises(RuntimeError):
                    method_fn(req, _Oversized30xStream(), code, "Redirect", hdrs)
            self.assertEqual(read_args, [security.MAX_REDIRECT_BODY_BYTES + 1])
            self.assertTrue(closed_flags)

    def test_s3_r1_m01_redirect_host_allowlist_enforced_before_next_connection(self) -> None:
        """Stage 3 Round 1 M-01: Off-allowlist redirect targets are blocked BEFORE `parent.open()` connects."""
        handler = security.SafeRedirectHandler(require_https=True, allowed_hosts={"www.snu.ac.kr"})
        handler.parent = mock.MagicMock()
        fp_mock = mock.MagicMock()
        req = urllib.request.Request("https://www.snu.ac.kr/academics/resources/calendar")
        with mock.patch.object(security, "validate_external_url", side_effect=lambda u: u):
            with self.assertRaises(security.SecurityPolicyError):
                handler.http_error_302(
                    req,
                    fp_mock,
                    302,
                    "Found",
                    {"location": "https://external.example.org/landing"},
                )
        handler.parent.open.assert_not_called()
        fp_mock.close.assert_called()

    def test_s3_r1_m02_and_m03_csrftoken_masking_and_search_cookie_origin_guard(self) -> None:
        """Stage 3 Round 1 M-02 & M-03: `CSRFToken`/`_csrf` masked everywhere; cross-origin cookies never replayed."""
        for u in (
            "https://www.snu.ac.kr/snunow/notice/genernal?CSRFToken=CSRF_SECRET&q=test",
            "https://www.snu.ac.kr/snunow/notice/genernal%3FCSRFToken%3DCSRF_SECRET",
            "https://www.snu.ac.kr/a?_csrf=CSRF_SECRET&xsrf_token=CSRF_SECRET",
        ):
            self.assertNotIn("CSRF_SECRET", security.sanitize_url_for_remote(u), msg=u)
        html_msg = '<a href="https://www.snu.ac.kr/snunow/notice/genernal?CSRFToken=CSRF_SECRET&amp;q=1">공지</a>'
        rem = mcp_server.sanitize_remote_result(
            {"content": etl.strip_html(html_msg), "url": "https://www.snu.ac.kr/?CSRFToken=CSRF_SECRET"},
            base_url="https://snu.example.com",
        )
        self.assertNotIn("CSRF_SECRET", json.dumps(rem, ensure_ascii=False))

        # M-03: If initial board fetch somehow returned a different final_url origin, cookies & CSRFToken are NOT replayed
        mismatched_html = '<form><input type="hidden" name="CSRFToken" value="LEAK_CSRF" /></form>'
        calls: list[str] = []

        def _fake_mismatched(url: str, **kwargs):
            calls.append(url)
            return (
                mismatched_html.encode("utf-8"),
                {"set-cookie": ["JSESSIONID=OTHER_HOST_SID; Path=/"]},
                "https://my.snu.ac.kr/login.jsp",
            )

        with mock.patch.object(portal, "_http_fetch", side_effect=_fake_mismatched):
            items = portal._fetch_snunow_board_notices("general", query="안내")
            self.assertEqual(items, [])
            self.assertEqual(len(calls), 1)

    def test_s3_r1_m04_etl_strip_html_strictly_linear_scaling(self) -> None:
        """Stage 3 Round 1 M-04: `etl.strip_html` runs in linear `O(n)` time on unclosed tags & `<script>` sequences."""
        for builder in (
            lambda k: "<li attr='x' " * k,
            lambda k: "<script>" * k,
            lambda k: "<script>" + ("</script " * k),
            lambda k: "<div class='a'" * k,
        ):
            # Warmup (~1.5k..16k chars matching 4k -> 8k -> 16k scaling check); use best-of-5 samples to avoid CI VM quantum jitter
            s_warm = builder(100)
            s_4k = builder(300)
            s_16k = builder(1200)
            etl.strip_html(s_warm)
            t_4k = max(
                0.0002,
                min(
                    (lambda t0: (etl.strip_html(s_4k), time.perf_counter() - t0)[1])(time.perf_counter())
                    for _ in range(7)
                ),
            )
            t_16k = min(
                (lambda t0: (etl.strip_html(s_16k), time.perf_counter() - t0)[1])(time.perf_counter())
                for _ in range(7)
            )

            self.assertLess(t_16k * 1000.0, 50.0)
            # Linear input growth is 4x; quadratic would be ~16x. 12x leaves room for shared CI VM jitter.
            self.assertLess(t_16k / t_4k, 12.0)

        # Functional parity checks for normal HTML, `< 5`, `<script>`, `<li>`, `<br>`
        self.assertEqual(
            etl.strip_html("<script>var a = 1 < 2;</script><p>x < 5<br>둘째줄</p><ul><li>항목</li></ul>"),
            "x < 5\n둘째줄\n- 항목",
        )

    def test_s3_r1_m05_unparsed_seats_none_zero_quota_and_seat_detail_failure(self) -> None:
        """Stage 3 Round 1 M-05: Unparsed quota is `None` (excluded from `available_only`); `sugang_seats` reports `partial`."""
        html_two = """
        <div class="course-info-list">
          <div class="course-info-item">
            <input type="hidden" name="openSchyy" value="2026" />
            <input type="hidden" name="openShtmFg" value="U000200002" />
            <input type="hidden" name="openDetaShtmFg" value="U000300001" />
            <input type="hidden" name="sbjtNm" value="미확인강좌" />
            <input type="hidden" name="sbjtCd" value="100.101" />
            <input type="hidden" name="ltNo" value="001" />
            <ul class="course-info"><li class="txt"><span>테스트교수</span><span>학과</span></li></ul>
          </div>
          <div class="course-info-item">
            <input type="hidden" name="openSchyy" value="2026" />
            <input type="hidden" name="openShtmFg" value="U000200002" />
            <input type="hidden" name="openDetaShtmFg" value="U000300001" />
            <input type="hidden" name="sbjtNm" value="정원0강좌" />
            <input type="hidden" name="sbjtCd" value="100.102" />
            <input type="hidden" name="ltNo" value="001" />
            <ul class="course-info">
              <li class="txt"><span>테스트교수</span><span>학과</span></li>
              <li class="txt"><span>수강신청인원/정원(재학생) <em>0/0 (0)</em></span></li>
            </ul>
          </div>
        </div>
        """
        _, parsed = sugang.parse_sugang_search_html(html_two)
        self.assertIsNone(parsed[0]["quota"])
        self.assertIsNone(parsed[0]["remaining_seats"])
        self.assertEqual(parsed[1]["quota"], 0)
        self.assertEqual(parsed[1]["remaining_seats"], 0)
        self.assertTrue(parsed[1]["is_full"])

        with (
            mock.patch.object(
                sugang,
                "_resolve_year_and_semester",
                return_value=(2026, "U000200002", "U000300001", "2학기", True),
            ),
            mock.patch.object(sugang, "_sugang_fetch", return_value=html_two.encode("utf-8")),
        ):
            avail_res = sugang.sugang_search("강좌", semester="2", available_only=True)
            self.assertEqual(avail_res["count"], 0)

        with (
            mock.patch.object(
                sugang,
                "sugang_search",
                return_value={
                    "ok": True,
                    "year": 2026,
                    "semester_code": "U000200002U000300001",
                    "semester_label": "2학기",
                    "courses": [parsed[0]],
                },
            ),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=RuntimeError("cc101 down")),
        ):
            st = sugang.sugang_seats("100.101", semester="2")
            self.assertTrue(st["partial"])
            self.assertEqual(st["detail_errors_count"], 1)
            self.assertEqual(st["open_sections_count"], 0)
            self.assertEqual(st["unknown_seats_count"], 1)
            self.assertFalse(st["sections"][0]["restrictions_available"])
            self.assertIsNone(st["sections"][0]["restrictions"])

    def test_s3_r1_m06_and_l05_syllabus_path_isolation_signed_url_retention_and_lang_error(self) -> None:
        """Stage 3 Round 1 M-06 & L-05: Semesters/attachments never collide; identical re-download keeps signed URL valid."""
        pdf_bytes = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"

        def _make_syl(sem_code: str, sem_lbl: str, att_uuid: str) -> dict:
            return {
                "ok": True,
                "course": {
                    "course_code": "4190.408",
                    "section": "001",
                    "title": "인공지능",
                    "year": 2026,
                    "semester_code": sem_code,
                    "semester_label": sem_lbl,
                },
                "attachments": [
                    {
                        "lang": "ko",
                        "filename": "자료.pdf",
                        "size_label": "10KB",
                        "attach_no": att_uuid,
                        "detail_no": 0,
                        "download_url": f"https://shine.snu.ac.kr/com/download/noflt/downloadWebFile.action?cscLocale=ko_KR&attcFileNo={att_uuid}&attcFileDetaNo=0",
                    }
                ],
            }

        class _Resp:
            status = 200
            headers = {"Content-Type": "application/octet", "Content-Length": str(len(pdf_bytes))}

            def __init__(self, url: str) -> None:
                self._url = url
                self._done = False

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                if self._done:
                    return b""
                self._done = True
                return pdf_bytes

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        syl_s1 = _make_syl("U000200001U000300001", "1학기", "00000000-0000-4000-8000-000000000011")
        syl_s2 = _make_syl("U000200002U000300001", "2학기", "00000000-0000-4000-8000-000000000022")

        fake_op = mock.MagicMock()
        with mock.patch.object(security, "build_safe_opener", return_value=fake_op):
            with mock.patch.object(sugang, "sugang_syllabus", return_value=syl_s1):
                # L-05: Requesting missing `lang="en"` raises InputValidationError instead of silent fallback
                with self.assertRaises(security.InputValidationError):
                    sugang.sugang_download("4190.408", lang="en")

                fake_op.open.side_effect = lambda req, timeout=30: _Resp(req.full_url)
                dl1 = sugang.sugang_download("4190.408")
                exp_ts = int(time.time()) + 3600
                signed = mcp_server.sign_media_file(Path(dl1["pdf_path"]), "secret_k", exp_ts)
                assert signed is not None
                rel1, sig1 = signed

                # Re-downloading identical attachment preserves `mtime_ns` and existing signed link
                time.sleep(0.01)
                dl1_again = sugang.sugang_download("4190.408")
                self.assertEqual(dl1["pdf_path"], dl1_again["pdf_path"])
                self.assertIsNotNone(mcp_server.verify_media_signature(rel1, str(exp_ts), sig1, "secret_k"))

            with mock.patch.object(sugang, "sugang_syllabus", return_value=syl_s2):
                dl2 = sugang.sugang_download("4190.408")
                self.assertNotEqual(dl1["pdf_path"], dl2["pdf_path"])
                self.assertTrue(Path(dl1["pdf_path"]).exists())
                self.assertTrue(Path(dl2["pdf_path"]).exists())

    def test_s3_r1_m07_and_n03_seasonal_page2_no_fallback_prof_filter_and_space_section(self) -> None:
        """Stage 3 Round 1 M-07 & N-03: Page 2 empty result on non-empty winter term stays on winter; prof filter enforced."""
        self.assertEqual(sugang._parse_course_spec("4190.408 2"), ("4190.408", "002", True))
        self.assertEqual(sugang._parse_course_spec("4190.408(1)"), ("4190.408", "001", True))
        self.assertEqual(sugang._parse_course_spec("4190.408-03"), ("4190.408", "003", True))

        winter_page2_empty = '<div class="search-result-con"><small><em class="fc-orange">10</em>건</small></div>'

        def _fake_fetch(path: str, *, form=None, is_ajax: bool = False, timeout: float = 15.0):
            if "cc100ajax.action" in path:
                return json.dumps(
                    {"currSchyy": "2026", "currShtmFg": "U000200002", "currDetaShtmFg": "U000300002"}
                ).encode("utf-8")
            if (form or {}).get("srchOpenShtm") != "U000200002U000300002":
                raise AssertionError("Should NOT fall back to 2nd semester when winter total=10 on page 2!")
            return winter_page2_empty.encode("utf-8")

        with mock.patch.object(sugang, "_sugang_fetch", side_effect=_fake_fetch):
            p2 = sugang.sugang_search("스키", page=2)
            self.assertEqual(p2["semester_label"], "겨울학기")
            self.assertEqual(p2["total"], 10)
            self.assertEqual(p2["count"], 0)
            self.assertNotIn("auto_fallback_from_seasonal", p2)

        with mock.patch.object(
            sugang,
            "sugang_search",
            return_value={
                "ok": True,
                "year": 2026,
                "semester_code": "U000200002U000300001",
                "semester_label": "2학기",
                "courses": [],
            },
        ):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("4190.408", professor="없는교수")

    def test_s3_r1_l01_l02_l03_l04_l06_low_findings_regression(self) -> None:
        """Stage 3 Round 1 L-01, L-02, L-03, L-04, L-06: Meal-scoped search, mysnu JSON error, Jan rollover, decimal weights, finite JSON."""
        # L-01: Breakfast-only menu must NOT match `meal="lunch"` search
        dining_html = """
        <table class="menu-table"><tbody><tr>
          <td class="title">학생회관식당 (880-5543)</td>
          <td class="breakfast">참치김치찌개 : 3,000원</td>
          <td class="lunch">돈까스 : 6,000원</td>
          <td class="dinner"></td>
        </tr></tbody></table>
        """
        with mock.patch.object(
            portal,
            "_http_fetch",
            return_value=(dining_html.encode("utf-8"), {}, "https://snuco.snu.ac.kr/foodmenu/?date=2026-12-14"),
        ):
            self.assertEqual(portal.portal_dining(date="2026-12-14", query="참치김치찌개", meal="lunch")["count"], 0)
            self.assertEqual(portal.portal_dining(date="2026-12-14", query="참치김치찌개", meal="breakfast")["count"], 1)

        # L-02: Malformed mySNU JSON raises RuntimeError (and marks `partial=True` in `category="all"`)
        with mock.patch.object(portal, "_http_fetch", return_value=(b"{not-json", {}, "https://my.snu.ac.kr/sp/login/noti/view")):
            with self.assertRaises(RuntimeError):
                portal.portal_notices(category="mysnu")

        # L-03: Jan/Feb-only academic calendar response still rolls over to `academic_year + 1`
        jan_only_html = """
        <div class="this-year"><h3>2026학년도</h3></div>
        <div class="calendar-wrap"><div class="work-wrap">
          <div class="month"><span class="month-text">1월</span></div>
          <div class="work"><p class="day">15(금)</p><p class="desc">동계 종강</p></div>
        </div></div>
        """
        ay, evs = portal.parse_academic_calendar_html(jan_only_html, fallback_year=2026)
        self.assertEqual(ay, 2026)
        self.assertEqual(evs[0]["calendar_year"], 2027)
        self.assertEqual(evs[0]["start_date"], "2027-01-15")

        # L-04: Decimal string grading weight `"12.5"` preserved
        gr = sugang._extract_grading_breakdown({"mid": "12.5", "final": "87.5"})
        self.assertEqual([(g["component"], g["weight_percent"]) for g in gr], [("midterm", 12.5), ("final", 87.5)])

        # L-06: Non-finite floats rejected in JSON responses and sanitized to None in output
        with mock.patch.object(sugang, "_sugang_fetch", return_value=b'{"x": 1e9999}'):
            with self.assertRaises(RuntimeError):
                sugang._sugang_post_json("/sugang/cc/cc101ajax.action", {})
        san = security.deep_sanitize_output({"finite": 1.5, "inf": float("inf"), "nan": float("nan")})
        self.assertEqual(san, {"finite": 1.5, "inf": None, "nan": None})
        self.assertEqual(json.loads(json.dumps(san, allow_nan=False))["inf"], None)

    def test_s3_r2_m07_professor_mismatch_and_maintenance_html_no_fallback(self) -> None:
        """Stage 3 Round 2 M-07: Enforce `professor` match on search/syllabus/seats and block seasonal fallback on maintenance HTML."""
        srch_with_wrong_prof = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "테스트교수",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 63,
                    "quota": 80,
                    "current_student_quota": 80,
                    "remaining_seats": 17,
                    "total_enrolled": 70,
                    "cart_count": 111,
                    "competition_ratio": 1.39,
                    "is_full": False,
                    "flags": [],
                }
            ],
        }
        with mock.patch.object(sugang, "sugang_search", return_value=srch_with_wrong_prof):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("4190.408", professor="다른교수")
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_seats("4190.408", professor="다른교수")

        # Maintenance / busy-time HTML without `<em class="fc-orange">0</em>` must NOT trigger seasonal fallback
        maint_html = "<html><body><h1>서버 점검 안내</h1><p>수강신청 점검 시간입니다.</p></body></html>"

        def _fake_maint_fetch(path: str, *, form=None, is_ajax: bool = False, timeout: float = 15.0):
            if "cc100ajax.action" in path:
                return json.dumps(
                    {"currSchyy": "2026", "currShtmFg": "U000200002", "currDetaShtmFg": "U000300002"}
                ).encode("utf-8")
            if (form or {}).get("srchOpenShtm") != "U000200002U000300002":
                raise AssertionError("Should NOT fall back from winter to 2nd semester on maintenance HTML!")
            return maint_html.encode("utf-8")

        with mock.patch.object(sugang, "_sugang_fetch", side_effect=_fake_maint_fetch):
            res_m = sugang.sugang_search("4190.408")
            self.assertEqual(res_m["semester_label"], "겨울학기")
            self.assertNotIn("auto_fallback_from_seasonal", res_m)

    def test_s3_r2_m01_jsonrpc_request_id_never_mutated_on_stdio_or_http(self) -> None:
        """Stage 3 Round 2 R2-M-01: JSON-RPC 2.0 `id` strings containing `?code=...` or paths are returned verbatim."""
        tricky_id = "https://example.org/?code=alpha&token=req_corr_id_42"

        proc = subprocess.Popen(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "snu"), "mcp", "--access-mode", "public"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(os.environ, SNU_DATA_DIR=self._tmp.name),
        )
        req_line = json.dumps({"jsonrpc": "2.0", "id": tricky_id, "method": "ping"}).encode("utf-8") + b"\n"
        out_b, err_b = proc.communicate(req_line, timeout=10)
        self.assertEqual(proc.returncode, 0, msg=err_b.decode("utf-8", "replace"))
        stdio_resp = json.loads(out_b.decode("utf-8").strip())
        self.assertEqual(stdio_resp["id"], tricky_id)

        sec = mcp_server.get_or_create_connector_secrets()
        base, _ = self._start_test_server(require_auth=True, access_mode="public")
        http_req = urllib.request.Request(
            f"{base}/mcp",
            data=req_line,
            headers={"Authorization": f"Bearer {sec['bearer_token']}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(http_req, timeout=5) as r:
            http_resp = json.loads(r.read().decode("utf-8"))
        self.assertEqual(http_resp["id"], tricky_id)

    def test_s3_r2_l01_html_style_and_script_with_trailing_slash_attribute_stripped(self) -> None:
        """Stage 3 Round 2 R2-L-01: `<style data-path=/assets/>...</style>` and `<script src=/x/ />...</script>` never leak body."""
        self.assertEqual(
            etl.strip_html("<p>공지</p><style data-path=/assets/>p {color:red}</style><p>본문</p>"),
            "공지\n본문",
        )
        self.assertEqual(
            etl.strip_html("<p>앞</p><script data-dir=/js/>alert('x')</script><p>뒤</p>"),
            "앞\n뒤",
        )

    def test_s3_r3_m07_final_professor_consistency_across_tab01_tab03_and_seats(self) -> None:
        """Stage 3 Round 3 M-07: Validate final `course['professor']` (`LISTTAB03`) and prevent cross-instructor `sugang_seats` merge."""
        srch_row = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "테스트교수",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 63,
                    "quota": 80,
                    "current_student_quota": 80,
                    "remaining_seats": 17,
                    "total_enrolled": 70,
                    "cart_count": 111,
                    "competition_ratio": 1.39,
                    "is_full": False,
                    "flags": [],
                }
            ],
        }

        def _tab01_blank_tab03_other(path: str, form: dict):
            if "cc101ajax" in path:
                return {"LISTTAB01": {"sbjtCd": "4190.408", "ltNo": "001", "sbjtNm": "인공지능", "profNm": ""}}
            if "cc107ajax" in path:
                return {"LISTTAB02": {}}
            return {"LISTTAB03": {"profNm": "다른교수"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_row),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_tab01_blank_tab03_other),
        ):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("4190.408", professor="테스트교수")

        # In `sugang_seats`: detail professor mismatch excludes section when `professor` filter is set,
        # and marks `partial=True` / `restrictions_available=False` instead of merging when no filter is set.
        def _tab01_conflicting_prof(path: str, form: dict):
            return {"ltRoom": ["999-101"], "LISTTAB01": {"profNm": "다른교수", "openLtRemk": "다른교수 제한"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_row),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_tab01_conflicting_prof),
        ):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_seats("4190.408", professor="테스트교수")

            st_conflict = sugang.sugang_seats("4190.408")
            self.assertTrue(st_conflict["partial"])
            self.assertFalse(st_conflict["sections"][0]["restrictions_available"])
            self.assertIsNone(st_conflict["sections"][0]["restrictions"])

    def test_s3_r3_l01_custom_hyphenated_html_tags_preserve_body(self) -> None:
        """Stage 3 Round 3 R3-L-01: Custom tags like `<style-card>` and `<script-card>` never eat body up to `</style>`."""
        self.assertEqual(
            etl.strip_html("<style-card data-path=/assets/>본문</style-card><style>숨김</style>뒤"),
            "본문 뒤",
        )
        self.assertEqual(
            etl.strip_html("<script-card data-path=/js/>앞본문</script-card><script>숨김()</script>끝"),
            "앞본문 끝",
        )

    def test_s3_r4_m07_prefix_professor_names_never_merge_restrictions(self) -> None:
        """Stage 3 Round 4 M-07: Prefix-overlapping names (`이진` vs `이진우`) never merge restrictions; `(대표교수)` suffix matches."""
        self.assertTrue(sugang._professors_same_person("테스트교수", "테스트교수 (대표교수)"))
        self.assertFalse(sugang._professors_same_person("이진", "이진우"))
        self.assertFalse(sugang._professors_same_person("이진", "이진우 (대표교수)"))

        srch_prefix = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "이진",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 63,
                    "quota": 80,
                    "current_student_quota": 80,
                    "remaining_seats": 17,
                    "total_enrolled": 70,
                    "cart_count": 111,
                    "competition_ratio": 1.39,
                    "is_full": False,
                    "flags": [],
                }
            ],
        }

        def _detail_other_prefix_prof(path: str, form: dict):
            return {"ltRoom": ["302-208"], "LISTTAB01": {"sbjtCd": "4190.408", "ltNo": "001", "profNm": "이진우", "openLtRemk": "이진우 전용 제한"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_prefix),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_detail_other_prefix_prof),
        ):
            st_no_filter = sugang.sugang_seats("4190.408")
            self.assertTrue(st_no_filter["partial"])
            self.assertFalse(st_no_filter["sections"][0]["restrictions_available"])
            self.assertIsNone(st_no_filter["sections"][0]["restrictions"])

            with self.assertRaises(security.InputValidationError):
                sugang.sugang_seats("4190.408", professor="이진")

            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("4190.408", professor="이진")

    def test_s3_r4_l01_seats_detail_cap_with_unchecked_sections_reports_truncation_not_false_absent(self) -> None:
        """Stage 3 Round 4 R4-L-01: When first 10 sections mismatch `professor` and 11th is unchecked, report `truncated=True`."""
        eleven_rows = [
            {
                "course_code": "L0440.000600",
                "section": f"{i:03d}",
                "sub_code": "000",
                "title": "대학 글쓰기 1",
                "professor": "",
                "department": "기초교육원",
                "degree": "학사",
                "classification": "교양",
                "credits": 2,
                "schedule": "월(10:00~11:50)",
                "enrolled": 15,
                "quota": 20,
                "current_student_quota": 20,
                "remaining_seats": 5,
                "total_enrolled": 15,
                "cart_count": 10,
                "competition_ratio": 0.5,
                "is_full": False,
                "flags": [],
            }
            for i in range(1, 12)
        ]
        srch_11 = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": eleven_rows,
        }

        def _first_10_mismatch(path: str, form: dict):
            lt = form.get("ltNo")
            prof_nm = "목표교수" if lt == "011" else "다른교수"
            return {"ltRoom": ["8-101"], "LISTTAB01": {"profNm": prof_nm, "openLtRemk": "제한"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_11),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_first_10_mismatch),
        ):
            res = sugang.sugang_seats("L0440.000600", professor="목표교수")
            self.assertTrue(res["ok"])
            self.assertTrue(res["truncated"])
            self.assertTrue(res["partial"])
            self.assertEqual(res["count"], 0)
            self.assertEqual(res["unchecked_sections_count"], 1)
            self.assertEqual(res["unchecked_sections"], ["L0440.000600(011)"])

    def test_s3_r5_m01_cotaught_roster_conflict_blocks_restriction_merge(self) -> None:
        """Stage 3 Round 5 R5-M-01: Co-taught `이진 / 김철수` vs `이진우 / 김철수` never merges restrictions."""
        self.assertFalse(sugang._professors_same_person("이진 / 김철수", "이진우 / 김철수"))
        self.assertTrue(sugang._professors_same_person("이진 / 김철수", "이진 / 김철수"))
        self.assertTrue(sugang._professors_same_person("이진 / 김철수", "이진 (대표교수)"))
        self.assertTrue(sugang._professors_same_person("이진 외 1명", "이진 / 김철수"))

        cotaught_srch = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "공동강의",
                    "professor": "이진 / 김철수",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 40,
                    "quota": 60,
                    "current_student_quota": 60,
                    "remaining_seats": 20,
                    "total_enrolled": 40,
                    "cart_count": 50,
                    "competition_ratio": 0.83,
                    "is_full": False,
                    "flags": [],
                }
            ],
        }

        def _cotaught_mismatch(path: str, form: dict):
            return {"ltRoom": ["302-208"], "LISTTAB01": {"profNm": "이진우 / 김철수", "openLtRemk": "잘못된 제한"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=cotaught_srch),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_cotaught_mismatch),
        ):
            # With `professor="이진"`, mismatched section is excluded -> InputValidationError
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_seats("4190.408", professor="이진")

            # Without `professor` filter (or with `professor="김철수"`), restrictions are NOT merged (`partial=True`)
            for p_arg in ("", "김철수"):
                st = sugang.sugang_seats("4190.408", professor=p_arg)
                self.assertTrue(st["partial"])
                self.assertFalse(st["sections"][0]["restrictions_available"])
                self.assertIsNone(st["sections"][0]["restrictions"])

    def test_s3_r5_m02_syllabus_cross_source_professor_consistency_enforced(self) -> None:
        """Stage 3 Round 5 R5-M-02: `sugang_syllabus` rejects cross-instructor merge between search, `LISTTAB01`, and `LISTTAB03`."""
        srch_ijin = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "이진",
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 30,
                    "quota": 50,
                    "current_student_quota": 50,
                    "remaining_seats": 20,
                    "total_enrolled": 30,
                    "cart_count": 20,
                    "competition_ratio": 0.4,
                    "is_full": False,
                }
            ],
        }

        # Case 1: search="이진", LISTTAB01="이진", LISTTAB03="이진우" (with or without `professor="이진"`)
        def _tab03_ijinwoo(path: str, form: dict):
            if "cc101ajax" in path:
                return {"LISTTAB01": {"sbjtCd": "4190.408", "ltNo": "001", "sbjtNm": "인공지능", "profNm": "이진"}}
            if "cc107ajax" in path:
                return {"LISTTAB02": {}}
            return {"LISTTAB03": {"profNm": "이진우", "profEmail": "wrong.example@test.invalid"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_ijin),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_tab03_ijinwoo),
        ):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("4190.408", professor="이진")
            with self.assertRaises(RuntimeError):
                sugang.sugang_syllabus("4190.408")

        # Case 2: search="이진", LISTTAB01="이진우" WITHOUT `professor` filter -> must NOT merge seats & restrictions
        def _tab01_ijinwoo(path: str, form: dict):
            if "cc101ajax" in path:
                return {"LISTTAB01": {"sbjtCd": "4190.408", "ltNo": "001", "sbjtNm": "인공지능", "profNm": "이진우", "openLtRemk": "타교수 제한"}}
            return {"LISTTAB02": {}, "LISTTAB03": {}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_ijin),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_tab01_ijinwoo),
        ):
            with self.assertRaises(RuntimeError):
                sugang.sugang_syllabus("4190.408")

    def test_s3_r5_l01_blank_professor_rows_preserved_through_real_sugang_search_into_seats(self) -> None:
        """Stage 3 Round 5 R5-L-01: Blank-professor HTML rows flow through real `sugang_search` to `sugang_seats` detail checks."""
        def _item_html(sec_num: int) -> str:
            return f"""
            <div class="course-info-item">
              <input type="hidden" name="openSchyy" value="2026" />
              <input type="hidden" name="openShtmFg" value="U000200002" />
              <input type="hidden" name="openDetaShtmFg" value="U000300001" />
              <input type="hidden" name="sbjtNm" value="대학 글쓰기 1" />
              <input type="hidden" name="sbjtCd" value="L0440.000600" />
              <input type="hidden" name="ltNo" value="{sec_num:03d}" />
              <ul class="course-info">
                <li class="txt"><span></span><span>기초교육원</span></li>
                <li class="txt"><span>수강신청인원/정원(재학생) <em>10/20 (20)</em></span></li>
              </ul>
            </div>
            """

        page1_html = (
            '<div class="search-result-con"><small><em class="fc-orange">11</em>건</small></div>'
            '<div class="course-info-list">' + "".join(_item_html(i) for i in range(1, 11)) + "</div>"
        )
        page2_html = (
            '<div class="search-result-con"><small><em class="fc-orange">11</em>건</small></div>'
            '<div class="course-info-list">' + _item_html(11) + "</div>"
        )

        def _fake_fetch(path: str, *, form=None, is_ajax: bool = False, timeout: float = 15.0):
            pno = (form or {}).get("pageNo", "1")
            return (page1_html if pno == "1" else page2_html).encode("utf-8")

        def _fake_ajax(path: str, form: dict):
            prof_nm = "목표교수" if form.get("ltNo") == "011" else "다른교수"
            return {"ltRoom": ["8-101"], "LISTTAB01": {"profNm": prof_nm, "openLtRemk": "제한"}}

        with (
            mock.patch.object(sugang, "_sugang_fetch", side_effect=_fake_fetch),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_fake_ajax),
        ):
            res = sugang.sugang_seats("L0440.000600", year=2026, semester="2", professor="목표교수")
            self.assertTrue(res["ok"])
            self.assertTrue(res["truncated"])
            self.assertTrue(res["partial"])
            self.assertEqual(res["count"], 0)
            self.assertEqual(res["unchecked_sections_count"], 1)
            self.assertEqual(res["unchecked_sections"], ["L0440.000600(011)"])

    def test_s3_r6_m01_and_m02_abbreviated_roster_filter_inclusion_and_count_conflicts(self) -> None:
        """Stage 3 Round 6 R6-M-01 & R6-M-02: Require filtered prof in abbreviated detail roster and reject `외 1명` vs `외 2명`."""
        # R6-M-02: Conflicting headcounts (`외 1명` = 2 vs `외 2명` = 3 vs `김철수` = 1) must NEVER match
        self.assertFalse(sugang._professors_same_person("김철수 외 1명", "김철수 외 2명"))
        self.assertFalse(sugang._professors_same_person("김철수 외 1명", "김철수"))
        self.assertTrue(sugang._professors_same_person("김철수 외 1명", "김철수 / 이진"))

        # R6-M-01: Search="이진 / 김철수", filter="이진", detail="김철수 (대표교수)" (missing 이진!) -> reject
        cotaught_srch = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "공동강의",
                    "professor": "이진 / 김철수",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 40,
                    "quota": 60,
                    "current_student_quota": 60,
                    "remaining_seats": 20,
                    "total_enrolled": 40,
                    "cart_count": 50,
                    "competition_ratio": 0.83,
                    "is_full": False,
                    "flags": [],
                }
            ],
        }

        def _lead_only_without_ijin(path: str, form: dict):
            if "cc101ajax" in path:
                return {"ltRoom": ["302-208"], "LISTTAB01": {"sbjtCd": "4190.408", "ltNo": "001", "sbjtNm": "공동강의", "profNm": "김철수 (대표교수)", "openLtRemk": "제한"}}
            return {"LISTTAB02": {}, "LISTTAB03": {}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=cotaught_srch),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_lead_only_without_ijin),
        ):
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_seats("4190.408", professor="이진")
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("4190.408", professor="이진")

        # R6-M-02 end-to-end on `sugang_syllabus`: `김철수 외 1명` vs `김철수 외 2명` vs `김철수`
        srch_etal1 = dict(cotaught_srch, courses=[dict(cotaught_srch["courses"][0], professor="김철수 외 1명")])

        def _conflicting_counts_ajax(path: str, form: dict):
            if "cc101ajax" in path:
                return {"LISTTAB01": {"sbjtCd": "4190.408", "ltNo": "001", "sbjtNm": "공동강의", "profNm": "김철수 외 2명"}}
            if "cc107ajax" in path:
                return {"LISTTAB02": {}}
            return {"LISTTAB03": {"profNm": "김철수", "profEmail": "wrong.example@test.invalid"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=srch_etal1),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_conflicting_counts_ajax),
        ):
            with self.assertRaises(RuntimeError):
                sugang.sugang_syllabus("4190.408")

    def test_s3_r6_m03_and_l01_blank_prof_detail_timeout_and_confirmed_section_priority(self) -> None:
        """Stage 3 Round 6 R6-M-03 & R6-L-01: Failed blank-prof detail never inflates `open_sections_count`; confirmed section wins."""
        blank_and_confirmed = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(10:00~11:15)",
                    "enrolled": 10,
                    "quota": 40,
                    "current_student_quota": 40,
                    "remaining_seats": 30,
                    "total_enrolled": 10,
                    "cart_count": 5,
                    "competition_ratio": 0.13,
                    "is_full": False,
                    "flags": [],
                },
                {
                    "course_code": "4190.408",
                    "section": "002",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "이진",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "목(10:00~11:15)",
                    "enrolled": 20,
                    "quota": 40,
                    "current_student_quota": 40,
                    "remaining_seats": 20,
                    "total_enrolled": 20,
                    "cart_count": 10,
                    "competition_ratio": 0.25,
                    "is_full": False,
                    "flags": [],
                },
            ],
        }

        # R6-M-03: Only blank section 001 exists, `professor="이진"` specified, and `cc101ajax` times out
        only_blank = dict(blank_and_confirmed, courses=[blank_and_confirmed["courses"][0]])
        with (
            mock.patch.object(sugang, "sugang_search", return_value=only_blank),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=TimeoutError("cc101 timeout")),
        ):
            st_timeout = sugang.sugang_seats("4190.408", professor="이진")
            self.assertTrue(st_timeout["partial"])
            self.assertEqual(st_timeout["count"], 0)
            self.assertEqual(st_timeout["open_sections_count"], 0)
            self.assertEqual(st_timeout["unchecked_sections_count"], 1)
            self.assertEqual(st_timeout["unchecked_sections"], ["4190.408(001)"])

        # R6-L-01: Section 001 is blank (taught by 김철수 in detail), section 002 has confirmed `professor="이진"`
        def _sec_ajax(path: str, form: dict):
            lt = form.get("ltNo")
            p_nm = "김철수" if lt == "001" else "이진"
            if "cc101ajax" in path:
                return {"LISTTAB01": {"sbjtCd": "4190.408", "ltNo": lt, "sbjtNm": "인공지능", "profNm": p_nm}}
            return {"LISTTAB02": {}, "LISTTAB03": {"profNm": p_nm}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=blank_and_confirmed),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_sec_ajax),
        ):
            syl_002 = sugang.sugang_syllabus("4190.408", professor="이진")
            self.assertEqual(syl_002["course"]["section"], "002")
            self.assertEqual(syl_002["course"]["professor"], "이진")

    def test_s3_r7_m01_exact_course_title_preserved_over_other_course_with_confirmed_professor(self) -> None:
        """Stage 3 Round 7 R7-M-01: Exact title `인공지능` (blank search prof) is never replaced by `인공지능개론`."""
        two_courses = {
            "ok": True,
            "year": 2026,
            "semester_code": "U000200002U000300001",
            "semester_label": "2학기",
            "courses": [
                {
                    "course_code": "4190.408",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능",
                    "professor": "",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "화(15:30~16:45)",
                    "enrolled": 30,
                    "quota": 50,
                    "current_student_quota": 50,
                    "remaining_seats": 20,
                    "total_enrolled": 30,
                    "cart_count": 40,
                    "competition_ratio": 0.8,
                    "is_full": False,
                    "flags": [],
                },
                {
                    "course_code": "4190.409",
                    "section": "001",
                    "sub_code": "000",
                    "title": "인공지능개론",
                    "professor": "이진",
                    "department": "컴퓨터공학부",
                    "degree": "학사",
                    "classification": "전선",
                    "credits": 3,
                    "schedule": "목(15:30~16:45)",
                    "enrolled": 25,
                    "quota": 50,
                    "current_student_quota": 50,
                    "remaining_seats": 25,
                    "total_enrolled": 25,
                    "cart_count": 30,
                    "competition_ratio": 0.6,
                    "is_full": False,
                    "flags": [],
                },
            ],
        }

        def _exact_ajax(path: str, form: dict):
            cd = form.get("sbjtCd")
            ttl = "인공지능" if cd == "4190.408" else "인공지능개론"
            if "cc101ajax" in path:
                return {"LISTTAB01": {"sbjtCd": cd, "ltNo": "001", "sbjtNm": ttl, "profNm": "이진"}}
            return {"LISTTAB02": {}, "LISTTAB03": {"profNm": "이진"}}

        with (
            mock.patch.object(sugang, "sugang_search", return_value=two_courses),
            mock.patch.object(sugang, "_sugang_post_json", side_effect=_exact_ajax),
        ):
            syl = sugang.sugang_syllabus("인공지능", professor="이진")
            self.assertEqual(syl["course"]["course_code"], "4190.408")
            self.assertEqual(syl["course"]["title"], "인공지능")

            # Also verify non-exact multi-course search (`인공`) still disambiguates rather than dropping blank 4190.408
            with self.assertRaises(security.InputValidationError):
                sugang.sugang_syllabus("인공", professor="이진")

    def test_s3_r7_l01_parenthesized_et_al_headcounts_parsed_and_compared(self) -> None:
        """Stage 3 Round 7 R7-L-01: Parenthesized/bracketed `김철수 (외 1명)` vs `김철수 (외 2명)` preserves headcounts."""
        self.assertEqual(sugang._parse_professor_roster("김철수 (외 1명)")[1], 2)
        self.assertEqual(sugang._parse_professor_roster("김철수 [외 2명]")[1], 3)
        self.assertFalse(sugang._professors_same_person("김철수 (외 1명)", "김철수 (외 2명)"))
        self.assertFalse(sugang._professors_same_person("김철수 (외 1명)", "김철수"))
        self.assertTrue(sugang._professors_same_person("김철수 (외 1명)", "김철수 / 이진"))
        self.assertFalse(sugang._professors_same_person("김철수 외 1명(공동강의)", "김철수 외 2명(공동강의)"))
        self.assertFalse(sugang._professors_same_person("김철수 외 1명[공동강의]", "김철수 외 2명[공동강의]"))

    def test_s4_release_version_parity_ci_workflow_and_gitignore_hygiene(self) -> None:
        """Stage 4: Verify `1.0.0` version parity, zero required pip deps, `.gitignore` secret rules, and safe CI workflow."""
        import re as re_mod
        import snu_core as core_pkg

        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m_ver = re_mod.search(r'^version\s*=\s*"([^"]+)"', pyproject_txt, re_mod.M)
        self.assertIsNotNone(m_ver)
        assert m_ver is not None
        self.assertEqual(m_ver.group(1), core_pkg.__version__)
        changelog_txt = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## [{core_pkg.__version__}]", changelog_txt)
        self.assertRegex(pyproject_txt, re_mod.compile(r"^dependencies\s*=\s*\[\s*\]", re_mod.M))

        gitignore_txt = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for pat in (
            "*auth*.json",
            "browser_state.json",
            "connector_secret.json",
            "downloads/",
            "views/",
            "chrome-profile/",
            "chrome-login-profile/",
            "*.lock",
        ):
            self.assertIn(pat, gitignore_txt)

        ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci_path.is_file())
        ci_txt = ci_path.read_text(encoding="utf-8")
        self.assertIn("contents: read", ci_txt)
        self.assertIn('"git", "ls-files", "-z"', ci_txt)
        for os_runner in ("ubuntu-latest", "macos-latest", "windows-latest"):
            self.assertIn(os_runner, ci_txt)
        for py_ver in ('"3.10"', '"3.11"', '"3.12"', '"3.13"'):
            self.assertIn(py_ver, ci_txt)
        # Ensure zero GitHub Actions expression interpolation (`${{ ... }}`) inside `run:` shell scripts
        in_run_block = False
        run_indent = 0
        for ln in ci_txt.splitlines():
            stripped = ln.lstrip()
            indent = len(ln) - len(stripped)
            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                else:
                    self.assertNotIn("${{", ln)
            if stripped.startswith("run:"):
                rhs = stripped[4:].strip()
                self.assertNotIn("${{", rhs)
                if rhs in ("|", ">", "|-", ">-"):
                    in_run_block = True
                    run_indent = indent

        self.assertTrue((REPO_ROOT / "CHANGELOG.md").is_file())
        readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("zero disk writes", readme_txt)
        self.assertNotIn("로컬 파일 쓰기 완전 차단", readme_txt)

        # Ensure Windows & Unix path redaction never mangles `https://` URLs (including RFC 3986 `;`, `,`, `'`, `()` path segments)
        # while STILL redacting adjacent unspaced local paths like `(https://lib.snu.ac.kr/a),/Users/Student/auth.json` in O(n) time.
        err_out = security.deep_sanitize_output(
            {
                "ok": False,
                "error": (
                    "로그인 필요: `snu auth login --url https://myetl.snu.ac.kr`, "
                    "`https://lib.snu.ac.kr/login/`, https://lib.snu.ac.kr/a'b/c/d, "
                    "(https://lib.snu.ac.kr/a),/Users/Student/auth.json, "
                    "(https://lib.snu.ac.kr/a),C:\\Users\\Student\\win.json, "
                    "(https://lib.snu.ac.kr/a;b/c,d/e?path=/Users/Student/file), "
                    "https://example.org/files/3;jsessionid=SECRET_JSESS/home/sub "
                    "(C:\\Users\\Student\\auth.json, /Users/Student/secret/token.json)"
                ),
            },
            redact_error_paths=True,
        )
        self.assertIn("https://myetl.snu.ac.kr", err_out["error"])
        self.assertIn("https://lib.snu.ac.kr/login/", err_out["error"])
        self.assertIn("https://lib.snu.ac.kr/a'b/c/d", err_out["error"])
        self.assertIn("(https://lib.snu.ac.kr/a),<local-path>", err_out["error"])
        for raw_case, expected_case in (
            ("https://lib.snu.ac.kr:/Users/Student/auth.json", "https://lib.snu.ac.kr:<local-path>"),
            ("https://lib.snu.ac.kr:C:\\Users\\Student\\auth.json", "https://lib.snu.ac.kr:<local-path>"),
            ("https://lib.snu.ac.kr/a,\\Users\\Student\\auth.json", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/auth.json", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student Name/auth.json", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student  Name/auth.json", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student/One Two Three Four Five.pdf", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student/" + ("a" * 80) + ".json", "https://lib.snu.ac.kr/a,<local-path>"),
            ("/" + ("a" * 80) + ".json", "<local-path>"),
            ("/data/Student  Name/auth.json", "<local-path>"),
            ("/data/Student/One Two Three Four Five.pdf", "<local-path>"),
            ("https://lib.snu.ac.kr/a;/data/Student/auth.json.", "https://lib.snu.ac.kr/a;<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student/auth.json failed", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a;/data/Student/auth.json failed", "https://lib.snu.ac.kr/a;<local-path>"),
            ("https://lib.snu.ac.kr/a:/data/Student/auth.json failed", "https://lib.snu.ac.kr/a:<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student/auth.json입니다", "https://lib.snu.ac.kr/a,<local-path>"),
            ("(https://lib.snu.ac.kr/a,/data/Student/auth.json)", "(https://lib.snu.ac.kr/a,<local-path>"),
            ("[https://lib.snu.ac.kr/a,/data/Student/auth.json]", "[https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/auth.json failed", "https://lib.snu.ac.kr/a,<local-path> failed"),
            ("https://lib.snu.ac.kr/a,/auth.json입니다", "https://lib.snu.ac.kr/a,<local-path>입니다"),
            ("/openapi.json홍길동.bak", "<local-path>"),
            ("/openapi.json백업.txt", "<local-path>"),
            ("https://lib.snu.ac.kr/a,/openapi.json홍길동.bak", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/openapi.json백업.txt", "https://lib.snu.ac.kr/a,<local-path>"),
            ("/openapi.json", "/openapi.json"),
            ("/openapi.json.old", "<local-path>"),
            ("/홍길동.log.1", "<local-path>"),
            ("/홍길동.json.old", "<local-path>"),
            ("/홍길동.pdf.enc", "<local-path>"),
            ("https://lib.snu.ac.kr/a,/홍길동.log.1", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/홍길동.json.old", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/홍길동.pdf.enc", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/홍길동.pdf.html.old", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/홍길동.pdf.jsp.1", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/홍길동.pdf.do.enc", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a;/b/report.pdf.html", "https://lib.snu.ac.kr/a;/b/report.pdf.html"),
            ("https://lib.snu.ac.kr/a;/b/report.pdf.html.jsp", "https://lib.snu.ac.kr/a;/b/report.pdf.html.jsp"),
            ("https://lib.snu.ac.kr/a;/b/report.pdf.v2.html", "https://lib.snu.ac.kr/a;/b/report.pdf.v2.html"),
            ("https://lib.snu.ac.kr/a,/홍길동.pdf.html.jsp.old", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr/a,/data/Student/.env", "https://lib.snu.ac.kr/a,<local-path>"),
            ("https://lib.snu.ac.kr:8443\\auth.json", "https://lib.snu.ac.kr:8443<local-path>"),
            ("https://lib.snu.ac.kr:8443\\.env", "https://lib.snu.ac.kr:8443<local-path>"),
            ("https://lib.snu.ac.kr:１２３/Users/Student/auth.json", "https://lib.snu.ac.kr:１２３<local-path>"),
            ("https://lib.snu.ac.kr/a;/b/c", "https://lib.snu.ac.kr/a;/b/c"),
            ("https://lib.snu.ac.kr/a,/b/c", "https://lib.snu.ac.kr/a,/b/c"),
            ("https://lib.snu.ac.kr:8443/login/", "https://lib.snu.ac.kr:8443/login/"),
            (
                "https://libproxy.snu.ac.kr/_Lib_Proxy_Url/https://ieeexplore.ieee.org/document/123",
                "https://libproxy.snu.ac.kr/_Lib_Proxy_Url/https://ieeexplore.ieee.org/document/123",
            ),
        ):
            self.assertEqual(security.sanitize_error_text(raw_case), expected_case, msg=raw_case)
        self.assertIn("https://lib.snu.ac.kr/a;b/c,d/e?path=<local-path>", err_out["error"])
        self.assertIn("https://example.org/files/3;jsessionid=<redacted>/home/sub", err_out["error"])
        self.assertNotIn("SECRET_JSESS", err_out["error"])
        self.assertNotIn("https:/<local-path>", err_out["error"])
        self.assertNotIn("Student", err_out["error"])
        self.assertNotIn("win.json", err_out["error"])
        self.assertNotIn("token.json", err_out["error"])

        heavy_parens = "https://lib.snu.ac.kr/a" + (")" * 16000)
        best_paren_ms = float("inf")
        for _ in range(3):
            t0_p = time.perf_counter()
            out_p = security._redact_local_paths_in_string(heavy_parens)
            best_paren_ms = min(best_paren_ms, (time.perf_counter() - t0_p) * 1000.0)
        self.assertEqual(out_p, heavy_parens)
        self.assertLess(best_paren_ms, 20.0)

    def test_s4_library_silent_sso_refresh_and_server_browser_cookie_injection(self) -> None:
        """Stage 4: Central Library silent refresh survives `nsso.snu.ac.kr/sso/usr/login/link`, enforces same-account parity & fail-closed `load_state`, and injects session cookies via stdin `batch`."""
        paths.write_private_json(
            paths.browser_state_file(),
            {"cookies": [{"name": "SSO_SESS", "value": "init", "domain": ".snu.ac.kr"}], "origins": []},
        )
        # 1) `refresh_user_jwt` must retry `spLogin.php` until rendered AND allow transient `nsso.snu.ac.kr/sso/usr/login/link` relay
        fake_browser = mock.MagicMock()
        urls = [
            "https://lib.snu.ac.kr/login/?calling_system=primo",  # DOM not ready yet -> click returns False
            "https://lib.snu.ac.kr/login/?calling_system=primo",  # DOM ready -> click returns True
            "https://nsso.snu.ac.kr/sso/usr/login/link",          # Pass-Ni silent auto-POST relay -> no login inputs
            "https://snu-primo.hosted.exlibrisgroup.com/primo-explore/account?vid=82SNU",
        ]
        fake_browser.get_url.side_effect = lambda: urls.pop(0) if len(urls) > 1 else urls[0]
        fake_payload = base64.urlsafe_b64encode(
            json.dumps({"user": "2026-10000", "userName": "테스트학생", "exp": int(time.time()) + 3600}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        fake_jwt = f"eyJhbGciOiJIUzI1NiJ9.{fake_payload}.sig"

        click_calls = {"n": 0}

        def _fake_eval(expr: str, await_promise: bool = True, *, mutating: bool = False):
            if "spLogin.php" in expr:
                click_calls["n"] += 1
                return click_calls["n"] >= 2
            if "login_id" in expr:
                return False
            if "primoExploreJwt" in expr:
                return fake_jwt
            return None

        fake_browser.eval_js.side_effect = _fake_eval
        fake_browser.save_state.side_effect = lambda p: (
            paths.write_private_json(
                p,
                {
                    "cookies": [
                        {"name": "PHPSESSID", "value": "lib_sess", "domain": "lib.snu.ac.kr", "path": "/", "secure": True, "httpOnly": True},
                        {"name": "SSO_SESS", "value": "sso_sess", "domain": ".snu.ac.kr", "path": "/", "secure": True, "httpOnly": True},
                    ],
                    "origins": [],
                },
            )
            or True
        )

        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=fake_browser),
            mock.patch.object(auth, "verify_candidate_user_jwt", return_value={"userName": "테스트학생"}),
        ):
            tok = auth.refresh_user_jwt()
            self.assertEqual(tok, fake_jwt)
            self.assertEqual(click_calls["n"], 2)
            self.assertTrue(paths.auth_file().is_file())

        # 2) Interactive MFA login view `/sso/usr/snu/mfa/login/view` AND `SecurityPolicyError` MUST fail immediately
        fake_mfa_browser = mock.MagicMock()
        fake_mfa_browser.get_url.return_value = "https://nsso.snu.ac.kr/sso/usr/snu/mfa/login/view"
        with mock.patch.object(auth, "get_browser_adapter", return_value=fake_mfa_browser):
            with self.assertRaises(auth.AuthRequiredError):
                auth.refresh_user_jwt()

        fake_sec_browser = mock.MagicMock()
        fake_sec_browser.get_url.return_value = "https://nsso.snu.ac.kr/sso/usr/login/link"
        fake_sec_browser.eval_js.side_effect = security.SecurityPolicyError("blocked")
        with mock.patch.object(auth, "get_browser_adapter", return_value=fake_sec_browser):
            with self.assertRaises(security.SecurityPolicyError):
                auth.refresh_user_jwt()

        # 3) Background `refresh_etl_session()` fails closed if `load_state` returns False, preserves `auth.json` for same user, and invalidates `auth.json` on different user!
        fake_fail_load_browser = mock.MagicMock()
        fake_fail_load_browser.load_state.return_value = False
        with mock.patch.object(auth, "get_browser_adapter", return_value=fake_fail_load_browser):
            with self.assertRaises(auth.AuthRequiredError):
                auth.refresh_etl_session()
            fake_fail_load_browser.open_url.assert_not_called()

        self.assertTrue(paths.auth_file().is_file())
        fake_etl_browser = mock.MagicMock()
        etl_urls = [
            "https://nsso.snu.ac.kr/sso/usr/login/link",
            "https://myetl.snu.ac.kr/courses",
        ]
        fake_etl_browser.get_url.side_effect = lambda: etl_urls.pop(0) if len(etl_urls) > 1 else etl_urls[0]
        fake_etl_browser.eval_js.return_value = False
        fake_etl_browser.save_state.side_effect = lambda p: (
            paths.write_private_json(
                p,
                {"cookies": [{"name": "_normandy_session", "value": "etl_ok", "domain": "myetl.snu.ac.kr", "path": "/", "secure": True}]},
            )
            or True
        )
        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=fake_etl_browser),
            mock.patch.object(
                auth,
                "verify_etl_cookie_opener",
                return_value={"id": 77, "name": "테스트학생", "login_id": "2026-10000"},
            ),
        ):
            res_etl = auth.refresh_etl_session()
            self.assertEqual(res_etl["userName"], "테스트학생")
            self.assertTrue(paths.auth_file().is_file())

        # Homonym without unique ID (`{"id": 88, "name": "테스트학생"}`) OR homonym with different ID MUST fail closed and invalidate `auth.json`!
        self.assertFalse(
            auth._is_verified_same_snu_account(
                {"user": "A", "userName": "김서울"},
                {"id": 88, "name": "김서울"},
            )
        )
        self.assertFalse(
            auth._is_verified_same_snu_account(
                {"user": "A", "userName": "김서울"},
                {"id": 88, "name": "김서울", "login_id": "B"},
            )
        )
        fake_homonym_browser = mock.MagicMock()
        fake_homonym_browser.get_url.return_value = "https://myetl.snu.ac.kr/courses"
        fake_homonym_browser.save_state.side_effect = fake_etl_browser.save_state.side_effect
        with (
            mock.patch.object(auth, "get_browser_adapter", return_value=fake_homonym_browser),
            mock.patch.object(auth, "verify_etl_cookie_opener", return_value={"id": 88, "name": "테스트학생"}),
        ):
            res_other = auth.refresh_etl_session()
            self.assertEqual(res_other["userName"], "테스트학생")
            self.assertFalse(paths.auth_file().is_file())

        # 4) `ServerBrowserAdapter.load_state` clears stale cookies, rejects numeric/octal/hex IP hosts (`127.1`, `0177.0.0.1`, `0x7f.1`), and injects via `batch` stdin
        for bad_ip_host in ("127.0.0.1", "127.1", "0177.0.0.1", "0x7f.1", "localhost"):
            self.assertFalse(browser_mod._is_safe_cookie_host(bad_ip_host))
        for good_host in ("snu.ac.kr", ".snu.ac.kr", "lib.snu.ac.kr", "snu-primo.hosted.exlibrisgroup.com"):
            self.assertTrue(browser_mod._is_safe_cookie_host(good_host))

        sb = browser_mod.ServerBrowserAdapter(profile="snu_unit")
        paths.write_private_json(
            paths.browser_state_file(),
            {
                "cookies": [
                    {"name": "PHPSESSID", "value": "-secret_host_cookie", "domain": "lib.snu.ac.kr", "path": "/", "secure": True, "httpOnly": True},
                    {"name": "SSO_ID", "value": "secret_dom_cookie", "domain": ".snu.ac.kr", "path": "/", "secure": True, "httpOnly": True, "sameSite": "Lax"},
                    {"name": "EXPIRED", "value": "old", "domain": ".snu.ac.kr", "path": "/", "expires": 1000},
                    {"name": "BAD_IP1", "value": "bad", "domain": "127.1", "path": "/"},
                    {"name": "BAD_IP2", "value": "bad", "domain": "0x7f.1", "path": "/"},
                ],
                "origins": [],
            },
        )
        captured_runs: list[tuple[list[str], str | None]] = []

        def _fake_sb_run(args: list[str], timeout: int = 45, stdin_text: str | None = None):
            captured_runs.append((args, stdin_text))
            return subprocess.CompletedProcess(["server-browser", *args], 0, stdout="✓ Done\n", stderr="")

        with mock.patch.object(sb, "_run", side_effect=_fake_sb_run):
            self.assertTrue(sb.load_state(paths.browser_state_file()))
        self.assertEqual(len(captured_runs), 1)
        cmd_argv, cmd_stdin = captured_runs[0]
        self.assertEqual(cmd_argv, ["batch"])
        assert cmd_stdin is not None
        self.assertNotIn("-secret_host_cookie", " ".join(cmd_argv))
        batch_parsed = json.loads(cmd_stdin)
        self.assertEqual(len(batch_parsed), 3)
        self.assertEqual(batch_parsed[0], ["cookies", "clear"])
        self.assertIn("--url", batch_parsed[1])
        self.assertIn("https://lib.snu.ac.kr/", batch_parsed[1])
        self.assertNotIn("--domain", batch_parsed[1])
        self.assertIn("--domain", batch_parsed[2])
        self.assertIn(".snu.ac.kr", batch_parsed[2])


if __name__ == "__main__":
    unittest.main()
