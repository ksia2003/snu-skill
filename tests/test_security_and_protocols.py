"""
Automated regression tests covering all Critical, High, Medium, and Low findings
across Rounds 1, 2, and 3 of the security, protocol, and portability audits.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import http.cookiejar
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
from snu_core import auth, cli, library, mcp_server, paths, registry, security  # noqa: E402
from snu_core.adapters import browser as browser_mod  # noqa: E402


class SecurityAndProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_data_dir = os.environ.get("SNU_DATA_DIR")
        self._old_conn_tok = os.environ.pop("SNU_CONNECTOR_TOKEN", None)
        os.environ["SNU_DATA_DIR"] = self._tmp.name
        self._servers: list = []

    def tearDown(self) -> None:
        for srv in self._servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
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

    def test_r3_h01_python310_ast_and_fstring_compatibility(self) -> None:
        """Round 3 H-01: Every Python source file must parse cleanly without PEP 701 f-string backslashes."""
        py_files = [*REPO_ROOT.rglob("*.py"), REPO_ROOT / "scripts" / "snu"]
        for fp in py_files:
            if ".git" in fp.parts:
                continue
            src = fp.read_text(encoding="utf-8")
            ast.parse(src, filename=str(fp))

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
            sym_pdf.symlink_to(outside_pdf)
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

    def test_r3_m01_m02_nested_renewal_and_account_error_propagation(self) -> None:
        """Round 3 M-01, M-02, L-01: Nested `data.loans.loan` renewal states & account query error raising."""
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

        # L-01: Different recordid with identical title must NOT match
        self.assertFalse(
            library._hold_matches_record(
                {"recordid": "82SNU_OTHER", "title": "인공지능 개론 개정판"},
                {"record_id": "82SNU_TARGET", "title": "인공지능 개론 개정판"},
            )
        )

        # M-02: Account query returning `{"status": "error", "message": "unavailable"}` MUST raise
        with mock.patch.object(
            auth,
            "authed_primo_call",
            return_value={"status": "error", "message": "unavailable"},
        ):
            with self.assertRaises(RuntimeError):
                library.library_renew(renew_all=True)
            with self.assertRaises(RuntimeError):
                library.library_requests()

        # M-01 Case A: Nested `data.loans.loan` where ALL items fail -> ok: False, renewed_count: 0
        with (
            mock.patch.object(
                library, "fetch_loans", return_value=[{"loan_id": "L1"}, {"loan_id": "L2"}]
            ),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={
                    "status": "ok",
                    "data": {"loans": {"loan": [{"renewed": "N"}, {"renewed": "N"}]}},
                },
            ),
        ):
            r_all_fail = library.library_renew(renew_all=True)
            self.assertFalse(r_all_fail["ok"])
            self.assertEqual(r_all_fail["status"], "failed")
            self.assertEqual(r_all_fail["renewed_count"], 0)
            self.assertEqual(r_all_fail["failed_count"], 2)

        # M-01 Case B: Nested `data.loans.loan` partial success (1 Y, 1 N)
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

        # M-01 Case C: Nested `data.loans.loan` full success (2 Y)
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
                                {"loanid": "L2", "renewed": "Y"},
                            ]
                        }
                    },
                },
            ),
        ):
            r_full = library.library_renew(renew_all=True)
            self.assertTrue(r_full["ok"])
            self.assertEqual(r_full["status"], "confirmed")
            self.assertEqual(r_full["renewed_count"], 2)
            self.assertEqual(r_full["failed_count"], 0)

    def test_r3_m03_filenames_with_punctuation_and_cjk_verify_remotely(self) -> None:
        """Round 3 M-03: Titles with commas, middle dots, ampersands, or CJK must sign AND verify 1:1."""
        secret = "round3hmacsecret"
        exp = int(time.time()) + 600
        for raw_title in ("연구", "서울, 도시", "과학·기술", "A & B [개정판]", "日本語"):
            stem = library.sanitize_filename(raw_title, fallback="snu_12345678")
            pdf_fp = paths.downloads_dir() / f"{stem}_12345678.pdf"
            pdf_fp.write_bytes(b"%PDF-1.4\n%%EOF\n")

            signed = mcp_server.sign_media_file(pdf_fp, secret, exp)
            self.assertIsNotNone(signed, msg=f"Failed to sign {raw_title} -> {pdf_fp.name}")
            rel, sig = signed  # type: ignore[misc]
            verified = mcp_server.verify_media_signature(rel, str(exp), sig, secret)
            self.assertEqual(verified, pdf_fp.resolve(), msg=f"Failed to verify {raw_title}")

            resolved = security.resolve_pdf_input_target(pdf_fp.name, allow_arbitrary_local=False)
            self.assertEqual(resolved, pdf_fp.resolve())

    def test_r3_m04_m05_m06_browser_pid_safety_cdp_ssrf_and_strict_cookie_domain(self) -> None:
        """Round 3 M-04, M-05, M-06: Never kill recycled PID, block internal CDP Fetch, strict host-only cookies."""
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
            adapter = browser_mod.LocalCDPBrowserAdapter(headless=True, keep_alive=False)
            try:
                with self.assertRaises(RuntimeError):
                    adapter._ensure_started()
            finally:
                adapter.close()
            m_kill.assert_not_called()

        # M-05: CDP Fetch.requestPaused must failRequest internal/file URLs before transmission
        adapter2 = browser_mod.LocalCDPBrowserAdapter(headless=True, keep_alive=False)
        sent_frames: list[dict] = []
        fake_ws = mock.MagicMock()
        fake_ws.send_text.side_effect = lambda s, deadline=None: sent_frames.append(json.loads(s))
        adapter2._ws = fake_ws

        adapter2._handle_fetch_request_paused(
            {"requestId": "r1", "request": {"url": "http://127.0.0.1:8765/health"}}
        )
        adapter2._handle_fetch_request_paused(
            {"requestId": "r2", "request": {"url": "file:///etc/passwd"}}
        )
        adapter2._handle_fetch_request_paused(
            {"requestId": "r3", "request": {"url": "data:image/png;base64,AAAA"}}
        )
        self.assertEqual(sent_frames[0]["method"], "Fetch.failRequest")
        self.assertEqual(sent_frames[1]["method"], "Fetch.failRequest")
        self.assertEqual(sent_frames[2]["method"], "Fetch.continueRequest")

        # M-06: Host-only cookie for `example.org` must NOT be sent to `sub.example.org`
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

        req_snu_sub = urllib.request.Request("https://libproxy.snu.ac.kr/link.n2s")
        cookie_proc.http_request(req_snu_sub)
        self.assertIn("wildcard=snuval", req_snu_sub.get_header("Cookie") or "")

        req_evil_snu = urllib.request.Request("https://evilsnu.ac.kr/")
        cookie_proc.http_request(req_evil_snu)
        self.assertIsNone(req_evil_snu.get_header("Cookie"))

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
        # L-02: After negotiating 2025-06-18, stdio batch array must return -32600
        self.assertEqual(lines[2]["error"]["code"], -32600)
        self.assertEqual(len(lines[3]["result"]["tools"]), 6)

    def test_http_connector_version_headers_live_rotation_and_openai_files(self) -> None:
        """Round 2 M-01, M-03, M-08, M-09: Version header 400, live token rotation, PDF-only openaiFileResponse."""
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

        req_new_tok = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok2}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_new_tok, timeout=5) as r_ok:
            self.assertEqual(r_ok.status, 200)

    def test_m11_and_l04_websocket_framing_ping_fragmentation_and_deadline(self) -> None:
        """Round 2 M-11 & L-04: RFC 6455 handshake, Ping->masked Pong, fragmented frames."""
        ready = threading.Event()
        port_holder: list[int] = []
        received_pong: list[bytes] = []

        def _fake_ws_server() -> None:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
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
                conn.sendall(b"\x89\x02hi")
                pong_hdr = conn.recv(8)
                if len(pong_hdr) == 8:
                    mask = pong_hdr[2:6]
                    received_pong.append(bytes(pong_hdr[6 + i] ^ mask[i] for i in range(2)))
                conn.sendall(b"\x01\x04" + b'{"id')
                conn.sendall(b"\x80\x04" + b'":1}')
            srv.close()

        th = threading.Thread(target=_fake_ws_server, daemon=True)
        th.start()
        ready.wait(timeout=3)

        ws = browser_mod._LocalWebSocket(f"ws://127.0.0.1:{port_holder[0]}/devtools/page/1", timeout=3.0)
        try:
            msg = ws.recv_text(deadline=time.monotonic() + 3.0)
            self.assertEqual(msg, '{"id":1}')
            self.assertEqual(received_pong, [b"hi"])
        finally:
            ws.close()

    def test_r3_m07_installer_preserves_same_args_custom_fields_and_existing_bak(self) -> None:
        """Round 3 M-07: Same `args` with custom `command`/`disabled` must NOT be overwritten without --force."""
        cfg = Path(self._tmp.name) / "mcp.json"
        custom_entry = {
            "command": "/custom/venv/bin/python",
            "args": ["-B", str(installer.LAUNCHER), "mcp"],
            "disabled": True,
        }
        cfg.write_text(json.dumps({"mcpServers": {"snu": custom_entry}}), encoding="utf-8")
        orig_bak = cfg.with_suffix(".json.bak")
        orig_bak.write_text("original-backup-keep-me", encoding="utf-8")

        # Without --force, must skip even though `args` matches!
        res_skip = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=False)
        self.assertIn("skipped", res_skip)
        parsed = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed["mcpServers"]["snu"]["command"], "/custom/venv/bin/python")
        self.assertTrue(parsed["mcpServers"]["snu"]["disabled"])

        # With --force, must NOT clobber existing `mcp.json.bak` (writes timestamped `.bak.<ts>`)
        res_force = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=True)
        self.assertIn("registered", res_force)
        self.assertEqual(orig_bak.read_text(encoding="utf-8"), "original-backup-keep-me")

        # Re-running when identical returns `already up-to-date` without writing new backups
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
            "운영 종료",
        )


if __name__ == "__main__":
    unittest.main()
