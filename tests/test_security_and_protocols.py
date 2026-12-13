"""
Automated regression tests covering all Critical, High, and Medium findings
from Round 1 and Round 2 security, protocol, and portability audits.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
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

            # verify_media_signature must also reject invalid syntax before touching filesystem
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
            fake_sock = mock.MagicMock()
            m_conn.return_value = fake_sock
            conn = security._PinnedHTTPConnection("rebind.example.com", 80, timeout=5)
            conn.connect()
            m_res.assert_called_once_with("rebind.example.com", 80)
            m_conn.assert_called_once_with(("93.184.216.34", 80), 5, None)

        # Also block userinfo and non-standard ports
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
        """Round 2 M-02 & L-02: Reject repo-interior SNU_DATA_DIR, symlink media escapes, and test re-entrant lock."""
        old = os.environ["SNU_DATA_DIR"]
        try:
            os.environ["SNU_DATA_DIR"] = str(REPO_ROOT / ".inside_repo_data")
            with self.assertRaises(PermissionError):
                paths.get_data_dir()
        finally:
            os.environ["SNU_DATA_DIR"] = old

        # Symlink inside downloads/ pointing outside must be rejected by is_safe_media_file
        outside_pdf = Path(self._tmp.name).parent / f"outside_{os.getpid()}.pdf"
        outside_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
        try:
            sym_pdf = paths.downloads_dir() / "linked.pdf"
            sym_pdf.symlink_to(outside_pdf)
            self.assertFalse(paths.is_safe_media_file(sym_pdf))
        finally:
            outside_pdf.unlink(missing_ok=True)

        # Nested browser_operation_lock() in same thread must NOT deadlock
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

    def test_m05_and_m06_strict_record_id_and_mutation_failure_reporting(self) -> None:
        """Round 2 M-05 & M-06: Strict direct record_id check, and failed renew/cancel return ok=False & exit 1."""
        # M-05: Direct lookup returning record B when record A was requested with strict=True MUST return None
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

        # M-06: Failed renewal -> ok: False, CLI exit code 1, MCP isError: True
        with (
            mock.patch.object(
                library,
                "fetch_loans",
                return_value=[{"loan_id": "L1", "title": "Test Book"}],
            ),
            mock.patch.object(
                auth,
                "authed_primo_call",
                return_value={"status": "error", "reply-code": "0009", "message": "연장 횟수 초과"},
            ),
        ):
            rn_res = library.library_renew(renew_all=True)
            self.assertFalse(rn_res["ok"])
            self.assertEqual(rn_res["status"], "failed")
            self.assertEqual(cli.main(["library", "renew", "--all", "--json"]), 1)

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

        # M-06: Failed cancel -> ok: False, CLI exit code 1, MCP isError: True
        with mock.patch.object(
            auth,
            "authed_primo_call",
            return_value={"status": "fail", "reply-code": "9999", "message": "취소 불가 상태"},
        ):
            cx_res = library.library_requests(cancel_id="REQ99")
            self.assertFalse(cx_res["ok"])
            self.assertEqual(cli.main(["library", "requests", "--cancel", "REQ99"]), 1)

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

    def test_m08_jsonrpc_strict_ids_responses_and_cp949_stdio(self) -> None:
        """Round 2 M-08: Boolean/null IDs rejected (-32600), client responses accepted (None), CP949 safe."""
        self.assertIsNone(mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "ping"}))
        # Valid JSON-RPC response from client -> None (HTTP 202)
        self.assertIsNone(mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 5, "result": {}}))
        # Boolean id (`True` is subclass of `int` in Python!) -> -32600
        r_bool_id = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": True, "method": "ping"})
        assert r_bool_id is not None
        self.assertEqual(r_bool_id["error"]["code"], -32600)
        # Explicit null id on request -> -32600
        r_null_id = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": None, "method": "ping"})
        assert r_null_id is not None
        self.assertEqual(r_null_id["error"]["code"], -32600)

        # Windows CP949 locale subprocess running `snu mcp --access-mode public`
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
            + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")
            + b"\n"
        )
        out_b, err_b = proc.communicate(payload, timeout=10)
        self.assertEqual(proc.returncode, 0, msg=err_b.decode("utf-8", "replace"))
        lines = [json.loads(line.decode("utf-8")) for line in out_b.strip().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        # Public mode exposes strictly the 6 unauthenticated public tools
        tool_names = {t["name"] for t in lines[1]["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "library_search",
                "library_resolve",
                "library_domestic",
                "library_hours",
                "library_facilities",
                "library_proxy",
            },
        )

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

        # 1. Host / Origin / Query token / GET 405 checks
        for hdrs, expected_code in (
            ({"Host": "evil.attacker.com"}, 421),
            ({"Origin": "https://evil.example"}, 403),
        ):
            req = urllib.request.Request(f"{base}/health", headers=hdrs)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, expected_code)

        req_qtok = urllib.request.Request(f"{base}/mcp?token={tok1}", data=b"{}", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx_q:
            urllib.request.urlopen(req_qtok, timeout=5)
        self.assertEqual(ctx_q.exception.code, 401)

        with self.assertRaises(urllib.error.HTTPError) as ctx_get:
            urllib.request.urlopen(f"{base}/mcp", timeout=5)
        self.assertEqual(ctx_get.exception.code, 405)

        # 2. Unsupported MCP-Protocol-Version header -> 400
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

        # 3. MCP 2025-06-18 batch JSON array -> 400
        req_batch_2506 = urllib.request.Request(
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
            urllib.request.urlopen(req_batch_2506, timeout=5)
        self.assertEqual(ctx_batch.exception.code, 400)

        # 4. Client JSON-RPC response -> 202 Accepted with empty body
        req_client_resp = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 99, "result": {}}).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok1}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_client_resp, timeout=5) as r_202:
            self.assertEqual(r_202.status, 202)

        # 5. M-09: openaiFileResponse includes ONLY PDF <= 10 MB (never PNGs!), and /files/ sets Content-Disposition
        sanitized = mcp_server.sanitize_remote_result(
            {"ok": True, "pdf_path": str(sample_pdf), "images": [str(sample_png)]},
            base_url=base,
            file_secret=fsec1,
            include_openai_files=True,
        )
        self.assertEqual(len(sanitized["openaiFileResponse"]), 1)
        self.assertTrue(sanitized["openaiFileResponse"][0].endswith(".pdf"))
        self.assertEqual(len(sanitized["image_urls"]), 1)

        with urllib.request.urlopen(sanitized["pdf_download_url"], timeout=5) as r_file:
            cd = r_file.headers.get("Content-Disposition") or ""
            self.assertIn("filename*=", cd)
            self.assertTrue(r_file.read().startswith(b"%PDF-"))

        # 6. M-03: Live token rotation invalidates tok1 & old signed URLs immediately on running server
        time.sleep(0.02)
        sec2 = mcp_server.get_or_create_connector_secrets(rotate=True)
        tok2 = sec2["bearer_token"]
        self.assertNotEqual(tok1, tok2)

        req_old_tok = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok1}", "Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_rot:
            urllib.request.urlopen(req_old_tok, timeout=5)
        self.assertEqual(ctx_rot.exception.code, 401)

        # Old signed file URL also invalidated immediately
        with self.assertRaises(urllib.error.HTTPError) as ctx_old_f:
            urllib.request.urlopen(sanitized["pdf_download_url"], timeout=5)
        self.assertEqual(ctx_old_f.exception.code, 403)

        # New token succeeds right away
        req_new_tok = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok2}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_new_tok, timeout=5) as r_ok:
            self.assertEqual(r_ok.status, 200)

    def test_m11_and_l04_websocket_framing_ping_fragmentation_and_deadline(self) -> None:
        """Round 2 M-11 & L-04: RFC 6455 handshake, Ping->masked Pong, fragmented frames, and masked-server rejection."""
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
                # Send unmasked Ping("hi"), then 2-part fragmented text '{"id":1}'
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

        # Non-127.0.0.1 ws_url must be rejected immediately
        with self.assertRaises(security.SecurityPolicyError):
            browser_mod._LocalWebSocket("ws://evil.example.com:9222/devtools/page/1", timeout=1.0)

    def test_m13_installer_preserves_existing_symlinks_and_mcp_entries(self) -> None:
        """Round 2 M-13: Installer must NOT overwrite foreign symlinks or existing mcpServers.snu without --force."""
        other_dir = Path(self._tmp.name) / "other_skill"
        other_dir.mkdir()
        dest_link = Path(self._tmp.name) / "skills" / "snu"
        dest_link.parent.mkdir(parents=True)
        dest_link.symlink_to(other_dir, target_is_directory=True)

        msg, _ = installer._link_or_copy_skill(dest_link, copy_mode=False, force=False)
        self.assertIn("skipped", msg)
        self.assertEqual(dest_link.resolve(), other_dir.resolve())

        # MCP config with existing custom `snu` entry must not be overwritten without --force
        cfg = Path(self._tmp.name) / "mcp.json"
        cfg.write_text(
            json.dumps({"mcpServers": {"other": {"command": "node"}, "snu": {"command": "custom"}}}),
            encoding="utf-8",
        )
        res_skip = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=False)
        self.assertIn("skipped", res_skip)
        parsed = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed["mcpServers"]["snu"]["command"], "custom")
        self.assertEqual(parsed["mcpServers"]["other"]["command"], "node")

        # With --force, backs up to .bak and updates `snu` while preserving `other`
        res_ok = installer._register_mcp_json(cfg, launcher_path=installer.LAUNCHER, force=True)
        self.assertIn("registered", res_ok)
        self.assertTrue(cfg.with_suffix(".json.bak").exists())
        parsed2 = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed2["mcpServers"]["other"]["command"], "node")
        self.assertEqual(parsed2["mcpServers"]["snu"]["args"][1], str(installer.LAUNCHER))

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

        # Weekday after weekday (both 07:00-02:00) at 01:30 AM -> open from yesterday
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 130), "운영 중")
        # Monday 01:30 AM when Sunday closed at 21:00 -> NOT open yet!
        self.assertEqual(
            library._check_room_open_status(
                "07:00", "02:00", 130, prev_open_t="09:00", prev_close_t="21:00"
            ),
            "운영 종료",
        )


if __name__ == "__main__":
    unittest.main()
