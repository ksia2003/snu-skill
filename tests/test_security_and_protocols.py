"""
Automated regression tests covering all Critical, High, and Medium findings
from the Opus & Astra security and protocol audits.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from snu_core import library, mcp_server, paths, registry, security  # noqa: E402


class SecurityAndProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_data_dir = os.environ.get("SNU_DATA_DIR")
        os.environ["SNU_DATA_DIR"] = self._tmp.name

    def tearDown(self) -> None:
        if self._old_data_dir is None:
            os.environ.pop("SNU_DATA_DIR", None)
        else:
            os.environ["SNU_DATA_DIR"] = self._old_data_dir
        self._tmp.cleanup()

    def test_c1_secret_files_cannot_be_signed_or_read_remotely(self) -> None:
        """C1: auth.json / connector_secret.json must NEVER be signed or read via remote pdf tools."""
        auth_p = paths.auth_file()
        paths.write_private_json(auth_p, {"jwt": "secret.jwt.value"})
        sec_p = paths.connector_secret_file()
        paths.write_private_json(sec_p, {"bearer_token": "topsecret", "file_secret": "hmacsecret"})

        self.assertFalse(paths.is_safe_media_file(auth_p))
        self.assertFalse(paths.is_safe_media_file(sec_p))
        self.assertIsNone(mcp_server.sign_media_file(auth_p, "hmacsecret", int(time.time()) + 3600))

        # Remote pdf_toc / pdf_view must reject auth.json and /etc/passwd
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

    def test_c2_out_path_removed_from_remote_schema_and_rejected(self) -> None:
        """C2: Remote `library_download` must reject `out_path` with -32602."""
        dl_spec = registry.TOOL_MAP["library_download"]
        self.assertNotIn("out_path", dl_spec.schema["properties"])
        resp = mcp_server.handle_jsonrpc_message(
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
        assert resp is not None
        self.assertEqual(resp["error"]["code"], -32602)

    def test_ssrf_blocks_loopback_and_private_ips(self) -> None:
        """Astra C-02: SSRF guard must reject localhost, 127.0.0.1, 169.254.169.254, 10.x, file://."""
        for bad_url in (
            "http://127.0.0.1:8765/health",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(security.SecurityPolicyError):
                security.validate_external_url(bad_url)

    def test_h12_strict_boolean_schema_rejects_string_false(self) -> None:
        """Astra H-12: `submit: 'false'` string must NOT evaluate to Python `bool('false') == True`."""
        resp = mcp_server.handle_jsonrpc_message(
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
        assert resp is not None
        self.assertEqual(resp["error"]["code"], -32602)

    def test_jsonrpc_errors_and_notifications_and_cp949_safety(self) -> None:
        """M1/M4/M5/H14: Malformed JSON-RPC messages must return proper error codes and survive CP949."""
        # Notification without id (even `ping`) must return None
        self.assertIsNone(mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "ping"}))
        # Non-dict params -> -32602
        r1 = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": [1, 2]})
        self.assertEqual(r1["error"]["code"], -32602)
        # Non-str method -> -32600
        r2 = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": 123})
        self.assertEqual(r2["error"]["code"], -32600)
        # Unknown tool -> -32602
        r3 = mcp_server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "no_such_tool"}}
        )
        self.assertEqual(r3["error"]["code"], -32602)

        # Simulate Windows CP949 locale subprocess running `snu mcp`
        env = dict(os.environ, LC_ALL="C", PYTHONIOENCODING="cp949", SNU_DATA_DIR=self._tmp.name)
        proc = subprocess.Popen(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "snu"), "mcp"],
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
        self.assertEqual(len(lines[1]["result"]["tools"]), 18)

    def test_http_dns_rebinding_origin_get405_and_expiring_signed_files(self) -> None:
        """C3, H1, H2, M2, M7: Host/Origin check, no query token, GET /mcp 405, expiring signed files."""
        # Non-loopback --no-auth must fail immediately
        with self.assertRaises(RuntimeError):
            mcp_server.run_http_connector(host="0.0.0.0", port=0, require_auth=False)

        # Create a valid PDF in downloads_dir()
        sample_pdf = paths.downloads_dir() / "sample.pdf"
        sample_pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n")

        sec = mcp_server.get_or_create_connector_secrets()
        tok = sec["bearer_token"]
        fsec = sec["file_secret"]

        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()

        t = threading.Thread(
            target=mcp_server.run_http_connector,
            kwargs={
                "host": "127.0.0.1",
                "port": port,
                "public_url": f"http://127.0.0.1:{port}",
                "require_auth": True,
                "read_only_mode": True,
            },
            daemon=True,
        )
        t.start()
        base = f"http://127.0.0.1:{port}"
        for _ in range(30):
            try:
                urllib.request.urlopen(f"{base}/health", timeout=1)
                break
            except Exception:
                time.sleep(0.1)

        # 1. DNS rebinding evil Host header -> 421
        req_bad_host = urllib.request.Request(f"{base}/health", headers={"Host": "evil.attacker.com"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_bad_host, timeout=5)
        self.assertEqual(ctx.exception.code, 421)

        # 2. Evil browser Origin header -> 403, and no wildcard CORS
        req_bad_origin = urllib.request.Request(f"{base}/health", headers={"Origin": "https://evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req_bad_origin, timeout=5)
        self.assertEqual(ctx2.exception.code, 403)

        # 3. Query-string `?token=` must NOT authenticate (401)
        req_qtok = urllib.request.Request(f"{base}/mcp?token={tok}", data=b"{}", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx3:
            urllib.request.urlopen(req_qtok, timeout=5)
        self.assertEqual(ctx3.exception.code, 401)

        # 4. GET /mcp -> 405 Method Not Allowed
        with self.assertRaises(urllib.error.HTTPError) as ctx4:
            urllib.request.urlopen(f"{base}/mcp", timeout=5)
        self.assertEqual(ctx4.exception.code, 405)

        # 5. Read-only mode must omit mutation tools (`library_renew`, `library_hold`, `auth_login`)
        oa = json.loads(urllib.request.urlopen(f"{base}/openapi.json", timeout=5).read().decode("utf-8"))
        self.assertNotIn("/api/tools/library_hold", oa["paths"])
        self.assertNotIn("requestBody", oa["paths"]["/api/tools/auth_status"]["post"])

        # 6. Valid vs expired signed media URL
        now = int(time.time())
        rel, valid_sig = mcp_server.sign_media_file(sample_pdf, fsec, now + 60)  # type: ignore[misc]
        data = urllib.request.urlopen(f"{base}/files/{now + 60}/{valid_sig}/{rel}", timeout=5).read()
        self.assertTrue(data.startswith(b"%PDF-"))

        _, expired_sig = mcp_server.sign_media_file(sample_pdf, fsec, now - 10)  # type: ignore[misc]
        with self.assertRaises(urllib.error.HTTPError) as ctx5:
            urllib.request.urlopen(f"{base}/files/{now - 10}/{expired_sig}/{rel}", timeout=5)
        self.assertEqual(ctx5.exception.code, 403)

    def test_library_parsing_and_dos_guards(self) -> None:
        """M7, M12, M18: DoS page range, multi-author $$Q, DDMMYYYY starting with 20, midnight hours."""
        # 1-999999999 must return 10 items in microseconds
        t0 = time.monotonic()
        pages = library.parse_page_spec("1-999999999", None)
        self.assertEqual(pages, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertLess(time.monotonic() - t0, 0.05)

        # Multi-author $$Q subfields must preserve BOTH authors
        authors = library.clean_pnx_text(["Kim, Cheolsu$$Q김철수", "Lee, Younghee$$Q이영희"])
        self.assertEqual(authors, "Kim, Cheolsu ; Lee, Younghee")

        # "20012026" (20 Jan 2026) must parse to 2026-01-20
        fmt_date, _ = library.parse_due_days("20012026")
        self.assertEqual(fmt_date, "2026-01-20")

        # Midnight-crossing room hours (07:00 - 02:00) at 01:30 AM must be "운영 중"
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 130), "운영 중")
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 430), "운영 종료")


if __name__ == "__main__":
    unittest.main()
