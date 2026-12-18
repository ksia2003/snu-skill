"""Tuition bill PDF through the school's OZ viewer (offline: browser, viewer and report server are fakes)."""

from __future__ import annotations

import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from snu_core import mysnu, oz_report, paths, registry, security, tuition

PDF = b"%PDF-1.4 fake bill\n%%EOF\n"


class FakeViewerBrowser:
    """Walks the viewer as seen live: page renders, OK dialog, then the export form."""

    def __init__(self, *, pages=2, alert=None, user=True, exports=True):
        self.pages, self.alert, self.user, self.exports = pages, alert, user, exports
        self.scripts = []
        self.saved_reason = None
        self.confirmed = False

    def load_state(self, fp):
        return True

    def open_url(self, url, wait_sec=0):
        self.url = url

    def get_url(self):
        return "https://my.snu.ac.kr/p/ST/" if "my.snu" in self.url else "https://shine.snu.ac.kr/mysnu/x"

    def wait(self, _s):
        pass

    def close(self):
        pass

    def eval_js(self, expr, await_promise=True, *, mutating=False):
        self.scripts.append(expr)
        if "document.createElement('form')" in expr:
            return "posted" if self.user else "no-user"
        if "TOTAL_PAGE" in expr:
            return self.pages
        if "__snuOzForm = null" in expr:
            return "ready"
        if expr.startswith("execute('save'"):
            self.saved_reason = json.loads(expr[len("execute('save', "):-1])
            return None
        if "if (window.__snuOzForm) return 'form'" in expr:
            if self.alert:
                return "alert"
            if not self.confirmed:
                self.confirmed = True
                return "confirmed"
            return "form" if self.exports else "wait"
        if expr == "JSON.stringify(window.__snuOzForm)":
            return json.dumps({"action": oz_report.EXPORT_URL, "fields": {"ozd1": "x", "doc.cnt": "1"}})
        if expr == "JSON.stringify(window.__snuAlerts)":
            return json.dumps([self.alert])
        return None


class FakeOpener:
    def __init__(self, body=PDF):
        self.body = body
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        body = self.body

        class R:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return body

        return R()


class _Tmp(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.addCleanup(self._d.cleanup)
        st = contextlib.ExitStack()
        state = self.dir / "browser_state.json"
        state.write_text("{}", encoding="utf-8")
        st.enter_context(mock.patch.object(paths, "browser_state_file", return_value=state))
        st.enter_context(mock.patch.object(paths, "get_data_dir", return_value=self.dir))
        st.enter_context(mock.patch.object(paths, "browser_operation_lock", contextlib.nullcontext))
        # the SHINE session the viewer is opened with (handed over by the SSO module)
        st.enter_context(mock.patch.object(mysnu.ShineClient, "_shine_cookies",
                                           return_value=[{"domain": "shine.snu.ac.kr", "name": "JSESSIONID", "value": "x", "path": "/"}]))
        self.addCleanup(st.close)


class ExportTest(_Tmp):
    def _export(self, browser, opener=None):
        return oz_report.export_pdf("uni/x.ozr", "x", {"strStuno": "__SNU_USER_NO__", "strSchyy": "2099"},
                                    reason="  본인\n보관용 ", browser_factory=lambda: browser, opener=opener or FakeOpener(), wait_sec=0.3)

    def test_viewer_save_flow_gives_the_pdf(self):
        b, op = FakeViewerBrowser(), FakeOpener()
        raw, pages = self._export(b, op)
        self.assertEqual((raw, pages), (PDF, 2))
        self.assertEqual(b.saved_reason, "본인 보관용")  # the reason the school records, one line
        posted = next(s for s in b.scripts if "createElement('form')" in s)
        self.assertIn("strStuno:__SNU_USER_NO__", posted)  # filled from the page, not from here
        self.assertIn(oz_report.VIEWER_PATH, posted)
        self.assertEqual(op.requests[0].full_url, oz_report.EXPORT_URL)

    def test_failures_stop(self):
        for b, word in ((FakeViewerBrowser(pages=0), "그리지"), (FakeViewerBrowser(alert="홍길동 학생은 권한 없음"), "막았어"),
                        (FakeViewerBrowser(user=False), "학생 정보"), (FakeViewerBrowser(exports=False), "시작하지 않았어")):
            with self.subTest(word=word):
                with self.assertRaises(RuntimeError) as ctx:
                    self._export(b)
                self.assertIn(word, str(ctx.exception))
                self.assertNotIn("홍길동", str(ctx.exception))

    def test_export_target_and_answer_are_checked(self):
        with self.assertRaises(RuntimeError):
            oz_report._send_export({"action": "https://evil.example/x", "fields": {}}, opener=FakeOpener())
        with self.assertRaises(RuntimeError):
            oz_report._send_export({"action": oz_report.EXPORT_URL, "fields": {}}, opener=FakeOpener(b"<html>"))
        with self.assertRaises(RuntimeError):  # cut off before the end
            oz_report._send_export({"action": oz_report.EXPORT_URL, "fields": {}}, opener=FakeOpener(b"%PDF-1.4 half"))


class BillPdfTest(_Tmp):
    TERM = {"schyy": "2099", "shtmFg": "U000200001", "detaShtmFg": "U000300001", "bdegrSystemFg": "U000100001"}

    class Client:
        def __init__(self, std_fg="U060100001"):
            self.std_fg = std_fg

        def call(self, path, body, pgm, **kw):
            if path.endswith("findTuitNotiDocPrn02.action"):
                return {"SNU": [{"regStdFg": self.std_fg}]}
            if path.endswith("findRecherPnfeNotiDocPrn02.action"):
                return {"SNU": [{"regKndFg": "K1", "usrDef2": "D2"}]}
            return {}

    def _run(self, site, std_fg="U060100001", partial=None, **kw):
        info = {"term": "2099년 1학기", "has_bill": True, "site": site}
        if partial:
            info["partial_errors"] = partial
        calls = []

        def exporter(report, odi, params, **k):
            calls.append((report, odi, params, k))
            return PDF, 2

        with mock.patch.object(tuition, "_term_codes", return_value=dict(self.TERM)), \
                mock.patch.object(tuition, "tuition_bill", return_value=info), \
                mock.patch.object(paths, "downloads_dir", return_value=self.dir):
            return tuition.tuition_bill_pdf(client=self.Client(std_fg), exporter=exporter, **kw), calls

    OPEN = {"registration_target": True, "leave_applicant": False, "bill_print_open": True}

    def test_saves_the_pdf_with_the_page_params(self):
        r, calls = self._run(dict(self.OPEN), reason="장학 서류")
        self.assertEqual((r["status"], r["pages"]), ("saved", 2))
        self.assertEqual(Path(r["path"]).read_bytes(), PDF)
        self.assertEqual(r["file_path"], r["path"])  # remote connectors sign a download link from this
        import os
        import stat
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(r["path"]).st_mode), 0o600)
        report, odi, params, kw = calls[0]
        self.assertEqual((report, odi), ("uni/enro/rego/StdTuitNotiDocType2Prn.ozr", "StdTuitNotiDocType2Prn"))
        self.assertEqual((params["strRegKndFg"], params["strRegKndUsrDef"], params["strPgmCd"]), ("K1", "D2", "S020101"))
        self.assertEqual(params["strStuno"], "__SNU_USER_NO__")
        self.assertEqual(kw["reason"], "장학 서류")

    def test_other_student_kinds_use_their_form(self):
        _r, calls = self._run(dict(self.OPEN), std_fg="U060100003")
        self.assertEqual(calls[0][1], "SpclTlsnrTuitNotiDocPrn")
        self.assertEqual(calls[0][2]["strRegStdFg"], "U060100003")
        _r, calls = self._run(dict(self.OPEN), layout=1)
        self.assertEqual(calls[0][1], "StdTuitNotiDocType1Prn")

    def test_same_checks_as_the_school_screen(self):
        for site, word in ((dict(self.OPEN, leave_applicant=True), "휴학"), (dict(self.OPEN, bill_print_open=False), "출력 기간"),
                           (dict(self.OPEN, registration_target=False), "고지서")):
            with self.subTest(word=word):
                r, calls = self._run(site)
                self.assertEqual(r["status"], "not_ready")
                self.assertTrue(any(word in p for p in r["problems"]), r["problems"])
                self.assertEqual(calls, [])

    def test_overwrite_gets_private_permissions_and_symlinks_are_refused(self):
        import os
        import stat
        if os.name == "nt":
            self.skipTest("POSIX permissions")
        old = self.dir / "서울대_등록금고지서_2099년_1학기.pdf"
        old.write_bytes(b"old")
        os.chmod(old, 0o644)
        r, _ = self._run(dict(self.OPEN))
        self.assertEqual(stat.S_IMODE(os.stat(r["path"]).st_mode), 0o600)
        Path(r["path"]).unlink()
        target = self.dir / "elsewhere.pdf"
        target.write_bytes(b"x")
        os.symlink(target, self.dir / Path(r["path"]).name)
        with self.assertRaises(PermissionError):
            self._run(dict(self.OPEN))
        self.assertEqual(target.read_bytes(), b"x")

    def test_failed_checks_do_not_echo_school_text(self):
        r, calls = self._run(dict(self.OPEN), partial=["print_period: 마이스누가 요청을 거절했어: 홍길동 학생 오류"])
        self.assertEqual(r["status"], "not_ready")
        self.assertNotIn("홍길동", json.dumps(r, ensure_ascii=False))
        self.assertEqual(calls, [])

    def test_bad_out_path_stops_before_the_school_records_anything(self):
        with mock.patch.object(tuition, "tuition_bill", side_effect=AssertionError("checked the school first")):
            with self.assertRaises((security.InputValidationError, security.SecurityPolicyError)):
                tuition.tuition_bill_pdf(out_path="/etc/passwd.txt", client=self.Client(), exporter=lambda *a, **k: (PDF, 1))

    def test_bad_layout_and_tool_tier(self):
        with self.assertRaises(security.InputValidationError):
            tuition.tuition_bill_pdf(layout=3, client=self.Client())
        spec = next(t for t in registry.TOOLS if t.name == "mysnu_tuition_bill_pdf")
        self.assertEqual((spec.access_tier, spec.read_only), ("personal-read", False))


if __name__ == "__main__":
    unittest.main()
