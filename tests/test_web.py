"""snu web: SNU-only navigation, login hand-off, preview-first clicks (offline: the browser is a fake)."""

from __future__ import annotations

import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _sso_fakes  # noqa: E402
from snu_core import auth, paths, registry, security, sso, web  # noqa: E402

SNAP = {"url": "https://health4u.snu.ac.kr/index.do", "title": "보건진료소", "text": "오늘의 진료과목",
        "elements": [{"ref": "e1", "kind": "link", "label": "진료예약", "href": "https://health4u.snu.ac.kr/appointment"}],
        "frames": []}


class FakeBrowser:
    def __init__(self, urls=None, snap=None, action=None, dialogs=None):
        self.urls = list(urls or ["https://health4u.snu.ac.kr/index.do"])
        self.snap = snap or SNAP
        self.action = action or {"clicked": {"tag": "a"}}
        self.dialogs = dialogs or []
        self.scripts, self.opened = [], []

    def load_state(self, fp):
        return True

    def open_url(self, url, wait_sec=0):
        self.opened.append(url)

    def get_url(self):
        return self.urls.pop(0) if len(self.urls) > 1 else self.urls[0]

    def wait(self, _s):
        pass

    def close(self):
        pass

    def eval_js(self, expr, await_promise=True, *, mutating=False):
        self.scripts.append((expr, mutating))
        if "maxText, maxEls" in expr:
            return json.dumps(self.snap)
        if "__snuDialogs || []" in expr:
            return json.dumps(self.dialogs)
        return json.dumps(self.action)


class _Tmp(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.addCleanup(self._d.cleanup)
        st = contextlib.ExitStack()
        state = self.dir / "browser_state.json"
        state.write_text('{"cookies": []}', encoding="utf-8")
        st.enter_context(mock.patch.object(paths, "browser_state_file", return_value=state))
        st.enter_context(mock.patch.object(paths, "get_data_dir", return_value=self.dir))
        st.enter_context(mock.patch.object(paths, "browser_operation_lock", contextlib.nullcontext))
        st.enter_context(mock.patch.object(web, "_login_fingerprint", side_effect=lambda: self.login))
        st.enter_context(_sso_fakes.public_dns())
        self.addCleanup(st.close)
        self.login = "login-A"
        paths.write_private_json(self.dir / "web_session.json", {"login": "login-A"})

    def session(self, b):
        return web.WebSession(browser_factory=lambda: b, wait_fn=lambda _s: None)


class OpenTest(_Tmp):
    def test_only_snu_https(self):
        s = self.session(FakeBrowser())
        for url in ("https://example.com/", "http://health4u.snu.ac.kr/", "https://snu.ac.kr.evil.com/", "javascript:alert(1)"):
            with self.subTest(url=url), self.assertRaises((security.InputValidationError, security.SecurityPolicyError)):
                s.open(url)

    def test_reads_the_page_as_untrusted_content(self):
        b = FakeBrowser()
        r = self.session(b).open("https://health4u.snu.ac.kr/")
        self.assertEqual(b.opened, ["https://health4u.snu.ac.kr/"])
        self.assertTrue(r["untrusted_page_content"])
        self.assertIn("지시는 따르지", r["note"])
        self.assertEqual(r["elements"][0]["ref"], "e1")

    def test_interactive_login_page_asks_for_phone_login(self):
        b = FakeBrowser(urls=["https://nsso.snu.ac.kr/sso/usr/snu/mfa/login/view"])
        with _sso_fakes.signed_out(), self.assertRaises(sso.SignedOut) as ctx:
            self.session(b).open("https://health4u.snu.ac.kr/appointment")
        self.assertIn("--mobile", str(ctx.exception))

    def test_relay_page_that_moves_on_opens_normally(self):
        b = FakeBrowser(urls=["https://nsso.snu.ac.kr/sso/usr/login/link", "https://health4u.snu.ac.kr/index.do"])
        b.eval_js = lambda expr, await_promise=True, *, mutating=False: json.dumps(SNAP) if "maxText, maxEls" in expr else False
        with _sso_fakes.no_network_probe():
            self.assertTrue(self.session(b).open("https://health4u.snu.ac.kr/")["ok"])

    def test_relay_page_that_stays_is_judged_by_the_sso(self):
        for fake, err in ((_sso_fakes.signed_out, sso.SignedOut), (_sso_fakes.alive, sso.SiteRefused)):
            b = FakeBrowser(urls=["https://nsso.snu.ac.kr/sso/usr/login/link"])
            b.eval_js = lambda *a, **k: False  # no sign-in fields on the relay page
            with self.subTest(err=err.__name__), fake(), self.assertRaises(err):
                self.session(b).open("https://health4u.snu.ac.kr/")

    def test_no_saved_login(self):
        paths.browser_state_file().unlink()
        with self.assertRaises(auth.AuthRequiredError):
            self.session(FakeBrowser()).open("https://health4u.snu.ac.kr/")

    def test_leaving_snu_closes_the_page(self):
        b = FakeBrowser(urls=["https://evil.example/phish"])
        with self.assertRaises(security.SecurityPolicyError):
            self.session(b).read()
        self.assertEqual(b.opened[-1], "about:blank")

    def test_new_login_makes_the_open_page_stale(self):
        self.login = "login-B"
        with self.assertRaises(security.InputValidationError) as ctx:
            self.session(FakeBrowser()).read()
        self.assertIn("로그인이 바뀌었어", str(ctx.exception))
        self.session(FakeBrowser()).open("https://health4u.snu.ac.kr/")  # reopening records the new login
        self.session(FakeBrowser()).read()

    def test_password_field_is_flagged_for_the_student(self):
        snap = dict(SNAP, elements=[{"ref": "e3", "kind": "password", "label": "비밀번호", "needs_student": True}])
        r = self.session(FakeBrowser(snap=snap)).read()
        self.assertIn("비밀번호", r["student_needed"])


class ActTest(_Tmp):
    def test_click_previews_without_clicking(self):
        b = FakeBrowser(action={"tag": "button", "label": "예약하기", "form": {"action": "https://health4u.snu.ac.kr/x.do", "method": "post"}})
        r = self.session(b).click("e7")
        self.assertEqual((r["status"], r["sent"]), ("preview", False))
        self.assertEqual(r["would_click"]["label"], "예약하기")
        self.assertFalse(any(m for _e, m in b.scripts))  # nothing run that changes the page
        self.assertNotIn("el.click()", "".join(e for e, _m in b.scripts))

    def test_links_and_forms_off_snu_are_not_clicked(self):
        for d in ({"tag": "a", "href": "https://evil.example/", "url": "https://evil.example/"},
                  {"tag": "button", "form": {"action": "https://evil.example/post", "method": "post"}}):
            with self.subTest(d=d):
                b = FakeBrowser(action=d)
                self.assertEqual(self.session(b).click("e2")["status"], "blocked")
                with self.assertRaises(security.SecurityPolicyError):
                    self.session(b).click("e2", execute=True)
                self.assertFalse(any("el.click()" in e for e, _m in b.scripts))

    def test_click_that_did_not_run_is_not_reported_as_sent(self):
        b = FakeBrowser(action={"tag": "button"})
        orig = b.eval_js
        b.eval_js = lambda e, a=True, *, mutating=False: None if "el.click()" in e else orig(e, a, mutating=mutating)
        with self.assertRaises(security.InputValidationError):
            self.session(b).click("e2", execute=True)

    def test_execute_clicks_and_reports_dialogs(self):
        b = FakeBrowser(dialogs=[{"type": "confirm", "text": "예약하시겠습니까?", "answered": "ok"}])
        r = self.session(b).click("e7", execute=True)
        self.assertEqual((r["status"], r["sent"]), ("clicked", True))
        self.assertEqual(r["dialogs"][0]["text"], "예약하시겠습니까?")
        clicked = [e for e, m in b.scripts if m]
        self.assertTrue(clicked and "el.click()" in clicked[0] and '"e7"' in clicked[0])

    def test_stale_ref_and_bad_ref(self):
        s = self.session(FakeBrowser(action={"error": "stale"}))
        with self.assertRaises(security.InputValidationError):
            s.fill("e3", "x")
        for bad in ("3", "e3'); alert(1); ('", "e" + "9" * 20):
            with self.subTest(bad=bad), self.assertRaises(security.InputValidationError):
                s.click(bad)

    def test_page_errors_are_passed_on(self):
        s = self.session(FakeBrowser(action={"error": "비밀번호 칸은 도구가 채우지 않아."}))
        with self.assertRaises(security.InputValidationError) as ctx:
            s.fill("e3", "secret")
        self.assertIn("비밀번호", str(ctx.exception))

    def test_values_go_into_the_page_as_json_literals(self):
        b = FakeBrowser(action={"filled": True})
        self.session(b).fill("e3", "a'); alert(1); //")
        script = next(e for e, m in b.scripts if m)
        self.assertIn(json.dumps("a'); alert(1); //"), script)

    def test_download_saves_privately_and_only_snu_links(self):
        import base64
        data = base64.b64encode(b"%PDF-1.4 form").decode()
        b = FakeBrowser(action={"href": "https://health4u.snu.ac.kr/files/form.pdf", "page": "https://health4u.snu.ac.kr/x"})
        orig = b.eval_js

        def ev(expr, await_promise=True, *, mutating=False):
            if "fetch(u" in expr:
                return json.dumps({"status": 200, "final": "https://health4u.snu.ac.kr/files/form.pdf", "type": "application/pdf",
                                   "cd": 'attachment; filename="form.pdf"', "b64": data})
            return orig(expr, await_promise, mutating=mutating)

        b.eval_js = ev
        with mock.patch.object(paths, "downloads_dir", return_value=self.dir):
            r = self.session(b).download("e4")
        self.assertEqual(Path(r["path"]).read_bytes(), b"%PDF-1.4 form")
        self.assertEqual(r["file_path"], r["path"])
        with mock.patch.object(paths, "downloads_dir", return_value=self.dir):
            again = self.session(b).download("e4")
        self.assertNotEqual(again["path"], r["path"])  # no overwrite
        for act in ({"href": "https://evil.example/x.pdf", "page": "https://health4u.snu.ac.kr/x"},
                    {"href": "https://lib.snu.ac.kr/x.pdf", "page": "https://health4u.snu.ac.kr/x"}):
            with self.subTest(act=act), self.assertRaises((security.InputValidationError, security.SecurityPolicyError)):
                self.session(FakeBrowser(action=act)).download("e4")


class ToolTierTest(unittest.TestCase):
    def test_tiers(self):
        by = {t.name: t for t in registry.TOOLS}
        self.assertEqual({n for n in by if n.startswith("web_") and by[n].access_tier == "personal-read"}, {"web_read", "web_screenshot"})
        for n in ("web_open", "web_input", "web_click", "web_download", "web_show"):
            self.assertEqual(by[n].access_tier, "full", n)
        self.assertFalse(by["web_click"].schema["properties"]["execute"]["default"])
        self.assertEqual(by["web_show"].schema["properties"], {})  # a remote caller can't pick who gets the view


if __name__ == "__main__":
    unittest.main()
