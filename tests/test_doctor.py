"""snu doctor: one read per area through the tools' own handlers (offline: handlers are fakes)."""

from __future__ import annotations

import unittest

from snu_core import auth, doctor, registry, security


class DoctorTest(unittest.TestCase):
    def test_every_check_is_a_read_only_tool(self):
        for tool, _args, _label, page, _login in doctor.CHECKS:
            spec = registry.TOOL_MAP[tool]
            self.assertTrue(spec.read_only, tool)
            self.assertTrue(page.startswith("https://") and ".snu.ac.kr" in page, tool)

    def test_statuses_and_fallback(self):
        def broken(_a):
            raise RuntimeError("학교 응답 형식이 바뀌었어")

        from snu_core import sso

        def login(_a):
            raise sso.SignedOut("로그인 필요")

        def token(_a):
            raise auth.AuthRequiredError("eTL 토큰을 다시 발급해 줘")

        def refused(_a):
            raise sso.SiteRefused("경력개발센터", "세션을 받지 못했어")

        handlers = {c[0]: (lambda _a: {"ok": True}) for c in doctor.CHECKS}
        handlers.update(sugang_search=broken, mysnu_record=login, etl_courses=token, career_my=refused)
        r = doctor.run(handlers=handlers)
        by = {c["tool"]: c for c in r["checks"]}
        self.assertEqual(by["sugang_search"]["status"], "broken")
        self.assertEqual(by["sugang_search"]["use_instead"], "snu web open https://sugang.snu.ac.kr/")
        self.assertEqual(by["mysnu_record"]["status"], "login_needed")
        # only an ended SSO login is "login needed"; a token problem or a site refusing is not
        self.assertEqual(by["etl_courses"]["status"], "auth_problem")
        self.assertEqual(by["career_my"]["status"], "retry")
        self.assertEqual((r["counts"]["login_needed"], r["counts"]["auth_problem"], r["counts"]["retry"]), (1, 1, 1))
        self.assertEqual(r["counts"]["broken"], 1)
        self.assertFalse(r["ok"])
        self.assertIn("snu auth login --mobile", r["login"])

    def test_public_only_and_only(self):
        handlers = {c[0]: (lambda _a: {"ok": True}) for c in doctor.CHECKS}
        r = doctor.run(include_login=False, handlers=handlers)
        self.assertTrue(all(not c[4] for c in doctor.CHECKS if c[0] in {x["tool"] for x in r["checks"]}))
        r = doctor.run(only=["portal_dining"], handlers=handlers)
        self.assertEqual([c["tool"] for c in r["checks"]], ["portal_dining"])
        with self.assertRaises(security.InputValidationError):
            doctor.run(only=["nope"], handlers=handlers)

    def test_tool_is_personal_read(self):
        spec = registry.TOOL_MAP["snu_doctor"]
        self.assertEqual((spec.access_tier, spec.read_only), ("personal-read", True))


if __name__ == "__main__":
    unittest.main()
