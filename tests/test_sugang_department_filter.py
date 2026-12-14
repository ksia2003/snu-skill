"""Course catalog filter by offering department/college and 교과구분 (no network: every fetch is mocked)."""

import contextlib
import io
import json
import unittest
from unittest import mock

from snu_core import cli, registry, security, sugang

_ITEM_HTML = """
<div class="search-result-con"><small><em class="fc-orange">1</em>건</small></div>
<div class="course-info-list"><div class="course-info-item">
  <div class="left">
    <input type="hidden" name="openSchyy" value="2027" />
    <input type="hidden" name="openShtmFg" value="U000200001" />
    <input type="hidden" name="openDetaShtmFg" value="U000300001" />
    <input type="hidden" name="sbjtNm" value="물리화학 1" />
    <input type="hidden" name="sbjtCd" value="458.201" />
    <input type="hidden" name="ltNo" value="001" />
    <input type="hidden" name="sbjtSubhCd" value="000" />
  </div>
  <div>
    <div class="course-name">[학사] [전필] <strong>물리화학 1</strong></div>
    <ul class="course-info">
      <li class="txt"><span>교수A</span><span>화학생물공학부</span><span>458.201(001)</span></li>
      <li class="txt"><span>수강신청인원/정원(재학생) <em>0/70 (70)</em></span><span>학점 <em>3</em></span>
        <span><span></span></span></li>
    </ul>
  </div>
</div></div>
"""
_EMPTY_HTML = '<div class="search-result-con"><small><em class="fc-orange">0</em>건</small></div>'


class _Site:
    """Fake sugang site: winter now (empty for the department), 2027-1 has one course."""

    def __init__(self):
        self.search_forms = []

    def __call__(self, path, *, form=None, is_ajax=False, timeout=15.0):
        if "cc100ajax.action" in path:
            return json.dumps(
                {"currSchyy": "2026", "currShtmFg": "U000200002", "currDetaShtmFg": "U000300002"}
            ).encode("utf-8")
        f = dict(form or {})
        self.search_forms.append(f)
        if (f.get("srchOpenSchyy"), f.get("srchOpenShtm")) == ("2027", "U000200001U000300001"):
            return _ITEM_HTML.encode("utf-8")
        return _EMPTY_HTML.encode("utf-8")


class ResolveDepartmentTests(unittest.TestCase):
    def test_official_name_short_name_and_code(self):
        for q in ("화학생물공학부", "화학생물공학", "화생공", "화공", "458", "Chemical and Biological"):
            r = sugang.resolve_department(q)
            self.assertEqual((r["kind"], r["college_code"], r["dept_code"]), ("department", "400", "458"), q)

    def test_college_name_and_short_form(self):
        self.assertEqual(sugang.resolve_department("공과대학")["college_code"], "400")
        self.assertEqual(sugang.resolve_department("자연대")["kind"], "college")

    def test_college_with_only_its_own_department_picks_college(self):
        r = sugang.resolve_department("경영")
        self.assertEqual((r["kind"], r["college_code"]), ("college", "250"))

    def test_everyday_name_alias(self):
        self.assertEqual(sugang.resolve_department("수학")["name"], "수리과학부")
        self.assertEqual(sugang.resolve_department("컴공")["dept_code"], "4190")

    def test_ambiguous_name_lists_candidates_with_codes(self):
        with self.assertRaises(security.InputValidationError) as cm:
            sugang.resolve_department("법학과")
        msg = str(cm.exception)
        self.assertIn("법과대학, 코드 275", msg)
        self.assertIn("법학전문대학원, 코드 931", msg)

    def test_unknown_name_without_live_term_is_an_input_error(self):
        with self.assertRaises(security.InputValidationError):
            sugang.resolve_department("없는학과이름")

    def test_unknown_name_uses_live_list_once(self):
        calls = []

        def fake_post(path, form):
            calls.append(path)
            if path.endswith("cc100ajax.action"):
                return {"UP_DEPT": [{"deptCd": "999", "deptKorNm": "새단과대학", "deptEngNm": ""}]}
            return {"DEPT": [{"deptCd": "9991", "deptKorNm": "신설융합학과", "deptEngNm": ""}]}

        sugang._LIVE_DEPT_CACHE.clear()
        with mock.patch.object(sugang, "_sugang_post_json", side_effect=fake_post):
            r = sugang.resolve_department("신설융합", open_year=2027, shtm="U000200001U000300001")
            sugang.resolve_department("신설융합", open_year=2027, shtm="U000200001U000300001")
        sugang._LIVE_DEPT_CACHE.clear()
        self.assertEqual((r["college_code"], r["dept_code"]), ("999", "9991"))
        self.assertEqual(len(calls), 2)  # second lookup served from the per-process cache


class ClassificationTests(unittest.TestCase):
    def test_aliases_and_major_shortcut(self):
        self.assertEqual(sugang._parse_classifications("전공"), ["B", "C"])
        self.assertEqual(sugang._parse_classifications("전선, 교양"), ["A", "C"])
        self.assertEqual(sugang._parse_classifications(["major_required"]), ["B"])
        self.assertEqual(sugang._parse_classifications(""), [])

    def test_form_slots_follow_site_checkbox_order(self):
        self.assertEqual(
            sugang._classification_form_fields(["B", "C"]),
            {"srchOpenSubmattFgCd2": "B", "srchOpenSubmattFgCd3": "C"},
        )
        self.assertEqual(sugang._classification_form_fields(["K"]), {"srchOpenSubmattFgCd9": "K"})

    def test_unknown_classification_rejected(self):
        with self.assertRaises(security.InputValidationError):
            sugang._parse_classifications("전공필수아님")


class DepartmentSearchTests(unittest.TestCase):
    def test_department_only_search_sends_codes_and_moves_to_next_term_in_winter(self):
        site = _Site()
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=site):
            res = sugang.sugang_search(department="화생공", classification="전공")
        self.assertEqual((res["year"], res["semester_label"]), (2027, "1학기"))
        self.assertEqual(res["auto_fallback_from_seasonal"], "겨울학기")
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["department"]["name"], "화학생물공학부")
        self.assertEqual(res["classification"], ["전필", "전선"])
        for f in site.search_forms:
            self.assertEqual(f["srchOpenUpDeptCd"], "400")
            self.assertEqual(f["srchOpenDeptCd"], "458")
            self.assertEqual(f["srchOpenSubmattFgCd2"], "B")
            self.assertEqual(f["srchOpenSubmattFgCd3"], "C")
            self.assertEqual(f["srchSbjtNm"], "")

    def test_college_search_sends_only_college_code(self):
        site = _Site()
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=site):
            sugang.sugang_search(department="공과대학", year=2027, semester="1")
        self.assertEqual(site.search_forms[0]["srchOpenUpDeptCd"], "400")
        self.assertNotIn("srchOpenDeptCd", site.search_forms[0])

    def test_later_page_also_moves_to_next_term_in_winter(self):
        site = _Site()
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=site):
            res = sugang.sugang_search(department="화생공", page=4)
        self.assertEqual(res["year"], 2027)

    def test_cli_header_names_department_and_classification(self):
        site = _Site()
        buf = io.StringIO()
        with mock.patch.object(sugang, "_sugang_fetch", side_effect=site), contextlib.redirect_stdout(buf):
            rc = cli.main(["sugang", "search", "--dept", "화생공", "--class", "전필"])
        self.assertEqual(rc, 0)
        self.assertIn("(공과대학 화학생물공학부 / 전필)", buf.getvalue())

    def test_mcp_schema_exposes_department_and_classification(self):
        spec = next(t for t in registry.TOOLS if t.name == "sugang_search")
        props = spec.schema["properties"]
        self.assertIn("department", props)
        self.assertIn("classification", props)
        with mock.patch.object(sugang, "sugang_search", return_value={"ok": True}) as m:
            spec.handler({"department": "화생공", "classification": "전공"})
        self.assertEqual(m.call_args.kwargs["department"], "화생공")
        self.assertEqual(m.call_args.kwargs["classification"], "전공")


if __name__ == "__main__":
    unittest.main()
