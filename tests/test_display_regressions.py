import unittest

from snu_core import cli, sugang


class PortalCalendarHeadingTests(unittest.TestCase):
    def test_plain_month_gets_year_prefix(self):
        self.assertEqual(cli._pcal_month_heading(2026, "12월"), "2026년 12월")

    def test_month_label_with_year_is_not_doubled(self):
        self.assertEqual(cli._pcal_month_heading(2027, "2027년 1월"), "2027년 1월")
        self.assertEqual(cli._pcal_month_heading(2027, " 2027년 2월 "), "2027년 2월")


class SugangCleanLineTests(unittest.TestCase):
    def test_br_tags_become_spaces(self):
        self.assertEqual(sugang._clean_line("A~F<br>(S/U 선택가능)"), "A~F (S/U 선택가능)")
        self.assertEqual(sugang._clean_line("A<BR/>B<br />C"), "A B C")

    def test_escaped_br_is_also_removed(self):
        self.assertEqual(sugang._clean_line("A~F&lt;br&gt;(S/U)"), "A~F (S/U)")



class EtlDisplayRegressionTests(unittest.TestCase):
    def test_courses_grouped_by_term_with_honest_label(self):
        import contextlib, io
        from snu_core import cli
        d = {"state": "active", "count": 3, "courses": [
            {"name": "A", "course_id": 1, "term": "2026년 1학기", "teachers": ["X"]},
            {"name": "B", "course_id": 2, "term": "2026년 1학기"},
            {"name": "C", "course_id": 3, "term": "2022년 2학기"},
        ]}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli._fmt_etl_courses(d)
        out = buf.getvalue()
        self.assertIn("지난 학기 포함", out)
        self.assertEqual(out.count("■ 2026년 1학기"), 1)
        self.assertIn("■ 2022년 2학기", out)
        self.assertIn("3. C (ID: 3)", out)

    def test_upcoming_names_skipped_courses(self):
        from snu_core import cli
        lines = cli._skipped_course_lines({
            "skipped_courses": [{"course_id": 5, "name": "막힌 과목", "reason": "restricted"}],
            "unchecked_courses": [{"course_id": 6, "name": "옛 과목", "reason": "course_cap"}],
        })
        self.assertEqual(len(lines), 2)
        self.assertIn("막힌 과목 (ID: 5, 접근 제한)", lines[0])
        self.assertIn("옛 과목 (ID: 6, 조회 과목 수 상한)", lines[1])

if __name__ == "__main__":
    unittest.main()
