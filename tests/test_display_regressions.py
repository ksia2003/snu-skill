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


if __name__ == "__main__":
    unittest.main()
