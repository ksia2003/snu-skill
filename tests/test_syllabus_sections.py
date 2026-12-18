import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class SyllabusNotProvidedTest(unittest.TestCase):
    def test_english_only_and_purpose_only_count_as_written(self):
        from snu_core import sugang

        empty = {k: "" for k in ("plan_overview", "plan_overview_en", "summary", "summary_en", "purpose", "purpose_en", "ai_policy", "ai_policy_en")}
        self.assertIn("수업 개요", sugang._not_provided(empty, [], [], []))
        for key in ("plan_overview_en", "summary_en", "purpose"):
            self.assertNotIn("수업 개요", sugang._not_provided({**empty, key: "x"}, [], [], []), key)
        self.assertNotIn("생성형 AI 방침", sugang._not_provided({**empty, "ai_policy_en": "allowed"}, [], [], []))


if __name__ == "__main__":
    unittest.main()
