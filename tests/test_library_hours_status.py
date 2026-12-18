import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from snu_core import library  # noqa: E402


class OpenStatusTest(unittest.TestCase):
    def test_before_opening_is_not_closed_for_the_day(self) -> None:
        self.assertEqual(library._check_room_open_status("09:00", "21:00", 830), "운영 전")
        self.assertEqual(library._check_room_open_status("09:00", "21:00", 900), "운영 중")
        self.assertEqual(library._check_room_open_status("09:00", "21:00", 2101), "운영 종료")

    def test_overnight_hours(self) -> None:
        # open 07:00 until 02:00 the next day; yesterday's hours ended at 21:00
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 130, prev_open_t="09:00", prev_close_t="21:00"), "운영 전")
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 130), "운영 중")
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 700), "운영 중")
        self.assertEqual(library._check_room_open_status("07:00", "02:00", 2359), "운영 중")

    def test_closed_and_unknown_days(self) -> None:
        self.assertEqual(library._check_room_open_status("-", "-", 1000), "휴실/안내확인")
        self.assertEqual(library._check_room_open_status("00:00", "24:00", 300), "24시간 운영 중")


if __name__ == "__main__":
    unittest.main()
