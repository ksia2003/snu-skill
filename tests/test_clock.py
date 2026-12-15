"""Korea time: a UTC server must still see the school's (Korean) date, and no module may read the
server's own clock for a date."""

from __future__ import annotations

import ast
import datetime as dt
import unittest
from pathlib import Path
from unittest import mock

from snu_core import clock, dept_notices, shine_forms

SRC = Path(__file__).resolve().parent.parent / "snu_core"


def _utc_clock(moment: dt.datetime) -> type:
    class _Clock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return moment.astimezone(tz) if tz else moment.replace(tzinfo=None)

    return _Clock


class KoreaTodayTest(unittest.TestCase):
    def test_utc_evening_is_already_tomorrow_in_korea(self):
        utc_evening = dt.datetime(2099, 3, 1, 15, 30, tzinfo=dt.timezone.utc)
        with mock.patch("datetime.datetime", _utc_clock(utc_evening)):
            self.assertEqual(clock.today(), dt.date(2099, 3, 2))
            self.assertEqual(clock.now().utcoffset(), dt.timedelta(hours=9))
            self.assertEqual((clock.now().hour, clock.now().minute), (0, 30))
            # module helpers that send or compare a school date follow it
            self.assertEqual(shine_forms.today(), "20990302")
            self.assertEqual(dept_notices._today(), dt.date(2099, 3, 2))

    def test_utc_morning_is_the_same_day(self):
        utc_morning = dt.datetime(2099, 3, 1, 14, 59, tzinfo=dt.timezone.utc)
        with mock.patch("datetime.datetime", _utc_clock(utc_morning)):
            self.assertEqual(clock.today(), dt.date(2099, 3, 1))


class NoServerClockTest(unittest.TestCase):
    """`date.today()`, `datetime.today()`, `utcnow()` and `datetime.now(...)` read the server's clock or
    need the caller to pick the zone; outside clock.py every module must ask `clock` instead."""

    BANNED = {"today", "now", "utcnow", "utcfromtimestamp"}

    def test_modules_use_clock(self):
        found = []
        for fp in sorted(SRC.rglob("*.py")):
            if fp.name == "clock.py":
                continue
            tree = ast.parse(fp.read_text(encoding="utf-8"), filename=str(fp))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                owner = node.func.value
                owner_name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", "")
                if node.func.attr in self.BANNED and owner_name in ("date", "datetime"):
                    found.append(f"{fp.relative_to(SRC)}:{node.lineno} {owner_name}.{node.func.attr}()")
        self.assertEqual(found, [], "use snu_core.clock.now()/today() for dates compared with the school's")


if __name__ == "__main__":
    unittest.main()
