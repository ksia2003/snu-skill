"""Korea time, for every "now" or "today" compared with the school's dates.

SNU sites keep their dates in KST, while a server running this skill is often on UTC: from
15:00 UTC its own date is already a day behind Korea. Every module asks here instead of
calling `date.today()` or a bare `datetime.now()`.
"""

from __future__ import annotations

import datetime as dt

KST = dt.timezone(dt.timedelta(hours=9))


def now() -> dt.datetime:
    """The current time in Korea (timezone-aware)."""
    return dt.datetime.now(KST)


def today() -> dt.date:
    """Today's date in Korea."""
    return now().date()
