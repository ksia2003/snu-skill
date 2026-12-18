"""`snu etl upcoming --as-of`: replaying the deadline dashboard at a past moment."""

import contextlib
import datetime as dt
import io
import unittest
from unittest import mock

from snu_core import cli, etl, registry, security

KST = etl.KST
AS_OF = dt.datetime(2026, 4, 1, 0, 0, tzinfo=KST)


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _asn(aid, name, due, submitted_at=None, workflow="unsubmitted", missing=False):
    sub = {"workflow_state": workflow, "missing": missing}
    if submitted_at is not None:
        sub["submitted_at"] = _iso(submitted_at)
        sub["workflow_state"] = "graded"
    return {
        "id": aid,
        "name": name,
        "due_at": _iso(due),
        "points_possible": 10,
        "submission_types": ["online_upload"],
        "submission": sub,
    }


ASSIGNMENTS = [
    # Submitted before the as-of moment: done by then, so hidden.
    _asn(1, "이미 낸 과제", AS_OF + dt.timedelta(days=3), submitted_at=AS_OF - dt.timedelta(days=1)),
    # Submitted only after the as-of moment: still open on that day.
    _asn(2, "나중에 낸 과제", AS_OF + dt.timedelta(days=5), submitted_at=AS_OF + dt.timedelta(days=4)),
    # Never submitted, due 2 days before: recently overdue on that day.
    _asn(3, "놓친 과제", AS_OF - dt.timedelta(days=2), missing=True),
    # Never submitted, due 10 days before: older than the 3-day overdue window.
    _asn(4, "오래 지난 과제", AS_OF - dt.timedelta(days=10), missing=True),
    # Beyond the 14-day horizon.
    _asn(5, "먼 과제", AS_OF + dt.timedelta(days=30)),
    # Canvas says missing now, but on the as-of day it was not yet due.
    _asn(6, "그땐 남은 과제", AS_OF + dt.timedelta(days=7), missing=True),
]


class ParseAsOfTests(unittest.TestCase):
    NOW = dt.datetime(2026, 12, 14, 12, 0, tzinfo=KST)

    def test_empty_means_now(self):
        self.assertIsNone(etl.parse_as_of("", now=self.NOW))
        self.assertIsNone(etl.parse_as_of("   ", now=self.NOW))

    def test_date_and_datetime_forms(self):
        self.assertEqual(etl.parse_as_of("2026-04-01", now=self.NOW), AS_OF)
        self.assertEqual(
            etl.parse_as_of("2026-04-01 13:45", now=self.NOW),
            dt.datetime(2026, 4, 1, 13, 45, tzinfo=KST),
        )
        self.assertEqual(
            etl.parse_as_of("2026-04-01T13:45", now=self.NOW),
            dt.datetime(2026, 4, 1, 13, 45, tzinfo=KST),
        )

    def test_bad_values_are_rejected(self):
        for bad in ("2026/04/01", "04-01", "2026-02-30", "2026-04-01 25:00", "1999-12-31", "2027-01-01"):
            with self.subTest(bad=bad):
                with self.assertRaises(security.InputValidationError):
                    etl.parse_as_of(bad, now=self.NOW)


class UpcomingAsOfTests(unittest.TestCase):
    def _run(self, **kwargs):
        seen: list[str] = []

        def fake(path_q: str, *, max_items: int = 100, strict: bool = False):
            seen.append(path_q)
            if path_q.startswith("api/v1/courses?"):
                return ([{"id": 7, "name": "과목 7", "course_code": "C7", "term": {"name": "2026-1"}}], False)
            if "/courses/7/assignments" in path_q:
                if "bucket=" in path_q:
                    return ([], False)
                return (ASSIGNMENTS, False)
            return ([], False)

        with mock.patch.object(etl, "_myetl_paginated_list_with_meta", side_effect=fake):
            return etl.etl_upcoming(**kwargs), seen

    def test_replay_rebuilds_state_at_that_moment(self):
        up, seen = self._run(days=14, as_of="2026-04-01")
        self.assertTrue(up["replay"])
        self.assertEqual(up["as_of_kst"], "2026-04-01 00:00")
        self.assertTrue(up["replay_note"])
        # Canvas buckets are relative to the real now, so replay must not use them.
        asn_queries = [q for q in seen if "/assignments" in q]
        self.assertTrue(asn_queries)
        self.assertFalse(any("bucket=" in q for q in asn_queries))

        by_id = {it["assignment_id"]: it for it in up["items"]}
        self.assertEqual(sorted(by_id), [2, 3, 6])
        self.assertEqual([it["assignment_id"] for it in up["items"]], [3, 2, 6])

        later = by_id[2]
        self.assertFalse(later["submitted"])
        self.assertEqual(later["submission_state"], "unsubmitted")
        self.assertEqual(later["submitted_at"], "")
        self.assertTrue(later["submitted_later_at"])
        self.assertFalse(later["missing"])
        self.assertEqual(later["hours_left"], 120.0)

        missed = by_id[3]
        self.assertTrue(missed["missing"])
        self.assertEqual(missed["hours_left"], -48.0)

        # Current Canvas "missing" must not leak into the replayed day.
        self.assertFalse(by_id[6]["missing"])

    def test_replay_with_submitted_items(self):
        up, _ = self._run(days=14, as_of="2026-04-01", include_submitted=True)
        ids = sorted(it["assignment_id"] for it in up["items"])
        self.assertEqual(ids, [1, 2, 3, 6])
        done = next(it for it in up["items"] if it["assignment_id"] == 1)
        self.assertTrue(done["submitted"])
        self.assertEqual(done["submitted_later_at"], "")

    def test_without_as_of_behaviour_is_unchanged(self):
        up, seen = self._run(days=14)
        self.assertFalse(up["replay"])
        self.assertEqual(up["replay_note"], "")
        self.assertEqual(up["as_of_kst"], up["checked_at_kst"])
        self.assertTrue(any("bucket=upcoming" in q for q in seen))
        self.assertTrue(any("bucket=overdue" in q for q in seen))
        for it in up["items"]:
            self.assertNotIn("submitted_later_at", it)

    def test_future_as_of_is_rejected_before_any_fetch(self):
        with mock.patch.object(etl, "_myetl_paginated_list_with_meta") as fetch:
            with self.assertRaises(security.InputValidationError):
                etl.etl_upcoming(as_of="2999-01-01")
            fetch.assert_not_called()



class PlannerIndexTests(unittest.TestCase):
    """One planner request says which courses have something due; only those are read (checked live:
    the same items as reading every course, in three past windows with 5-17 deadlines)."""

    def _run(self, planner, n_courses=3, **kwargs):
        seen: list[str] = []

        def fake(path_q: str, *, max_items: int = 100, strict: bool = False):
            seen.append(path_q)
            if path_q.startswith("api/v1/courses?"):
                return ([{"id": i, "name": f"과목 {i}", "course_code": f"C{i}"} for i in range(1, n_courses + 1)], False)
            if path_q.startswith("api/v1/planner/items?"):
                if isinstance(planner, BaseException):
                    raise planner
                return planner
            return ([], False)

        with mock.patch.object(etl, "_myetl_paginated_list_with_meta", side_effect=fake):
            up = etl.etl_upcoming(days=14, **kwargs)
        read = sorted({int(q.split("/courses/")[1].split("/")[0]) for q in seen if "/assignments" in q})
        return up, read, seen

    def test_only_courses_with_something_due_are_read(self):
        up, read, seen = self._run(([{"course_id": 2}, {"course_id": 2}, {"plannable_type": "planner_note"}], False))
        self.assertEqual(read, [2])
        self.assertEqual(up["checked_courses_count"], 3)
        planner_q = next(q for q in seen if q.startswith("api/v1/planner/items?"))
        self.assertIn("start_date=", planner_q)
        self.assertIn("end_date=", planner_q)

    def test_no_planner_answer_reads_every_course(self):
        import io
        import urllib.error

        for planner in (urllib.error.HTTPError("u", 400, "Bad Request", {}, io.BytesIO(b"")), RuntimeError("odd"), ([], True)):
            with self.subTest(planner=type(planner).__name__):
                _, read, _ = self._run(planner)
                self.assertEqual(read, [1, 2, 3])

    def test_a_lost_login_is_not_hidden_by_the_fallback(self):
        from snu_core import sso

        with self.assertRaises(sso.SignedOut):
            self._run(sso.SignedOut("x"))

    def test_cap_counts_only_the_courses_read(self):
        up, read, _ = self._run(([{"course_id": 1}, {"course_id": 30}], False), n_courses=30)
        self.assertEqual(read, [1, 30])
        self.assertEqual(up["unchecked_courses"], [])
        self.assertFalse(up["truncated"])
        self.assertEqual(up["checked_courses_count"], 30)

    def test_one_course_skips_the_planner(self):
        _, read, seen = self._run(([], False), n_courses=1)
        self.assertEqual(read, [1])
        self.assertFalse(any(q.startswith("api/v1/planner/") for q in seen))


class AsOfSurfaceTests(unittest.TestCase):
    def test_cli_header_says_it_is_a_replay(self):
        d = {
            "replay": True,
            "as_of_kst": "2026-04-01 00:00",
            "checked_at_kst": "2026-12-14 12:00",
            "replay_note": "재현 안내 문구",
            "window_days": 14,
            "count": 2,
            "skipped_courses": [],
            "unchecked_courses": [],
            "truncated": False,
            "partial": False,
            "items": [
                {
                    "submitted": False, "missing": False, "is_quiz": False, "course_name": "과목 7",
                    "title": "나중에 낸 과제", "due_at": "2026-04-06 00:00", "hours_left": 120.0,
                    "submitted_later_at": "2026-04-05 00:00",
                },
                {
                    "submitted": False, "missing": True, "is_quiz": False, "course_name": "과목 7",
                    "title": "놓친 과제", "due_at": "2026-03-30 00:00", "hours_left": -48.0,
                    "submitted_later_at": "",
                },
            ],
        }
        parser = cli.build_parser()
        args = parser.parse_args(["etl", "upcoming", "--as-of", "2026-04-01", "--json"])
        self.assertEqual(args.as_of, "2026-04-01")
        buf = io.StringIO()
        with mock.patch.object(etl, "etl_upcoming", return_value=d) as up:
            args = parser.parse_args(["etl", "upcoming", "--as-of", "2026-04-01"])
            with contextlib.redirect_stdout(buf):
                args.func(args)
        up.assert_called_once()
        self.assertEqual(up.call_args.kwargs["as_of"], "2026-04-01")
        out = buf.getvalue()
        self.assertIn("기준 2026-04-01 00:00 (과거 날짜 기준 재현)", out)
        self.assertIn("재현 안내 문구", out)
        self.assertIn("(120.0시간 남음) (이후 2026-04-05 00:00 제출)", out)
        self.assertIn("[기한경과·미제출/과제]", out)
        self.assertIn("(48.0시간 지남)", out)

    def test_mcp_tool_accepts_as_of(self):
        spec = next(t for t in registry.TOOLS if t.name == "etl_upcoming")
        self.assertIn("as_of", spec.schema["properties"])
        with mock.patch.object(etl, "etl_upcoming", return_value={"ok": True}) as up:
            spec.handler({"as_of": "2026-06-05"})
        self.assertEqual(up.call_args.kwargs["as_of"], "2026-06-05")


if __name__ == "__main__":
    unittest.main()
