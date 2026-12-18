import gzip
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from snu_core import dept_notices, dorm  # noqa: E402

PAGE = '<html><body><div data-elementor-type="wp-page"><h3>선발 기준</h3><p>성적과 거리로 선발해.</p></div></body></html>'


class _DataDir(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        p = mock.patch.dict(os.environ, {"SNU_DATA_DIR": self._tmp.name})
        p.start()
        self.addCleanup(p.stop)


class TopicMenuTest(_DataDir):
    def test_no_topic_lists_topics_without_reading_the_site(self) -> None:
        with mock.patch.object(dept_notices, "_http_get", side_effect=AssertionError("no network")):
            res = dorm.dorm_info()
        self.assertTrue(res["ok"])
        self.assertEqual([t["topic"] for t in res["topics"]], list(dorm.INFO_TOPICS))
        self.assertEqual(res["pages"], [])
        self.assertIn("topic", res["note"])

    def test_all_still_reads_every_page(self) -> None:
        seen = []
        res = dorm.dorm_info(topic="all", fetcher=lambda u: (seen.append(u), (PAGE, u))[1])
        self.assertEqual(len(seen), len(dorm.INFO_TOPICS))
        self.assertEqual(res["count"], len(dorm.INFO_TOPICS))


class GuideCacheTest(_DataDir):
    def test_a_page_read_once_is_kept_for_half_a_day(self) -> None:
        calls = []

        def http_get(url):
            calls.append(url)
            return PAGE, url

        with mock.patch.object(dept_notices, "_http_get", side_effect=http_get):
            first = dorm.dorm_info(topic="selection")
            again = dorm.dorm_info(topic="selection")
            self.assertEqual(len(calls), 1)
            self.assertEqual(first["pages"], again["pages"])
            with mock.patch.object(dorm.time, "time", return_value=dorm.time.time() + dorm.GUIDE_CACHE_SEC + 1):
                dorm.dorm_info(topic="selection")
            self.assertEqual(len(calls), 2)

    def test_a_failed_read_is_not_kept(self) -> None:
        with mock.patch.object(dept_notices, "_http_get", side_effect=RuntimeError("down")):
            self.assertFalse(dorm.dorm_info(topic="fees")["ok"])
        with mock.patch.object(dept_notices, "_http_get", return_value=(PAGE, dorm.INFO_BASE + "x")) as get:
            dorm.dorm_info(topic="fees")
        get.assert_called_once()

    def test_a_damaged_cache_file_is_ignored(self) -> None:
        dorm._guide_cache_file().write_text("{not json", encoding="utf-8")
        with mock.patch.object(dept_notices, "_http_get", return_value=(PAGE, dorm.INFO_BASE + "x")) as get:
            self.assertTrue(dorm.dorm_info(topic="refund")["ok"])
        get.assert_called_once()


MAINTENANCE = "<html><body><div class='entry-content'></div><p>서버 점검 중입니다</p></body></html>"


class GuideCacheSafetyTest(_DataDir):
    def test_a_maintenance_page_is_not_kept(self) -> None:
        with mock.patch.object(dept_notices, "_http_get", return_value=(MAINTENANCE, dorm.INFO_BASE + "x")) as get:
            dorm.dorm_fees()
            dorm.dorm_fees()
            dorm.dorm_info(topic="selection")
            dorm.dorm_info(topic="selection")
        self.assertEqual(get.call_count, 4)

    def test_a_kept_page_that_no_longer_parses_is_read_again(self) -> None:
        url = dorm.INFO_BASE + dorm.INFO_TOPICS["selection"][1]
        dorm._remember_guide(url, MAINTENANCE, url)
        with mock.patch.object(dept_notices, "_http_get", return_value=(PAGE, url)) as get:
            res = dorm.dorm_info(topic="selection")
        get.assert_called_once()
        self.assertTrue(res["pages"][0]["sections"])

    def test_a_cache_of_the_wrong_shape_or_an_unusable_folder_does_not_block_reading(self) -> None:
        for content in ("[1]", '{"x": 1}', json.dumps({dorm.INFO_BASE + "입주안내/선발/": {"at": "soon", "z": 5}})):
            dorm._guide_cache_file().write_text(content, encoding="utf-8")
            with mock.patch.object(dept_notices, "_http_get", return_value=(PAGE, dorm.INFO_BASE + "x")):
                self.assertTrue(dorm.dorm_info(topic="selection")["ok"])
        with mock.patch.object(dorm.paths, "get_data_dir", side_effect=PermissionError("no")), \
                mock.patch.object(dept_notices, "_http_get", return_value=(PAGE, dorm.INFO_BASE + "x")):
            self.assertTrue(dorm.dorm_info(topic="selection")["ok"])

    def test_pages_saved_at_the_same_time_are_all_kept(self) -> None:
        import threading

        urls = [dorm.INFO_BASE + path for _, path in dorm.INFO_TOPICS.values()]
        threads = [threading.Thread(target=dorm._remember_guide, args=(u, PAGE, u)) for u in urls]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(set(dorm._load_guide_cache()), set(urls))


class _Resp(io.BytesIO):
    def __init__(self, body: bytes, headers: dict[str, str], url: str) -> None:
        super().__init__(body)
        self.headers = headers
        self._url = url

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class CompressedPageTest(unittest.TestCase):
    URL = "https://snudorm.snu.ac.kr/x/"

    def _get(self, body: bytes, headers: dict[str, str]):
        sent = {}

        class Opener:
            def open(self, req, timeout=None):
                sent.update(req.header_items())
                return _Resp(body, headers, CompressedPageTest.URL)

        with mock.patch.object(dept_notices.security, "build_safe_opener", return_value=Opener()):
            req = urllib.request.Request(self.URL, headers={"Accept-Encoding": "gzip"})
            return dept_notices._http_get_once(req, self.URL, "snudorm.snu.ac.kr"), sent

    def test_asks_for_and_reads_a_compressed_page(self) -> None:
        html = "<p>안내</p>" * 100
        with mock.patch.object(dept_notices, "_paced", side_effect=lambda host, call, **kw: call()):
            with mock.patch.object(dept_notices, "_http_get_once", wraps=dept_notices._http_get_once) as once:
                calls = []
                once.side_effect = lambda req, url, host, *rest: calls.append(dict(req.header_items())) or ("ok", url)
                dept_notices._http_get(self.URL)
        self.assertEqual(calls[0].get("Accept-encoding"), "gzip")
        (text, _), _ = self._get(gzip.compress(html.encode()), {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip"})
        self.assertEqual(text, html)

    def test_a_compressed_page_too_big_once_unpacked_is_refused(self) -> None:
        bomb = gzip.compress(b"a" * (dept_notices.MAX_BYTES + 10))
        with self.assertRaises(RuntimeError):
            self._get(bomb, {"Content-Type": "text/html", "Content-Encoding": "gzip"})

    def test_a_cut_off_compressed_page_is_refused(self) -> None:
        whole = gzip.compress(("<p>관리비</p>" * 500).encode())
        for cut in (whole[:-8], whole[: len(whole) // 2]):
            with self.assertRaises(RuntimeError):
                self._get(cut, {"Content-Type": "text/html", "Content-Encoding": "gzip"})

    def test_compressed_body_is_found_whatever_the_header_says(self) -> None:
        html = "<p>안내</p>" * 50
        body = gzip.compress(html.encode())
        for headers in ({"Content-Type": "text/html; charset=utf-8"}, {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "x-gzip"}):
            (text, _), _ = self._get(body, headers)
            self.assertEqual(text, html)
        # a plain page wrongly labelled gzip is read as plain
        (text, _), _ = self._get(html.encode(), {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip"})
        self.assertEqual(text, html)

    def test_two_compressed_members_are_both_read(self) -> None:
        body = gzip.compress("<p>앞</p>".encode()) + gzip.compress("<p>뒤</p>".encode())
        (text, _), _ = self._get(body, {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip"})
        self.assertEqual(text, "<p>앞</p><p>뒤</p>")

    def test_a_plain_page_still_reads(self) -> None:
        (text, _), _ = self._get("<p>평문</p>".encode(), {"Content-Type": "text/html; charset=utf-8"})
        self.assertEqual(text, "<p>평문</p>")


if __name__ == "__main__":
    unittest.main()
