import gzip
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from snu_core import dept_notices as dn  # noqa: E402

CAT = "https://snudorm.snu.ac.kr/category/board-19-GN-x/"


def feed(channel: str, n: int = 3) -> bytes:
    items = "".join(
        f"<item><title>글 {i}</title><link>https://snudorm.snu.ac.kr/p{i}/</link><pubDate>Fri, 18 Dec 2026 10:00:00 +0000</pubDate>"
        f"<description>{'본문 ' * 2000}</description></item>"
        for i in range(n)
    )
    return f"<rss><channel><title>t</title><link>{channel}</link>{items}</channel></rss>".encode()


class _Resp(io.BytesIO):
    def __init__(self, body: bytes, url: str, slow: bool = False) -> None:
        super().__init__(body)
        self.headers = {"Content-Type": "application/rss+xml; charset=UTF-8"}
        self._url = url
        self._slow = slow

    def geturl(self):
        return self._url

    def read(self, n=-1):
        if self._slow:
            dn.time.monotonic.advance(10)  # each chunk takes 10 s
        return super().read(n if n and n > 0 else -1)

    def read1(self, n=-1):
        return self.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def _opener(bodies):
    calls = []

    class Opener:
        def open(self, req, timeout=None):
            calls.append(req.full_url)
            body, slow = bodies[min(len(calls), len(bodies)) - 1]
            return _Resp(body, req.full_url, slow)

    return Opener(), calls


class FeedTest(unittest.TestCase):
    def setUp(self):
        dn._HOST_GATES.clear()
        p = mock.patch.object(dn.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def _get(self, bodies):
        opener, calls = _opener(bodies)
        with mock.patch.object(dn.security, "build_safe_opener", return_value=opener):
            text, _ = dn._http_get(CAT + "feed/")
        return text, calls

    def test_compressed_feed_is_unpacked_as_it_streams(self):
        text, _ = self._get([(gzip.compress(feed(CAT)), False)])
        self.assertEqual([r["title"] for r in dn.parse_rss(text)], ["글 0", "글 1", "글 2"])
        self.assertNotIn("본문", text)

    def test_a_cut_off_compressed_feed_is_refused(self):
        whole = gzip.compress(feed(CAT))
        with self.assertRaises(RuntimeError):
            self._get([(whole[: len(whole) - 20], False)])

    def test_another_boards_list_is_read_again(self):
        stale = feed("https://snudorm.snu.ac.kr/category/board-OTHER/")
        text, calls = self._get([(stale, False), (feed(CAT), False)])
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(dn.parse_rss(text)), 3)

    def test_two_stale_answers_fail_instead_of_showing_the_wrong_board(self):
        stale = feed("https://snudorm.snu.ac.kr/category/board-OTHER/")
        with self.assertRaises(RuntimeError):
            self._get([(stale, False), (stale, False)])

    def test_a_trickling_server_is_given_up_on(self):
        clock = _Clock()
        with mock.patch.object(dn.time, "monotonic", clock):
            with self.assertRaises(RuntimeError) as cm:
                self._get([(feed(CAT, 40), True)])  # about ten chunks, 10 s each
        self.assertIn("늦어서", str(cm.exception))



class StreamBoundaryTest(unittest.TestCase):
    """The same two-member gzip feed must read the same however the bytes are split."""

    def _read(self, body: bytes, sizes):
        class Pieces:
            def __init__(self):
                self.parts = []
                i = 0
                for n in sizes:
                    self.parts.append(body[i : i + n])
                    i += n
                self.parts.append(body[i:])

            def read1(self, n):
                return self.parts.pop(0) if self.parts else b""

        return dn._read_feed(Pieces(), deadline=None)

    def test_member_boundaries_anywhere(self):
        first = gzip.compress(feed(CAT, 2)[:-len(b"</channel></rss>")])
        second = gzip.compress(b"</channel></rss>")
        body = first + second
        want = self._read(body, [len(body)])
        for sizes in ([len(first)], [len(first) + 1], [len(first) - 1, 2], [5] * (len(body) // 5)):
            self.assertEqual(self._read(body, sizes), want, sizes)

    def test_bytes_after_the_last_member_are_refused(self):
        body = gzip.compress(feed(CAT, 1)) + b"junk!"
        with self.assertRaises(RuntimeError):
            self._read(body, [len(body)])

    def test_empty_feed_of_another_board_is_caught(self):
        empty_other = b"<rss><channel><title>t</title><link>https://snudorm.snu.ac.kr/category/board-OTHER/</link></channel></rss>"
        raw = self._read(empty_other, [len(empty_other)])
        with self.assertRaises(dn._StaleCopy):
            dn._check_feed_is_ours(raw, CAT + "feed/")
        with self.assertRaises(dn._StaleCopy):  # no board address at all can't be trusted on this host
            dn._check_feed_is_ours(b"<rss><channel></channel></rss>", CAT + "feed/")


class PacedGateTest(unittest.TestCase):
    def test_retry_after_a_stale_feed_waits_the_gap(self):
        waits = []
        clock = _Clock()
        gate = dn._PacedGate(1.6)
        with mock.patch.object(dn.time, "monotonic", clock), mock.patch.object(dn.time, "sleep", lambda s: (waits.append(s), clock.advance(s))):
            gate.run(lambda: ("feed", "u"), checked=True)
            gate.run(lambda: ("page", "u"), checked=False)
        self.assertEqual(len(waits), 1)
        self.assertAlmostEqual(waits[0], 1.6)

    def test_unchecked_request_runs_alone(self):
        import threading

        gate = dn._PacedGate(0.0)
        inside = []
        peak = []
        lock = threading.Lock()
        release = threading.Event()

        def call(tag):
            with lock:
                inside.append(tag)
                peak.append(list(inside))
            release.wait(1)
            with lock:
                inside.remove(tag)
            return tag, "u"

        threads = [threading.Thread(target=gate.run, args=(lambda t=t: call(t), t != "page")) for t in ("f1", "f2", "page", "f3")]
        for th in threads:
            th.start()
        release.set()
        for th in threads:
            th.join(2)
        for seen in peak:
            self.assertLessEqual(len(seen), dn.PER_HOST_PARALLEL)
            if "page" in seen:
                self.assertEqual(seen, ["page"])


class RealSocketDeadlineTest(unittest.TestCase):
    def test_a_trickling_server_is_cut_at_the_deadline(self):
        import http.client
        import socket
        import threading
        import time as real_time

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            try:
                for _ in range(200):
                    conn.sendall(b"x" * 10)
                    real_time.sleep(0.02)
            except OSError:
                pass
            conn.close()

        threading.Thread(target=serve, daemon=True).start()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
        c.request("GET", "/")
        resp = c.getresponse()
        start = real_time.monotonic()
        with self.assertRaises(RuntimeError):
            dn._read_capped(resp, 100001, real_time.monotonic() + 0.3)
        self.assertLess(real_time.monotonic() - start, 0.8)
        c.close()
        srv.close()


class LargeMemberTest(unittest.TestCase):
    def test_posts_after_a_member_bigger_than_a_read_are_read_once(self):
        def items(prefix, n, pad):
            return "".join(
                f"<item><title>{prefix}{i}</title><link>https://snudorm.snu.ac.kr/{prefix}{i}/</link>"
                f"<pubDate>Fri, 18 Dec 2026 10:00:00 +0000</pubDate><description>{'본문 ' * pad}</description></item>"
                for i in range(n)
            )
        head = f"<rss><channel><title>t</title><link>{CAT}</link>"
        first = gzip.compress((head + items("a", 3, 12000)).encode())  # well over 64 KiB unpacked
        second = gzip.compress((items("b", 2, 10) + "</channel></rss>").encode())
        body = first + second

        class Pieces:
            def __init__(self, n):
                self.body, self.n = body, n

            def read1(self, k):
                out, self.body = self.body[: min(k, self.n)], self.body[min(k, self.n):]
                return out

        want = ["a0", "a1", "a2", "b0", "b1"]
        for n in (len(first), len(first) + 1, 65536, 4096, 7):
            raw = dn._read_feed(Pieces(n), deadline=None)
            self.assertEqual([r["title"] for r in dn.parse_rss(raw.decode())], want, n)


class ShortBodyTest(unittest.TestCase):
    def _serve(self, head: bytes, body: bytes):
        import http.client
        import socket
        import threading

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def serve():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(head + body)
            conn.close()

        threading.Thread(target=serve, daemon=True).start()
        c = http.client.HTTPConnection("127.0.0.1", srv.getsockname()[1], timeout=2)
        c.request("GET", "/")
        self.addCleanup(srv.close)
        self.addCleanup(c.close)
        return c.getresponse()

    def test_fewer_bytes_than_announced_is_refused(self):
        import time as real_time

        resp = self._serve(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", b"hello")
        with self.assertRaises(RuntimeError):
            dn._read_capped(resp, 1000, real_time.monotonic() + 5)

    def test_a_body_without_a_length_reads_to_the_end(self):
        import time as real_time

        resp = self._serve(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", b"hello")
        self.assertEqual(dn._read_capped(resp, 1000, real_time.monotonic() + 5), b"hello")


class GateFairnessTest(unittest.TestCase):
    def test_new_feeds_wait_behind_a_request_that_must_run_alone(self):
        import threading
        import time as real_time

        gate = dn._PacedGate(0.0)
        order = []
        first_in = threading.Event()
        let_go = threading.Event()

        def slow_feed():
            order.append("feed1")
            first_in.set()
            let_go.wait(2)
            return "f", "u"

        t1 = threading.Thread(target=gate.run, args=(slow_feed, True), daemon=True)
        t2 = threading.Thread(target=gate.run, args=(lambda: (order.append("page"), ("p", "u"))[1], False), daemon=True)
        t3 = threading.Thread(target=gate.run, args=(lambda: (order.append("feed2"), ("f", "u"))[1], True), daemon=True)
        try:
            t1.start()
            self.assertTrue(first_in.wait(2))
            t2.start()
            until = real_time.monotonic() + 2
            while not gate.waiting_alone and real_time.monotonic() < until:
                real_time.sleep(0.01)
            self.assertTrue(gate.waiting_alone)
            t3.start()
            real_time.sleep(0.05)
        finally:
            let_go.set()
            for th in (t1, t2, t3):
                if th.is_alive() or th.ident:
                    th.join(2)
        self.assertEqual(order, ["feed1", "page", "feed2"])


class PoolLanesTest(unittest.TestCase):
    def test_dorm_boards_use_at_most_two_workers(self):
        import threading

        dorm = [b for b in dn.BOARD_LIST if b["url"].startswith("https://snudorm.snu.ac.kr/")]
        other = [b for b in dn.BOARD_LIST if "snudorm" not in b["url"]][:1]
        busy = {"dorm": 0, "peak": 0}
        waited: list[bool] = []
        lock = threading.Lock()
        other_done = threading.Event()

        def read_board(b, query, pages, fetch):
            if "snudorm" in b["url"]:
                with lock:
                    busy["dorm"] += 1
                    busy["peak"] = max(busy["peak"], busy["dorm"])
                waited.append(other_done.wait(1))  # the other board must get a worker while these wait
                with lock:
                    busy["dorm"] -= 1
            else:
                other_done.set()
            return []

        with mock.patch.object(dn, "read_board", side_effect=read_board), mock.patch.object(dn, "match_boards", return_value=dorm + other):
            dn.dept_notices(dept="x")
        self.assertTrue(other_done.is_set())
        self.assertTrue(all(waited), "a dorm board waited the whole second for the other board to start")
        self.assertLessEqual(busy["peak"], dn.PER_HOST_PARALLEL)



class SlowFirstTryTest(unittest.TestCase):
    def test_a_slow_first_connection_is_made_again(self):
        calls = []

        def once(req, url, host, limit=dn.REQUEST_DEADLINE):
            calls.append(limit)
            if len(calls) == 1:
                raise dn._too_slow()
            return "ok", url

        with mock.patch.object(dn, "_http_get_once", side_effect=once):
            self.assertEqual(dn._http_get("https://dentistry.snu.ac.kr/x")[0], "ok")
        self.assertEqual(calls, [dn.FIRST_TRY_DEADLINE, dn.REQUEST_DEADLINE])

    def test_waiting_for_the_headers_too_long_is_also_retried(self):
        calls = []

        class Opener:
            def open(self, req, timeout=None):
                calls.append(1)
                raise TimeoutError("timed out")

        with mock.patch.object(dn.security, "build_safe_opener", return_value=Opener()):
            with self.assertRaises(RuntimeError):
                dn._http_get("https://dentistry.snu.ac.kr/x")
        self.assertEqual(len(calls), 2)

    def test_two_slow_tries_give_up(self):
        with mock.patch.object(dn, "_http_get_once", side_effect=lambda *a, **k: (_ for _ in ()).throw(dn._too_slow())):
            with self.assertRaises(RuntimeError) as cm:
                dn._http_get("https://dentistry.snu.ac.kr/x")
        self.assertIn("늦어서", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
