import unittest
from concurrent.futures import ThreadPoolExecutor
import request_limiter as limiter

class RequestLimiterTests(unittest.TestCase):
    def setUp(self):
        limiter._requests.clear()
        self.addCleanup(limiter._requests.clear)

    def test_session_cooldown(self):
        session = {}
        self.assertTrue(limiter.allow_request(session, 100))
        self.assertFalse(limiter.allow_request(session, 109))
        self.assertTrue(limiter.allow_request(session, 110))

    def test_minute_limit(self):
        for _ in range(10):
            self.assertTrue(limiter.allow_request({}, 100))
        self.assertFalse(limiter.allow_request({}, 100))
        self.assertTrue(limiter.allow_request({}, 160))

    def test_daily_limit(self):
        for minute in range(10):
            for _ in range(10):
                self.assertTrue(
                    limiter.allow_request({}, minute * 60))
        self.assertFalse(limiter.allow_request({}, 600))
        self.assertTrue(limiter.allow_request({}, 86400))

    def test_concurrent_limit(self):
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(
                lambda _: limiter.allow_request({}, 100),
                range(50)))
        self.assertEqual(sum(results), 10)
