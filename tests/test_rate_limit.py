import unittest
from rate_limit import RequestBudget


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.b = RequestBudget(clock=lambda: self.now, per_minute=2, per_day=3)

    def take(self):
        with self.b.reserve() as accepted:
            return accepted

    def test_concurrent_requests(self):
        with self.b.reserve() as accepted:
            self.assertTrue(accepted)
            self.assertFalse(self.take())
        self.assertTrue(self.take())

    def test_minute_and_day_windows(self):
        self.assertTrue(self.take())
        self.assertTrue(self.take())
        self.assertFalse(self.take())
        self.now = 60
        self.assertTrue(self.take())
        self.now = 120
        self.assertFalse(self.take())
        self.now = 86400
        self.assertTrue(self.take())

    def test_failure_releases_slot_but_counts(self):
        with self.assertRaises(ValueError):
            with self.b.reserve() as accepted:
                self.assertTrue(accepted)
                raise ValueError()
        self.assertTrue(self.take())
        self.assertFalse(self.take())
