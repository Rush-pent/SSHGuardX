
import unittest

from datetime import datetime, timedelta, timezone

from detector import detect_bruteforce, BruteForceAlert


class TestBruteForceDetector(unittest.TestCase):

    def setUp(self):
        self.base_time = datetime(
            2026, 12, 1, 12, 0, 0,
            tzinfo=timezone.utc
        )

        self.source_ip = "192.0.2.10"

    def create_events(self, seconds, source_ip=None):

        if source_ip is None:
            source_ip = self.source_ip

        return [
            (
                self.base_time + timedelta(seconds=second),
                source_ip
            )
            for second in seconds
        ]

    def test_bruteforce_detection(self):

        events = self.create_events([0, 10, 20, 30, 40])

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 1)
        self.assertIsInstance(alerts[0], BruteForceAlert)
        self.assertEqual(alerts[0].source_ip, self.source_ip)
        self.assertEqual(alerts[0].failed_attempts, 5)
        self.assertEqual(alerts[0].first_seen, self.base_time)
        self.assertEqual(
            alerts[0].last_seen,
            self.base_time + timedelta(seconds=40)
        )

    def test_insufficient_attempts(self):

        events = self.create_events([0, 10, 20, 30])

        alerts = detect_bruteforce(events)

        self.assertEqual(alerts, [])

    def test_attempts_outside_time_window(self):

        events = self.create_events([0, 20, 40, 60, 80])

        alerts = detect_bruteforce(events)

        self.assertEqual(alerts, [])

    def test_time_window_boundary(self):

        events = self.create_events([0, 15, 30, 45, 60])

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 1)

    def test_multiple_source_ips(self):

        events = self.create_events([0, 10, 20])
        events += self.create_events(
            [5, 15, 25],
            "192.0.2.20"
        )

        alerts = detect_bruteforce(events)

        self.assertEqual(alerts, [])

    def test_unordered_events(self):

        events = self.create_events([40, 10, 30, 0, 20])

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].first_seen, self.base_time)

    def test_custom_parameters(self):

        events = self.create_events([0, 5, 10])

        alerts = detect_bruteforce(
            events,
            threshold=3,
            time_window=15
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failed_attempts, 3)

    def test_consecutive_attempts(self):

        events = self.create_events(
            [0, 5, 10, 15, 20, 25, 30]
        )

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 1)

    def test_separate_attacks(self):

        events = self.create_events(
            [0, 5, 10, 15, 20, 120, 125, 130, 135, 140]
        )

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 2)

    def test_empty_events(self):

        alerts = detect_bruteforce([])

        self.assertEqual(alerts, [])

    def test_invalid_threshold(self):

        with self.assertRaises(ValueError):
            detect_bruteforce([], threshold=0)

    def test_invalid_time_window(self):

        with self.assertRaises(ValueError):
            detect_bruteforce([], time_window=0)


if __name__ == "__main__":
    unittest.main()
