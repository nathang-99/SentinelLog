import unittest
from analyzer import (
    count_failed_logins,
    detect_brute_force,
    detect_suspicious_logins
)


class TestAnalyzer(unittest.TestCase):

    def test_count_failed_logins(self):
        events = [
            {"status": "FAILED", "ip": "192.168.1.10"},
            {"status": "FAILED", "ip": "192.168.1.10"},
            {"status": "SUCCESS", "ip": "192.168.1.10"},
            {"status": "FAILED", "ip": "192.168.1.20"}
        ]

        expected = {
            "192.168.1.10": 2,
            "192.168.1.20": 1
        }

        self.assertEqual(count_failed_logins(events), expected)

    def test_detect_brute_force(self):
        failed_logins = {
            "192.168.1.10": 7,
            "192.168.1.20": 2,
            "192.168.1.30": 5
        }

        expected = {
            "192.168.1.10": 7,
            "192.168.1.30": 5
        }

        self.assertEqual(
            detect_brute_force(failed_logins, threshold=5),
            expected
        )

    def test_detect_suspicious_logins(self):
        events = [
            {"status": "FAILED", "ip": "192.168.1.10", "username": "root"},
            {"status": "FAILED", "ip": "192.168.1.10", "username": "root"},
            {"status": "SUCCESS", "ip": "192.168.1.10", "username": "root"},
            {"status": "FAILED", "ip": "192.168.1.20", "username": "alice"},
            {"status": "SUCCESS", "ip": "192.168.1.20", "username": "alice"}
        ]

        expected = [
            {"status": "SUCCESS", "ip": "192.168.1.10", "username": "root"}
        ]

        self.assertEqual(
            detect_suspicious_logins(events, threshold=2),
            expected
        )

    def test_empty_events(self):
        self.assertEqual(count_failed_logins([]), {})
        self.assertEqual(detect_brute_force({}), {})
        self.assertEqual(detect_suspicious_logins([]), [])

    def test_brute_force_below_threshold(self):
        failed_logins = {"192.168.1.10": 4}

        self.assertEqual(
            detect_brute_force(failed_logins, threshold=5),
            {}
        )

    def test_success_resets_failed_attempts(self):
        failed = {
            "status": "FAILED",
            "ip": "192.168.1.10",
            "username": "root"
        }

        success = {
            "status": "SUCCESS",
            "ip": "192.168.1.10",
            "username": "root"
        }

        events = [failed, failed, success, success, failed, success]

        self.assertEqual(
            detect_suspicious_logins(events, threshold=2),
            [success]
        )

    def test_success_below_threshold_resets_counter(self):
        failed = {
            "status": "FAILED",
            "ip": "192.168.1.10",
            "username": "root"
        }

        success = {
            "status": "SUCCESS",
            "ip": "192.168.1.10",
            "username": "root"
        }

        events = [failed, success, failed, success]

        self.assertEqual(
            detect_suspicious_logins(events, threshold=2),
            []
        )

    def test_separate_usernames(self):
        events = [
            {"status": "FAILED", "ip": "192.168.1.10", "username": "root"},
            {"status": "FAILED", "ip": "192.168.1.10", "username": "alice"},
            {"status": "SUCCESS", "ip": "192.168.1.10", "username": "root"}
        ]

        self.assertEqual(
            detect_suspicious_logins(events, threshold=2),
            []
        )

    def test_separate_ip_addresses(self):
        events = [
            {"status": "FAILED", "ip": "192.168.1.10", "username": "root"},
            {"status": "FAILED", "ip": "192.168.1.20", "username": "root"},
            {"status": "SUCCESS", "ip": "192.168.1.10", "username": "root"}
        ]

        self.assertEqual(
            detect_suspicious_logins(events, threshold=2),
            []
        )

    def test_success_before_failures(self):
        events = [
            {"status": "SUCCESS", "ip": "192.168.1.10", "username": "root"},
            {"status": "FAILED", "ip": "192.168.1.10", "username": "root"},
            {"status": "FAILED", "ip": "192.168.1.10", "username": "root"}
        ]

        self.assertEqual(
            detect_suspicious_logins(events, threshold=2),
            []
        )