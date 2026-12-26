import unittest
import tempfile
import io
from pathlib import Path
from contextlib import redirect_stdout

from parser import parse_logs


class TestParser(unittest.TestCase):

    def test_parse_valid_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"

            path.write_text(
                "2026-12-21 10:00:01 SUCCESS admin 192.168.1.10\n",
                encoding="utf-8"
            )

            expected = [
                {
                    "date": "2026-12-21",
                    "time": "10:00:01",
                    "status": "SUCCESS",
                    "username": "admin",
                    "ip": "192.168.1.10"
                }
            ]

            self.assertEqual(parse_logs(path), expected)

    def test_invalid_line_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"

            path.write_text(
                "INVALID LOG ENTRY\n"
                "2026-12-21 10:00:01 SUCCESS admin 192.168.1.10\n",
                encoding="utf-8"
            )

            output = io.StringIO()

            with redirect_stdout(output):
                events = parse_logs(path)

            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["username"], "admin")
            self.assertIn("Warning: Invalid log entry", output.getvalue())

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("", encoding="utf-8")

            self.assertEqual(parse_logs(path), [])

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.log"

            with self.assertRaises(FileNotFoundError):
                parse_logs(path)