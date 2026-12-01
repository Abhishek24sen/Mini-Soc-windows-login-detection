import csv
import tempfile
import unittest
from pathlib import Path
from scripts.analyzer import analyze

class AnalyzerTests(unittest.TestCase):
    def test_counts_and_threshold(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, output = root / "events.csv", root / "report.txt"
            rows = [
                {"TimeCreated":"2026-11-30T10:00:00","Id":"4625","Message":"Source Network Address: 192.0.2.10"},
                {"TimeCreated":"2026-11-30T10:01:00","Id":"4625","Message":"Source Network Address: 192.0.2.10"},
                {"TimeCreated":"2026-11-30T10:02:00","Id":"4624","Message":"Successful logon"},
            ]
            with source.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=["TimeCreated","Id","Message"])
                writer.writeheader()
                writer.writerows(rows)
            report = analyze(source, output, threshold=2)
            self.assertIn("Events analyzed: 3", report)
            self.assertIn("192.0.2.10: 2 failed event(s) - REVIEW", report)
            self.assertTrue(output.exists())

if __name__ == "__main__":
    unittest.main()
