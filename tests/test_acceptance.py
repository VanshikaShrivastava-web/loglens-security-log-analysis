from pathlib import Path
import unittest
from starter.core import analyze_stream, load_fixture, parse_log_line

class TestAcceptanceScenarios(unittest.TestCase):
    def test_common_and_combined_formats(self):
        combined = '192.0.2.1 - - [01/Mar/2026:10:00:00 +0000] "GET /catalog HTTP/1.1" 200 123 "-" "TrainingClient/1.0"'
        common = '192.0.2.1 - - [01/Mar/2026:10:00:00 +0000] "GET /catalog HTTP/1.1" 200 123'

        p_comb = parse_log_line(combined)
        p_comm = parse_log_line(common)

        self.assertEqual(p_comb["user_agent"], "TrainingClient/1.0")
        self.assertIsNone(p_comm["user_agent"])
        self.assertEqual(p_comm["target"], "/catalog")

    def test_fixture_acceptance_criteria(self):
        fixture_files = [
            f for f in Path("fixtures").iterdir()
            if f.is_file() and f.suffix in {".log", ".txt"}
        ]
        self.assertTrue(fixture_files, "No log fixture file found in fixtures/")
        raw_log = load_fixture(f"fixtures/{fixture_files[0].name}")
        result = analyze_stream(raw_log.splitlines())

        # 36 valid rows + 1 malformed row = 37 total non-empty lines
        self.assertEqual(result["job"]["lines_processed"], 37)
        self.assertEqual(result["job"]["malformed_count"], 1)

        # 3 SQLi + 3 XSS + 3 Traversal + 1 Brute Force (3rd 401) = 10 flagged events
        self.assertEqual(result["summary"]["total_flagged_events"], 10)

        # Verify /catalog rows stayed unflagged
        flagged_targets = {e["target"] for e in result["flagged_events"]}
        self.assertNotIn("/catalog", flagged_targets)

        # Verify all 4 attack types were detected
        detected_types = {
            d["type"]
            for event in result["flagged_events"]
            for d in event["detections"]
        }
        self.assertEqual(detected_types, {"sqli", "xss", "traversal", "brute_force"})

if __name__ == "__main__":
    unittest.main()