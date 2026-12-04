import csv
import tempfile
import unittest
from pathlib import Path

import tracker


EXAMPLES = Path(__file__).parent / "examples"


class TrackerTests(unittest.TestCase):
    def setUp(self):
        self.before = tracker.load_report(EXAMPLES / "baseline.csv")
        self.after = tracker.load_report(EXAMPLES / "followup.csv")
        self.assets = tracker.load_assets(EXAMPLES / "assets.csv")

    def report(self, *rows):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            with path.open("w", encoding="utf-8-sig", newline="") as out:
                writer = csv.writer(out)
                writer.writerow(["IP", "Port", "Port Protocol", "NVT OID", "NVT Name", "CVSS"])
                writer.writerows(rows)
            return tracker.load_report(path)

    def test_demo(self):
        result = tracker.compare(self.before, self.after, self.assets)
        self.assertEqual([(r["status"], r["priority"]) for r in result],
                         [("Persistent", "P1"), ("New", "P3"), ("Absent on follow-up", None)])
        self.assertEqual(tracker.html_report(result) + "\n", (EXAMPLES / "review.html").read_text())

    def test_same_host_different_ports(self):
        common = ["host", "80", "TCP", "test", "Example", 4]
        second = common.copy()
        second[1] = "443"
        self.assertEqual(len(self.report(common, second)), 2)

    def test_duplicates_keep_highest_score(self):
        common = ["host", "", "", "id", "Example, quoted"]
        rows = [common + [8], common + [4]]
        self.assertEqual(next(iter(self.report(*rows).values())).cvss, 8)
        self.assertEqual(self.report(*rows), self.report(*reversed(rows)))

    def test_invalid_scores(self):
        for value in ["nan", "inf", "-1", "11", ""]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.report(["host", "", "", "id", "name", value])

    def test_priority_boundaries(self):
        for score, criticality, expected in [(9, "low", "P1"), (7, "high", "P1"),
                                            (7, "unknown", "P2"), (4, "high", "P2"), (3.9, "high", "P3")]:
            self.assertEqual(tracker.priority(score, criticality), expected)

    def test_empty_and_unmapped(self):
        self.assertEqual(tracker.compare({}, {}, {}), [])
        result = tracker.compare({}, self.after, {})
        self.assertTrue(all(r["status"] == "New" and r["asset_criticality"] == "unknown" for r in result))

    def test_escapes_report_text(self):
        report = self.report(["host", "", "", "id", "<script>test</script>", 0])
        output = tracker.html_report(tracker.compare({}, report, {}))
        self.assertIn("&lt;script&gt;test", output)
        self.assertNotIn("<script>", output)


if __name__ == "__main__":
    unittest.main()
