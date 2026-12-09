import json
import tempfile
import unittest
from pathlib import Path

from detect import Activity, detect, features, load_days, profiles


class BehaviorTests(unittest.TestCase):
    def test_night_shift_crossing_midnight(self):
        days = {(f"2026-01-0{n}", "night"): Activity(hours=[23.5, 0.5]) for n in range(1, 6)}
        vector, _ = features(Activity(hours=[1]), profiles(days)["night"])
        self.assertAlmostEqual(vector[0], 1)

    def test_file_reads_ignore_duplicate_records_and_write_only_access(self):
        def file_event(host, record, mask):
            system = {"providerName": "Microsoft-Windows-Security-Auditing", "channel": "Security",
                      "eventID": "4663", "computer": host, "eventRecordID": record,
                      "systemTime": "2026-01-01T23:30:00-02:00"}
            details = {"subjectDomainName": "LAB", "subjectUserName": "Alex", "objectType": "File",
                       "objectName": f"C:/lab/{record}.txt", "accessMask": mask}
            return {"data": {"win": {"system": system, "eventdata": details}}}

        first = file_event("fs1", "10", "0x1")
        rows = [first, first, file_event("fs2", "10", "0x3"), file_event("fs1", "11", "0x2")]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "events.jsonl"
            path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            days = load_days(path)
        self.assertEqual(set(days), {("2026-01-02", "lab\\alex")})
        self.assertEqual(len(next(iter(days.values())).files), 2)

    def test_cold_start_and_overlapping_windows(self):
        baseline = {(f"2026-01-0{n}", "known"): Activity(hours=[9]) for n in range(1, 6)}
        training = {("2026-02-01", "known"): Activity(hours=[9])}
        calibration = {("2026-03-01", "known"): Activity(hours=[10])}
        target = {("2026-04-01", "new"): Activity(hours=[2])}
        self.assertEqual(detect(baseline, training, calibration, target, 0.02)["rows"][0]["status"],
                         "insufficient_history")
        with self.assertRaisesRegex(ValueError, "chronological"):
            detect(baseline, training, calibration, calibration, 0.02)
