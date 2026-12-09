"""Generate fictional Windows activity and evaluate a chronological holdout."""
import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detect import detect, load_days


def generate(directory):
    rng = random.Random(731)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    day_number = 0
    record = 0
    labels = {}
    for window, length in [("baseline", 20), ("training", 30), ("calibration", 25), ("target", 25)]:
        with (directory / (window + ".jsonl")).open("w", encoding="utf-8") as stream:
            for offset in range(length):
                date = start + timedelta(days=day_number)
                day_number += 1
                for index in range(8):
                    user = f"analyst{index + 1:02}"
                    sample = offset * 8 + index
                    scenario = "routine"
                    hour = (8 + index * 2 + rng.gauss(0, 1)) % 24
                    home = ["India", "Canada", "Kenya", "Japan"][index % 4]
                    country = home
                    privileges = rng.choices([0, 1, 2], [80, 17, 3])[0] + int(index % 3 == 0)
                    files = max(1, round(rng.gauss(5 + index, 2)))
                    if rng.random() < 0.07:
                        scenario = "approved overtime"
                        hour = (hour + rng.uniform(3, 8)) % 24
                    if rng.random() < 0.025:
                        scenario = "approved travel"
                        country = rng.choice(["Germany", "France", "Spain", "Italy", "Mexico", "Brazil"])
                    if rng.random() < 0.04:
                        scenario = "approved batch read"
                        files *= 4
                    positive = window == "target" and sample % 11 == 0
                    if positive:
                        scenario = ["unusual login and country", "excess privileged sessions",
                                    "unusual file access", "in-hours credential misuse"][(sample // 11) % 4]
                        if scenario == "unusual login and country":
                            hour, country = (8 + index * 2 + 11) % 24, "Iceland"
                        elif scenario == "excess privileged sessions":
                            privileges, files = 8, files * 3
                        elif scenario == "unusual file access":
                            files, hour = 75, (hour + 5) % 24
                        # In-hours misuse intentionally resembles ordinary activity.
                    if window == "target":
                        labels[(date.date().isoformat(), f"lab\\{user}")] = (positive, scenario)

                    login = date + timedelta(minutes=min(int(hour * 60), 1436))
                    def emit(kind, details, seconds=0):
                        nonlocal record
                        record += 1
                        system = {"eventID": str(kind), "eventRecordID": str(record), "channel": "Security",
                                  "providerName": "Microsoft-Windows-Security-Auditing",
                                  "computer": f"FS-{index % 2 + 1}.lab.example",
                                  "systemTime": (login + timedelta(seconds=seconds)).isoformat()}
                        row = {"data": {"win": {"system": system, "eventdata": details}}}
                        if kind == 4624:
                            row["GeoLocation"] = {"country_name": country}
                        stream.write(json.dumps(row, separators=(",", ":")) + "\n")

                    emit(4624, {"targetDomainName": "LAB", "targetUserName": user, "logonType": "3"})
                    subject = {"subjectUserName": user, "subjectDomainName": "LAB"}
                    for n in range(privileges):
                        emit(4672, {**subject, "subjectLogonId": hex(record + 1000)}, n + 1)
                    for n in range(files):
                        emit(4663, {**subject, "objectType": "File", "objectName": f"C:/Lab/file-{n}.txt",
                                    "accessMask": "0x1"}, n + 20)
    return labels


def summarize(run, labels):
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for row in run["rows"]:
        positive, _ = labels[row["date"], row["user"]]
        if row["status"] == "insufficient_history":
            raise RuntimeError("Unexpected cold start in the seeded evaluation cohort")
        flagged = row["status"] == "flagged"
        counts[("t" if flagged == positive else "f") + ("p" if flagged else "n")] += 1
    tp, fp, tn, fn = counts.values()
    return {**counts, "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3), "false_positive_rate": round(fp / (tn + fp), 3),
            "threshold": run["threshold"], "calibration_alerts": run["calibration_alerts"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Dedicated directory for generated JSONL and results")
    directory = parser.parse_args().directory
    directory.mkdir(parents=True, exist_ok=True)
    labels = generate(directory)
    windows = [load_days(directory / (part + ".jsonl")) for part in ("baseline", "training", "calibration", "target")]
    report = {"data": "synthetic", "seed": 731, "unit": "account-day", "window_sizes": [len(w) for w in windows],
              "operating_points": {}}
    for budget in [0.05, 0.02]:
        run = detect(*windows, budget)
        report["operating_points"][str(budget)] = summarize(run, labels)
    for row in run["rows"]:
        row["positive"], row["scenario"] = labels[row["date"], row["user"]]
    (directory / "scored.json").write_text(json.dumps(run, indent=2) + "\n", encoding="utf-8")
    report["examples"] = {}
    for key, status, positive in [("true_positive", "flagged", True), ("false_positive", "flagged", False),
                                  ("miss", "in_range", True)]:
        report["examples"][key] = next((row for row in run["rows"] if row["status"] == status
                                        and row["positive"] == positive), None)
    (directory / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["operating_points"], indent=2))


if __name__ == "__main__":
    main()
