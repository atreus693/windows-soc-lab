"""Replay labeled events through the installed Wazuh manager and print a JSON report."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LOGTEST = "/var/ossec/bin/wazuh-logtest"


def evaluate(case, events):
    # A fresh process gives every case its own Wazuh correlation history.
    with tempfile.TemporaryFile(mode="w+") as output:
        with subprocess.Popen([LOGTEST], stdin=subprocess.PIPE, stdout=output,
                              stderr=subprocess.STDOUT, text=True) as proc:
            for index, record in enumerate(case["records"]):
                if index == len(case["records"]) - 1:
                    time.sleep(case.get("wait_before_last_seconds", 0))
                proc.stdin.write(json.dumps(events[record]) + "\n")
                proc.stdin.flush()
            proc.stdin.close()
            status = proc.wait(timeout=60)
        output.seek(0)
        transcript = output.read()
    rules = [int(value) for value in re.findall(r"(?m)^\s*id: '(\d+)'", transcript)]
    if status or len(rules) != len(case["records"]):
        raise RuntimeError(f"{case['case']}: incomplete Wazuh output\n{transcript}")
    return {**case, "observed_rules": rules, "passed": rules == case["expected_rules"]}


def main():
    cases = json.loads((ROOT / "cases/labels.json").read_text())
    events = {}
    for line in (ROOT / "cases/events.jsonl").read_text().splitlines():
        event = json.loads(line)
        record = int(event["win"]["system"]["eventRecordID"])
        if record in events:
            raise ValueError(f"Duplicate fixture ID {record}")
        events[record] = event
    results = [evaluate(case, events) for case in cases]
    version = subprocess.check_output(["/var/ossec/bin/wazuh-control", "info"], text=True)
    print(json.dumps({"engine": version.splitlines()[0], "cases": results}, indent=2))
    return 0 if all(row["passed"] for row in results) else 1


if __name__ == "__main__":
    sys.exit(main())
