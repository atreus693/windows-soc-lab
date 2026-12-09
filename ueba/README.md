# Account behavior detection with Wazuh and Isolation Forest

A successful Windows sign-in can look ordinary in isolation. This detector scores a completed UTC day of activity for each account, combining login timing, previously unseen countries, privileged sessions and the number of distinct files read. Each flagged row includes the observed values and the account's baseline so an analyst can investigate it.

## Holdout results

Eight fictional accounts generated 100 days of Windows activity. The first 20 days establish account baselines, the next 30 train the Isolation Forest, and the following 25 calibrate the alert threshold using benign traffic. The final 25 days supply 200 held-out account-days, including 19 labeled positives. Labels are added only after scoring. [Generator](demo.py) · [Recorded results and example cases](report.json)

| Calibration false-positive budget | Detected out of 19 | False alerts out of 181 benign days | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| 5% | 16 | 9 | 64.0% | 84.2% |
| 2% (default) | 16 | 2 | 88.9% | 84.2% |

On March 17, one simulated account signed in 10.5 hours away from its usual time and from a country absent from its baseline. Both facts are visible in the alert. Another account triggered an alert during approved travel. A labeled in-hours misuse on March 21 stayed within its usual range and was missed. These results measure the seeded simulation. Performance on live Windows telemetry is unmeasured.

## Run the demo

From the repository root, run the following in PowerShell with 64-bit Python 3.11. Generated data and the virtual environment go on D:.

```powershell
py -3.11 -m venv D:\SOC-Lab\UEBA\venv
$python = 'D:\SOC-Lab\UEBA\venv\Scripts\python.exe'
& $python -m pip install -r .\ueba\requirements.txt
& $python .\ueba\demo.py D:\SOC-Lab\UEBA\demo
```

The demo writes four Wazuh-format JSONL files, a full scored holdout including scenario labels in `scored.json`, and a compact `report.json`. Repeating the command regenerates these files in the chosen directory.

## Score Wazuh exports

Supply four non-overlapping periods in chronological order. Use reviewed normal activity for baselining, training and calibration. Each line should contain one decoded Windows event with `data.win.system` and `data.win.eventdata`. The reader also accepts an unwrapped `win` object. Use JSON archives that cover all three event IDs. An alerts-only export can omit routine events and bias the baseline. [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)

```powershell
$python = 'D:\SOC-Lab\UEBA\venv\Scripts\python.exe'
$data = 'D:\SOC-Lab\UEBA\demo'
& $python .\ueba\detect.py --baseline "$data\baseline.jsonl" --training "$data\training.jsonl" --calibration "$data\calibration.jsonl" --target "$data\target.jsonl" --budget 0.02
```

| Windows Security event | What the detector measures |
| --- | --- |
| 4624, logon types 2, 3, 10 and 11 | Largest clock-time distance from the account's usual login hour. A circular mean handles the midnight boundary. Country novelty requires source-IP enrichment in the top-level `GeoLocation.country_name` field and a country baseline. |
| 4672 | Distinct sessions assigned special privileges, keyed by host and logon ID. This event alone does not establish that a user elevated privileges. |
| 4663 | Distinct host and file-path pairs with the read-data access bit set. On the lab VM, enable successful File System auditing and configure auditing on the files or folders in scope. |

The original lab's agent filter selects 4624 and 4625. To collect the additional UEBA signals, extend that Security subscription to include 4672 and 4663 and enable successful Special Logon auditing. Verify the events arrive in the manager export before interpreting zero counts.

The model learns from four numeric features. For privileged-session and file counts it uses increases above the account's historical median on a log scale. It flags a score strictly above the selected benign calibration quantile. Accounts with fewer than five observed baseline days or no eligible baseline login receive `insufficient_history`. The score orders anomalies, and the evidence fields support triage. A rotating shift, a new work location or a change in audit coverage can change both.
