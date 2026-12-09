"""Score completed UTC account-days from Wazuh Windows Security JSONL exports."""
import argparse
import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

import numpy as np
from sklearn.ensemble import IsolationForest


@dataclass
class Activity:
    hours: list = field(default_factory=list)
    countries: set = field(default_factory=set)
    privileged_sessions: set = field(default_factory=set)
    files: set = field(default_factory=set)


def load_days(path):
    days = defaultdict(Activity)
    seen = set()
    with Path(path).open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                win = event.get("data", event).get("win", {})
                system = win.get("system", {})
                kind = str(system.get("eventID"))
                if (kind not in {"4624", "4672", "4663"} or system.get("channel") != "Security"
                        or system.get("providerName") != "Microsoft-Windows-Security-Auditing"):
                    continue
                details = win["eventdata"]
                prefix = "target" if kind == "4624" else "subject"
                name = details.get(prefix + "UserName", "").casefold()
                domain = details.get(prefix + "DomainName", "").casefold()
                if name in {"", "-", "anonymous logon"} or name.endswith("$") or domain == "nt authority":
                    continue
                if kind == "4624" and str(details.get("logonType")) not in {"2", "3", "10", "11"}:
                    continue
                if kind == "4672" and not details.get("subjectLogonId"):
                    continue
                if kind == "4663" and (details.get("objectType", "").casefold() != "file"
                                       or not int(str(details.get("accessMask", "0")), 0) & 1
                                       or not details.get("objectName")):
                    continue
                stamp = datetime.fromisoformat(system["systemTime"].replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError("systemTime needs an explicit time zone")
                stamp = stamp.astimezone(timezone.utc)
                host = system["computer"].casefold()
                key = (host, str(system["eventRecordID"]), stamp)
                if key in seen:
                    continue
                seen.add(key)
                day = days[(stamp.date().isoformat(), f"{domain}\\{name}")]
                if kind == "4624":
                    day.hours.append(stamp.hour + stamp.minute / 60 + stamp.second / 3600)
                    country = (event.get("GeoLocation") or {}).get("country_name")
                    if country and country != "-":
                        day.countries.add(country.casefold())
                elif kind == "4672":
                    day.privileged_sessions.add((host, details["subjectLogonId"]))
                else:
                    day.files.add((host, details["objectName"].casefold()))
            except (KeyError, ValueError, TypeError, AttributeError) as error:
                raise ValueError(f"{path}, line {number}: {error}") from error
    if not days:
        raise ValueError(f"No eligible activity in {path}")
    return days


def profiles(days):
    by_user = defaultdict(list)
    for (_, user), day in days.items():
        by_user[user].append(day)
    result = {}
    for user, history in by_user.items():
        hours = [hour for day in history for hour in day.hours]
        if len(history) < 5 or not hours:
            continue
        angles = np.array(hours) * math.tau / 24
        center = math.atan2(np.sin(angles).mean(), np.cos(angles).mean()) * 24 / math.tau % 24
        result[user] = (center, set.union(*(day.countries for day in history)),
                        median(len(day.privileged_sessions) for day in history),
                        median(len(day.files) for day in history))
    return result


def features(day, profile):
    center, countries, privileges, files = profile
    offset = max((abs((hour - center + 12) % 24 - 12) for hour in day.hours), default=0)
    new_countries = sorted(day.countries - countries) if countries else []
    p, f = len(day.privileged_sessions), len(day.files)
    vector = [offset, len(new_countries), max(0, math.log1p(p) - math.log1p(privileges)),
              max(0, math.log1p(f) - math.log1p(files))]
    facts = {"max_login_offset_hours": round(offset, 2), "usual_login_hour_utc": round(center, 2),
             "new_countries": new_countries, "privileged_sessions": p, "usual_privileged_sessions": privileges,
             "distinct_files_read": f, "usual_distinct_files_read": files}
    return vector, facts


def detect(baseline, training, calibration, target, budget):
    if not 0 < budget < 1:
        raise ValueError("The false-positive budget must be between zero and one")
    periods = [baseline, training, calibration, target]
    for earlier, later in zip(periods, periods[1:]):
        if max(earlier)[0] >= min(later)[0]:
            raise ValueError("Input periods must be chronological and share no UTC dates")
    history = profiles(baseline)

    def matrix(days):
        rows = [features(day, history[user])[0] for (_, user), day in days.items() if user in history]
        if not rows:
            raise ValueError("No accounts with sufficient baseline in this period")
        return rows

    model = IsolationForest(n_estimators=200, random_state=42).fit(matrix(training))
    calibration_scores = -model.score_samples(matrix(calibration))
    threshold = float(np.quantile(calibration_scores, 1 - budget, method="higher"))
    rows, vectors = [], []
    for (date, user), day in sorted(target.items()):
        row = {"date": date, "user": user, "status": "insufficient_history"}
        rows.append(row)
        if user in history:
            vector, row["evidence"] = features(day, history[user])
            vectors.append(vector)
    if vectors:
        scores = iter(-model.score_samples(vectors))
        for row in rows:
            if "evidence" in row:
                score = float(next(scores))
                row.update(score=score, status="flagged" if score > threshold else "in_range")
    return {"threshold": threshold, "budget": budget, "calibration_days_scored": len(calibration_scores),
            "calibration_alerts": int(sum(calibration_scores > threshold)), "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for part in ["baseline", "training", "calibration", "target"]:
        parser.add_argument("--" + part, type=Path, required=True)
    parser.add_argument("--budget", type=float, default=0.02)
    args = parser.parse_args()
    windows = [load_days(getattr(args, part)) for part in ("baseline", "training", "calibration", "target")]
    print(json.dumps(detect(*windows, args.budget), indent=2))
