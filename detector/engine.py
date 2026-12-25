import os
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

import yaml

RULES_DIR = Path(os.getenv("RULES_DIR", Path(__file__).resolve().parent.parent / "rules"))


def load_rules():
    return [yaml.safe_load(p.read_text()) for p in sorted(RULES_DIR.glob("*.yml"))]


def detect(rule, events):
    hits = [e for e in events if e["path"] == rule["path"]]

    if rule["type"] == "pattern":
        return [f'{rule["name"]} from {e["client_ip"]}' for e in hits
                if re.search(rule["regex"], unquote_plus(e["query"]), re.I)]

    times = defaultdict(list)
    for e in hits:
        if e["status"] == rule["status"]:
            times[e["client_ip"]].append(datetime.fromisoformat(e["@timestamp"]))

    alerts = []
    for ip, seen in times.items():
        seen.sort()
        start = 0
        for end, now in enumerate(seen):
            while (now - seen[start]).total_seconds() > rule["window_seconds"]:
                start += 1
            count = end - start + 1
            if count > rule["max_attempts"]:
                alerts.append(f'{rule["name"]} from {ip}')
                break
    return alerts
