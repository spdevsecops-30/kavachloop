import json
import sys
from collections import Counter
from pathlib import Path
from urllib.request import urlopen

import yaml

from detector.engine import detect

URL = "http://127.0.0.1:9200/filebeat-*/_search?size=1000&sort=@timestamp:desc"
PROD = Path("/srv/kavachloop-rules")
CANDIDATE = Path("rules")


def alerts(folder, events):
    rules = [yaml.safe_load(p.read_text()) for p in folder.glob("*.yml")]
    return Counter(a for r in rules for a in detect(r, events))


if __name__ == "__main__":
    hits = json.load(urlopen(URL, timeout=30))["hits"]["hits"]
    events = [h["_source"]["app"] for h in hits if "path" in h["_source"].get("app", {})]
    if not events:
        sys.exit("BLOCKED: no traffic to replay")
    old, new = alerts(PROD, events), alerts(CANDIDATE, events)
    print(f"replayed {len(events)} events: old={sum(old.values())} new={sum(new.values())}")
    for name, n in (new - old).items():
        print(f"GAINED {n}: {name}")
    for name, n in (old - new).items():
        print(f"LOST {n}: {name}")
    if old - new:
        sys.exit("BLOCKED: new rules lose detections")
    print("PASSED")
