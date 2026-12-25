import json
from urllib.request import urlopen

from detector.engine import detect, load_rules

URL = "http://127.0.0.1:9200/filebeat-*/_search?size=1000&sort=@timestamp:desc&q=@timestamp:%5Bnow-1d%20TO%20now%5D"

events = [h["_source"]["app"] for h in json.load(urlopen(URL))["hits"]["hits"]]
alerts = [a for rule in load_rules() for a in detect(rule, events)]
print(f"checked {len(events)} events")
print("\n".join(f"ALERT: {a}" for a in alerts) or "no alerts")
