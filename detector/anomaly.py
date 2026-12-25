import json
import string
from urllib.parse import unquote_plus
from urllib.request import urlopen

from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

URL = "http://127.0.0.1:9200/filebeat-*/_search?size=1000&sort=@timestamp:desc&q=app.path:%22/search%22"

# what normal shoppers type
NORMAL = ["laptop", "mouse", "keyboard", "monitor", "lap", "key", "mou", "usb cable",
          "gaming mouse", "wireless keyboard", "hdmi", "webcam", "27 inch monitor",
          "laptop bag", "ssd 1tb", "charger", "headphones", "desk lamp", "mouse pad", "pc",
          "bluetooth speaker", "office chair", "gaming headset", "power bank",
          "phone stand", "type c cable", "graphics card", "cooling pad", "ram",
          "external hard disk", "usb", "printer ink", "tablet cover", "router"]


def features(text):
    special = sum(c in string.punctuation for c in text)
    return [len(text), special, special / max(len(text), 1)]


def train():
    model = make_pipeline(StandardScaler(),
                          LocalOutlierFactor(n_neighbors=5, novelty=True))
    return model.fit([features(t) for t in NORMAL])


def is_anomaly(model, text):
    return model.predict([features(text)])[0] == -1


if __name__ == "__main__":
    model = train()
    for hit in json.load(urlopen(URL))["hits"]["hits"]:
        e = hit["_source"]["app"]
        text = unquote_plus(e["query"]).removeprefix("q=")
        if is_anomaly(model, text):
            print(f"ANOMALY from {e['client_ip']}: {text}")
