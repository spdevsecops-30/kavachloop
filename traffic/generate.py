import sys
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen

BASE = "http://127.0.0.1:5000"   # our own lab app only


def send(path, data=None):
    body = urlencode(data).encode() if data else None
    try:
        return urlopen(BASE + path, body, timeout=5).status
    except HTTPError as e:
        return e.code


def login(password):
    return send("/login", {"username": "demo", "password": password})


def normal():
    for q in ["lap", "mouse", "key"]:
        send("/search?" + urlencode({"q": q}))
    login("oops1")
    login("oops2")
    login("demo12345")


def bruteforce():
    for i in range(20):
        login(f"guess{i}")


def sqli():
    for q in ["' OR 1=1--", "' UNION SELECT 1,2--"]:
        send("/search?" + urlencode({"q": q}))


def xss():
    for q in ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]:
        send("/search?" + urlencode({"q": q}))


SCENARIOS = {"normal": normal, "bruteforce": bruteforce, "sqli": sqli, "xss": xss}

if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    if name not in SCENARIOS:
        sys.exit(f"use one of: {', '.join(SCENARIOS)}")
    SCENARIOS[name]()
    print(name, "traffic sent")
