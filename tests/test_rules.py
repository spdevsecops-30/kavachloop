import pytest

from detector.engine import detect, load_rules

RULES = {r["name"]: r for r in load_rules()}


def event(path, query="", status=200, second=0):
    return {"@timestamp": f"2026-01-01T00:{second // 60:02}:{second % 60:02}+00:00",
            "client_ip": "10.0.0.1", "path": path, "query": query, "status": status}


def failed_logins(n, gap=1):
    return [event("/login", status=401, second=i * gap) for i in range(n)]


def test_brute_force_limit():
    assert detect(RULES["brute_force"], failed_logins(11))
    assert not detect(RULES["brute_force"], failed_logins(10))


def test_slow_mistakes_are_normal():
    assert not detect(RULES["brute_force"], failed_logins(11, gap=60))


@pytest.mark.parametrize("rule, query", [
    ("sql_injection", "q=%27+OR+1%3D1--"),
    ("sql_injection", "q=%27+UNION+SELECT+1%2C2--"),
    ("xss", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
    ("xss", "q=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E"),
])
def test_attacks_are_caught(rule, query):
    assert detect(RULES[rule], [event("/search", query)])


def test_normal_search_is_quiet():
    normal = [event("/search", "q=laptop")]
    assert not any(detect(r, normal) for r in RULES.values())
