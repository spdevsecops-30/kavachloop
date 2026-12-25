from detector.engine import load_rules
from detector.suggest import problems, suggest


def test_known_family_is_suggested():
    assert suggest("../../etc/passwd")["name"] == "path_traversal"


def test_broad_rule_is_rejected():
    bad = {"name": "bad", "type": "pattern", "path": "/search",
           "regex": "o", "samples": ["../x"]}
    assert problems(bad)


def test_approved_rules_stay_valid():
    for rule in load_rules():
        if "samples" in rule:
            assert not problems(rule), rule["name"]
