import pytest

from detector.anomaly import is_anomaly, train

MODEL = train()


@pytest.mark.parametrize("text", ["../../../../etc/passwd", "{{7*7}}"])
def test_unknown_attacks_are_flagged(text):
    assert is_anomaly(MODEL, text)


def test_normal_searches_are_quiet():
    for text in ["lap", "usb hub", "gaming laptop", "wireless mouse"]:
        assert not is_anomaly(MODEL, text)
