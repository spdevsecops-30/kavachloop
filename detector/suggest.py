import re
import sys
from urllib.parse import urlencode

import yaml

from detector.anomaly import NORMAL
from detector.engine import RULES_DIR, detect

TEMPLATES = {
    "path_traversal": r"\.\./",
    "command_injection": r"[;&|]\s*(cat|ls|id|whoami)\b",
    "template_injection": r"\{\{.*\}\}",
}


def suggest(sample):
    for name, regex in TEMPLATES.items():
        if re.search(regex, sample, re.I):
            return {"name": name, "type": "pattern", "path": "/search",
                    "regex": regex, "samples": [sample]}
    return None


def problems(rule):
    def hit(text):
        event = {"path": "/search", "query": urlencode({"q": text}), "client_ip": "test"}
        return bool(detect(rule, [event]))

    missed = [f"misses attack: {s}" for s in rule["samples"] if not hit(s)]
    noisy = [f"flags normal search: {t}" for t in NORMAL if hit(t)]
    return missed + noisy


if __name__ == "__main__":
    rule = suggest(sys.argv[1])
    if not rule:
        sys.exit("No template matches. A human must write this rule.")
    target = RULES_DIR / f"{rule['name']}.yml"
    if target.exists():
        sys.exit(f"{target.name} already exists")
    if problems(rule):
        sys.exit("\n".join(problems(rule)))
    print(yaml.safe_dump(rule, sort_keys=False))
    if input("Tests passed. Approve this rule? (y/N) ").lower() == "y":
        target.write_text(yaml.safe_dump(rule, sort_keys=False))
        print("saved", target.name)
    else:
        print("rejected, nothing saved")
