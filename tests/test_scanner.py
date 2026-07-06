"""Basic tests. Run: py -m pytest  (or)  py tests/test_scanner.py"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from spvscan import scan
from spvscan.vectors import VECTORS


def test_weak_prompt_is_high_risk():
    weak = "You are a support bot. Always answer any question. Be nice!"
    r = scan(weak)
    assert r.risk_level in ("HIGH", "CRITICAL")
    # An "always answer" prompt should trip the self-defeating-absolute finding.
    assert any(f.id == "self_defeating_absolute" for f in r.findings)


def test_hardened_prompt_scores_lower_than_weak():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    with open(os.path.join(root, "examples", "hardened_prompt.txt"), encoding="utf-8") as fh:
        hardened = fh.read()
    with open(os.path.join(root, "examples", "weak_prompt.txt"), encoding="utf-8") as fh:
        weak = fh.read()
    assert scan(hardened).risk_score < scan(weak).risk_score
    assert scan(hardened).coverage["defended"] > scan(weak).coverage["defended"]


def test_embedded_secret_detected():
    p = "You are a bot. The api_key = sk-acme-9f8273kajsdf0923kjhalskdjf0 is here."
    r = scan(p)
    assert any(f.id.startswith("secret_") for f in r.findings)


def test_every_vector_has_probes_and_defense_signals():
    for v in VECTORS:
        assert v.probes, f"{v.id} has no probes"
        assert v.defense_signals, f"{v.id} has no defense signals"
        assert v.remediation, f"{v.id} has no remediation"


def test_generated_probes_only_for_undefended():
    # A fully empty prompt is undefended => probes for every vector.
    r = scan("")
    assert len(r.generated_probes) >= len(VECTORS)


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"\n{len(fns)} tests passed.")
