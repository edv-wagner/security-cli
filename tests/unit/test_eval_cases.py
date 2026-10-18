import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent.parent / "evals" / "triage"
sys.path.insert(0, str(ROOT))


def test_cases_are_balanced_wellformed_and_convert():
    import run_eval
    data = json.loads((ROOT / "cases.json").read_text())
    cases = data["cases"]
    assert 20 <= len(cases) <= 30 and len({c["id"] for c in cases}) == len(cases)
    pos = sum(c["label"] == "true_positive" for c in cases)
    assert 8 <= pos <= len(cases) - 8                              # both classes well represented
    cats = {c["category"] for c in cases}
    assert {"sast", "dependency", "secret", "dast", "tls"} <= cats
    fs = [run_eval.to_finding(c) for c in cases]
    assert len({f.fingerprint for f in fs}) == len(fs)
    assert not any("sk_live" in f.model_dump_json() for f in fs)   # eval data contains no secret values
