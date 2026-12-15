from argon_crs.corpus.reach_eval import reach_metrics
from argon_crs.reachability import Reachability


def truth(imported, reachable, curated=True):
    return {"imported": imported, "reachable": reachable, "curated": curated}


def test_reach_metrics_counts():
    pairs = [
        (truth(True, True), Reachability("vulnerable_call", True, True)),  # TP import, TP vuln
        (truth(True, False), Reachability("imported", True, True)),  # TP import, TN vuln
        (truth(False, False), Reachability("not_imported", True, True)),  # TN import
        (truth(True, True), Reachability("imported", True, True)),  # TP import, FN vuln
        (truth(False, False), Reachability("imported", True, True)),  # FP import
        (truth(True, True, curated=False), Reachability("imported", False, True)),  # uncurated: not in vuln metric
    ]
    m = reach_metrics(pairs)
    assert m["imported"] == {"tp": 4, "fp": 1, "fn": 0, "tn": 1, "precision": 0.8, "recall": 1.0}
    assert m["vulnerable_call"] == {"tp": 1, "fp": 0, "fn": 1, "tn": 3, "precision": 1.0, "recall": 0.5}
    assert m["decisions"] == 6


def test_reach_metrics_empty_is_none():
    m = reach_metrics([])
    assert m["imported"]["precision"] is None and m["imported"]["recall"] is None
