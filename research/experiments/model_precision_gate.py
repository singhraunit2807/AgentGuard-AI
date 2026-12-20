"""Baseline precision calibration diagnostic; no weights or live policy changes."""
import json
from pathlib import Path
import numpy as np
import joblib
from experiments.model_v2.evaluate import load_data, arrays, metrics, score

RECALL_TOLERANCE = .03

def improves(m, base):
    return (m["precision"] > base["precision"]
            and m["false_positive_rate"] < base["false_positive_rate"]
            and m["recall"] >= base["recall"] - RECALL_TOLERANCE
            and m["accuracy"] >= base["accuracy"])

def select(y, probabilities, baseline_threshold):
    baseline = metrics(y, probabilities, baseline_threshold)
    # Predeclare the grid and strict validation constraints; never select on test.
    options = [metrics(y, probabilities, t) for t in np.linspace(baseline_threshold, .99, 71)]
    eligible = [m for m in options if improves(m, baseline)]
    selected = max(eligible, key=lambda m: (m["precision"], m["recall"], m["accuracy"])) if eligible else None
    return baseline, selected

def run():
    data, excluded = load_data()
    xv, yv = arrays(data["validation"])
    root = Path("demo/backend/classifier/model")
    meta = json.loads((root / "skill_metrics.json").read_text())
    baseline = joblib.load(root / "skill_baseline.joblib")
    vbase, chosen = select(yv, score(baseline, xv), meta["threshold"])
    # These rows have already been used in prior experiments. Diagnostic only.
    xt, yt = arrays(data["test"])
    st = score(baseline, xt)
    btest = metrics(yt, st, meta["threshold"])
    trial = metrics(yt, st, chosen["threshold"]) if chosen is not None else None
    passed = trial is not None and improves(trial, btest)
    report = {"experiment":"V2.2_BASELINE_PRECISION_CALIBRATION",
              "mode":"SHADOW_ONLY","test_reused":True,
              "fresh_independent_test_required":True,
              "validation_baseline":vbase,"validation_selected":chosen,
              "baseline_same_rows":btest,"candidate_test":trial,
              "diagnostic_gate_passed":bool(passed),
              "recall_tolerance_percentage_points":3,
              "historical_counts_match":meta["records"]=={k:len(rows) for k,rows in data.items()},
              "counts":{k:len(rows) for k,rows in data.items()},"excluded":excluded,
              "production_changed":False,"execution_enabled":False,
              "release_authorized":False}
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    run()
