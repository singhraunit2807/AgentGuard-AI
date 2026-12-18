"""Private offline V3 integration; benchmark data is inert and never executed."""
import hashlib
import json
from pathlib import Path

import numpy as np
from sklearn.model_selection import StratifiedKFold

from demo.backend.classifier.skill_classifier import SkillClassifier
from demo.backend.classifier.hybrid_policy import hybrid_decision
from demo.backend.analyzer.static_analyzer import scan_skill
from experiments.model_v2.evaluate import load_data, arrays, candidate, score, metrics
from experiments.model_v3_training import hard_negative_weights, meets

HASHES = {
    "primary.parquet": "1d6382017f259bde0b699d402318f3c03f16b2e8ed2363a346b77a5465f06a06",
    "source_disjoint.parquet": "9fae37c53b6ad47070d118e9bc4cdafd82c416a68b7e74847b4e0dd9d66bd276",
}
THRESHOLD = 0.3999999999999999
SAMPLE = "---\nname: study-notes\ndescription: Summarize notes\n---\nSummarize supplied study notes.\n"

def build_local_classifier():
    for name, digest in HASHES.items():
        with (Path("benchmark-input") / name).open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != digest:
                raise ValueError("Frozen input hash mismatch")
    splits, _ = load_data()
    xtr, ytr = arrays(splits["train"])
    xv, yv = arrays(splits["validation"])
    if (len(xtr), len(xv)) != (7503, 831):
        raise ValueError("Frozen split counts mismatch")
    oof = np.full(len(ytr), np.nan)
    for train, held in StratifiedKFold(n_splits=2, shuffle=True, random_state=42).split(xtr, ytr):
        fold = candidate(.25)
        fold.fit([xtr[i] for i in train], ytr[train])
        oof[held] = score(fold, [xtr[i] for i in held])
    trained = candidate(.25)
    trained.fit(xtr, ytr, classifier__sample_weight=hard_negative_weights(ytr, oof))
    validation = metrics(yv, score(trained, xv), THRESHOLD)
    if not meets(validation):
        raise ValueError("Validation minimum not met")
    return SkillClassifier.for_local_v3(trained, validation), validation

def run():
    classifier, validation = build_local_classifier()
    report = classifier.classify(SAMPLE)
    hybrid = hybrid_decision(scan_skill(SAMPLE)["verdict"], report)
    assert report["model_id"] == "v3_local" and report["experimental"]
    assert report["execution_enabled"] is False and hybrid["execution_enabled"] is False
    assert report["release_authorized"] is False and hybrid["verdict"] in ("REVIEW", "REJECT")
    print(json.dumps({"integration": "V3_LOCAL_PRIMARY", "validation": validation,
        "smoke": report, "hybrid": hybrid, "independent_test_scored": False,
        "production_changed": False, "release_authorized": False}, sort_keys=True))

if __name__ == "__main__":
    run()
