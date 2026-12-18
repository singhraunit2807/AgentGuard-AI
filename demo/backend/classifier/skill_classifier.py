import json
import math
import os
from pathlib import Path

import joblib


class SkillClassifier:

    def __init__(self):
        path = Path(__file__).resolve().parent / "model"

        self.model_id = os.environ.get(
            "AGENTGUARD_SKILL_MODEL", "baseline"
        )

        models = {
            "baseline": (
                "skill_baseline.joblib", "skill_metrics.json"
            ),
            "regularized": (
                "skill_regularized.joblib",
                "skill_regularized_metrics.json"
            )
        }

        if self.model_id not in models:
            raise ValueError("Unsupported model selection")

        model_file, metrics_file = models[self.model_id]

        self.model = joblib.load(path / model_file)

        self.metrics = json.loads(
            (path / metrics_file).read_text(encoding="utf-8")
        )

        self.threshold = float(self.metrics["threshold"])

        if not math.isfinite(self.threshold) or not 0 < self.threshold <= 1:
            raise ValueError("Invalid threshold")

    @classmethod
    def for_local_v3(cls, trained_model, validation):
        """Use a freshly trained in-memory V3 model only in an offline evaluation.
        
        Never load arbitrary external pickle/joblib files for this path.
        A reproduced validation result is not a release approval.
        """
        expected = (143, 26, 27, 635)
        actual = tuple(validation.get(k) for k in ("tn", "fp", "fn", "tp"))
        if actual != expected or validation.get("n") != 831:
            raise ValueError("V3 validation reproduction required")
        threshold = validation.get("threshold")
        if threshold != 0.3999999999999999:
            raise ValueError("V3 frozen threshold required")
        if set(trained_model.classes_) != {0, 1}:
            raise ValueError("Invalid model classes")
        instance = cls.__new__(cls)
        instance.model = trained_model
        instance.model_id = "v3_local"
        instance.threshold = threshold
        instance.metrics = {
            "revision": "v3-hard-negative-validation-reproduced",
            "dataset": "ProtectSkills/MaliciousSkillBench",
        }
        return instance

    def classify(self, text):
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Invalid text")

        if len(text.encode("utf-8")) > 65536:
            raise ValueError("Input too large")

        index = list(self.model.classes_).index(1)
        score = float(self.model.predict_proba([text])[0][index])

        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("Invalid model score")

        return {
            "threat_score": round(score * 100, 2),
            "flagged": score >= self.threshold,
            "model_version": self.metrics["revision"],
            "model_id": self.model_id,
            "experimental": self.model_id != "baseline",
            **({"evaluation_split": "validation", "release_authorized": False}
               if self.model_id == "v3_local" else {}),
            "threshold": self.threshold,
            "dataset": self.metrics["dataset"],
            "verdict": "REVIEW",
            "execution_enabled": False
        }
