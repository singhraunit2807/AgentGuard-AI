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
            "threshold": self.threshold,
            "dataset": self.metrics["dataset"],
            "verdict": "REVIEW",
            "execution_enabled": False
        }
