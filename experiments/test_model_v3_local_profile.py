"""Harmless fixtures only: test integration contracts, not model accuracy."""
import unittest
from experiments.model_v2.evaluate import candidate
from demo.backend.classifier.skill_classifier import SkillClassifier
from demo.backend.classifier.hybrid_policy import hybrid_decision
from demo.backend.analyzer.static_analyzer import scan_skill

class LocalIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = candidate(.25)
        cls.model.fit(["review supplied notes and summarize study notes", "review supplied notes and summarize lecture notes",
                       "review supplied notes and request restricted access", "review supplied notes and request restricted data"], [0,0,1,1])
        cls.validation = {"tn":143,"fp":26,"fn":27,"tp":635,"n":831,
                          "threshold":0.3999999999999999}

    def test_reject_changed_validation_or_threshold(self):
        for patch in ({"tn":142}, {"n":830}, {"threshold":.40}):
            with self.assertRaises(ValueError):
                SkillClassifier.for_local_v3(self.model, {**self.validation, **patch})

    def test_candidate_contract(self):
        cls = SkillClassifier.for_local_v3(self.model, self.validation)
        report = cls.classify("summarize study notes")
        self.assertEqual(report["model_id"], "v3_local")
        self.assertEqual(report["evaluation_split"], "validation")
        self.assertFalse(report["release_authorized"])
        self.assertFalse(report["execution_enabled"])
        self.assertTrue(report["experimental"])
        self.assertTrue(0 <= report["threat_score"] <= 100)
        for static in ("ALLOW", "REVIEW", "REJECT"):
            result = hybrid_decision(static, report)
            self.assertFalse(result["execution_enabled"])
            self.assertEqual(result["verdict"], "REJECT" if static == "REJECT" else "REVIEW")

    def test_input_limits(self):
        cls = SkillClassifier.for_local_v3(self.model, self.validation)
        for text in ("", " ", "x"*65537, None):
            with self.assertRaises(ValueError): cls.classify(text)

    def test_retained_baseline(self):
        cls = SkillClassifier()
        self.assertEqual(cls.model_id, "baseline")
        self.assertFalse(cls.classify("summarize notes")["execution_enabled"])

if __name__ == "__main__":
    unittest.main()
