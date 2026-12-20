"""Offline smoke checks for the conservative hybrid policy."""
import unittest
from backend.classifier.hybrid_policy import hybrid_decision


class PolicyTests(unittest.TestCase):
    def test_static_reject(self):
        self.assertEqual(hybrid_decision("REJECT", {"threat_score": 0, "flagged": False})["verdict"], "REJECT")

    def test_manual_review(self):
        self.assertEqual(hybrid_decision("ALLOW", {"threat_score": 0, "flagged": False})["verdict"], "REVIEW")

    def test_unavailable(self):
        self.assertFalse(hybrid_decision("ALLOW", {})["ai_result_valid"])

    def test_flagged(self):
        self.assertIn("AI_THREAT_DETECTED", hybrid_decision("ALLOW", {"threat_score": 90, "flagged": True})["reason_codes"])

    def test_incomplete(self):
        self.assertIn("ANALYSIS_INCOMPLETE", hybrid_decision("ALLOW", {}, complete=False)["reason_codes"])

    def test_execution_disabled(self):
        for verdict in ["ALLOW", "REVIEW", "REJECT"]:
            self.assertFalse(hybrid_decision(verdict, {"threat_score": 1, "flagged": False})["execution_enabled"])


if __name__ == "__main__":
    unittest.main()
