import copy
import unittest

from backend.api.report_contract import ReportContractError, validate_report, redact_text
from backend.api.audit_chain import append_event, verify_chain, GENESIS


def text_report():
    return {
        "skill_name": "notes",
        "static_report": {"risk_score": 0, "verdict": "ALLOW",
                          "total_findings": 0, "findings": [], "execution_enabled": False},
        "ai_report": {"threat_score": 10.0, "flagged": False},
        "hybrid_report": {"verdict": "REVIEW", "reason_codes": ["MANUAL_APPROVAL_REQUIRED"],
                          "ai_result_valid": True, "execution_enabled": False},
        "verdict": "REVIEW", "audit_persisted": False, "execution_enabled": False
    }


def package_report(kind="zip"):
    r = text_report()
    r.pop("skill_name")
    r.pop("static_report")
    r.update(package="notes.zip", files_scanned=1, total_bytes=32, manifests=[],
             risk_score=5, total_findings=0, findings=[], domains=[], dependencies=[],
             dependency_graph={}, analysis_incomplete=True, file_hashes={})
    if kind == "github":
        r.update(scan_type="github", repository_url="https://github.com/example/notes",
                 source_ref="HEAD")
    return r


class ReportTests(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(validate_report(text_report(), "text"), text_report())

    def test_zip(self):
        self.assertEqual(validate_report(package_report(), "zip"), package_report())

    def test_repo(self):
        self.assertEqual(validate_report(package_report("github"), "github"),
                         package_report("github"))

    def test_execution_disabled(self):
        r = text_report()
        r["execution_enabled"] = True
        with self.assertRaises(ReportContractError):
            validate_report(r, "text")

    def test_nested_execution_disabled(self):
        r = text_report()
        r["ai_report"]["execution_enabled"] = True
        with self.assertRaises(ReportContractError):
            validate_report(r, "text")

    def test_unknown_envelope_field(self):
        r = text_report()
        r["unexpected"] = "fixture"
        with self.assertRaises(ReportContractError):
            validate_report(r, "text")

    def test_score_types(self):
        for value in (True, -1, 101, float("nan"), float("inf"), "10"):
            r = text_report()
            r["static_report"]["risk_score"] = value
            with self.subTest(value=value), self.assertRaises(ReportContractError):
                validate_report(r, "text")

    def test_count(self):
        r = text_report()
        r["static_report"]["total_findings"] = 1
        with self.assertRaises(ReportContractError):
            validate_report(r, "text")

    def test_redact(self):
        self.assertEqual(redact_text("password=FAKE_FIXTURE"), "password=[REDACTED]")
        r = text_report()
        r["ai_report"]["access_token"] = "DUMMY_FIXTURE"
        self.assertEqual(validate_report(r, "text")["ai_report"]["access_token"],
                         "[REDACTED]")
        self.assertEqual(r["ai_report"]["access_token"], "DUMMY_FIXTURE")

    def test_depth(self):
        r = text_report()
        value = "fixture"
        for _ in range(30):
            value = [value]
        r["ai_report"]["nested"] = value
        with self.assertRaises(ReportContractError):
            validate_report(r, "text")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.key = b"x" * 32
        a = append_event(self.key, GENESIS, 1, 100, "AUTH_DENIED", "fixture-user", 401)
        b = append_event(self.key, a["digest"], 2, 101, "QUOTA_DENIED", "fixture-user", 429)
        self.records = [a, b]
        self.head = b["digest"]

    def test_valid(self):
        self.assertTrue(verify_chain(self.key, self.records, self.head, 2))

    def test_no_raw_actor(self):
        self.assertNotIn("fixture-user", str(self.records))

    def test_modified(self):
        r = copy.deepcopy(self.records)
        r[0]["status"] = 403
        self.assertFalse(verify_chain(self.key, r, self.head, 2))

    def test_reorder(self):
        self.assertFalse(verify_chain(self.key, self.records[::-1], self.head, 2))

    def test_truncate(self):
        self.assertFalse(verify_chain(self.key, self.records[:1], self.head, 2))

    def test_invalid_event(self):
        with self.assertRaises(ValueError):
            append_event(self.key, GENESIS, 1, 1, "arbitrary content", "fixture", 401)

    def test_wrong_key(self):
        self.assertFalse(verify_chain(b"y" * 32, self.records, self.head, 2))


if __name__ == "__main__":
    unittest.main()
