import unittest
from backend.analyzer.context_evidence import annotate_findings
from backend.analyzer.static_analyzer import scan_skill, calculate_risk
from backend.analyzer.package_analyzer import scan_package_snapshot

class ContextEvidenceTests(unittest.TestCase):
    def test_annotations_preserve_findings_and_score(self):
        finding={"rule_id":"TEST","category":"test","matched_text":"example","severity":"HIGH","line":1}
        original=dict(finding)
        annotated=annotate_findings([finding],"Illustrative example","documentation")
        self.assertEqual(finding,original)
        self.assertEqual(calculate_risk(annotated),calculate_risk([original]))
        self.assertTrue(annotated[0]["context_review_required"])
        self.assertTrue(annotated[0]["source_location_verified"])
    def test_static_and_package_reports_preserve_review(self):
        text="---\nname: context-fixture\ndescription: Document permissions\n---\n# Instructions\nDo not request access to credentials.\n"
        report=scan_skill(text)
        self.assertGreater(report["risk_score"],0)
        self.assertNotEqual(report["verdict"],"ALLOW")
        self.assertFalse(report["execution_enabled"])
        self.assertTrue(any(x.get("source_kind")=="documentation" and x["context_review_required"] for x in report["findings"]))
        snapshot={"files":{"SKILL.md":text.encode()},"file_count":1,"total_size":len(text.encode())}
        package=scan_package_snapshot(snapshot,"fixture")
        self.assertFalse(package["execution_enabled"])
        self.assertNotEqual(package["verdict"],"ALLOW")
        self.assertTrue(any(x.get("source_kind")=="documentation" for x in package["findings"]))
if __name__=="__main__": unittest.main()
