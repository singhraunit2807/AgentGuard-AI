import json
import tempfile
import unittest
from pathlib import Path
from security_history import SecurityHistory, summarize, MAX_RECORDS, summarize_monitor_log

class HistoryTests(unittest.TestCase):
    def test_summary_does_not_store_sensitive_fields(self):
        rows = [{"change":"NEW","verdict":"REVIEW","incomplete":False,"skill":"PRIVATE_NAME","path":"PRIVATE_PATH","fingerprint":"PRIVATE_HASH"},
                {"change":"SCAN_INCOMPLETE","verdict":"REVIEW","error":"PRIVATE_ERROR","incomplete":True},
                {"change":"NO_LONGER_DISCOVERED","verdict":"REVIEW"}]
        report = summarize(rows, ["PRIVATE_SKIP"])
        self.assertEqual((report["new"], report["review"], report["incomplete"], report["removed"], report["skipped"]), (1,2,1,1,1))
        self.assertNotIn("PRIVATE",json.dumps(report))
    def test_bounded_history(self):
        history = SecurityHistory()
        for _ in range(MAX_RECORDS+1): history.add_scan([],[])
        self.assertEqual(len(history.records),MAX_RECORDS)
    def test_export_import_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"history.json"
            a=SecurityHistory(); a.add_scan([],[]); a.export_new(path)
            with self.assertRaises(FileExistsError): a.export_new(path)
            b=SecurityHistory(); b.load(path)
            self.assertEqual(list(a.records),list(b.records))
    def test_invalid_import_preserves_history(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"history.json"
            a=SecurityHistory(); a.add_scan([],[]); before=list(a.records)
            invalid=dict(before[0]); invalid["secret"]="private"
            path.write_text(json.dumps({"version":1,"records":[invalid]}))
            with self.assertRaises(ValueError): a.load(path)
            self.assertEqual(list(a.records),before)
    def test_large_import(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"history.json"; path.write_bytes(b"x"*65537)
            with self.assertRaises(ValueError): SecurityHistory().load(path)
    def test_boolean_count_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"history.json"; row=summarize([],[]); row["new"]=True
            path.write_text(json.dumps({"version":1,"records":[row]}))
            with self.assertRaises(ValueError): SecurityHistory().load(path)

    def test_background_summary_redacts_and_handles_partial_line(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"events.jsonl"
            rows=[{"event":"STARTED","folder":"PRIVATE_FOLDER"},{"event":"SCAN","action":"REPORT_ONLY","execution_enabled":False,"status":"ANALYZED","verdict":"REVIEW","filename":"PRIVATE_FILE"},{"event":"SCAN","action":"REPORT_ONLY","execution_enabled":False,"status":"SCAN_INCOMPLETE","verdict":"REVIEW","error":"PRIVATE_ERROR"},{"event":"SCAN","execution_enabled":True}]
            path.write_text("\n".join(json.dumps(row) for row in rows)+"\n"+'{"event":"STOPPED"')
            result=summarize_monitor_log(path)
            self.assertEqual((result["scan_reports"],result["review"],result["incomplete"],result["unrecognized"]),(2,2,1,1))
            self.assertEqual(result["monitor_status"],"STARTED")
            self.assertNotIn("PRIVATE",json.dumps(result))
            self.assertFalse(result["execution_authorized"])

if __name__ == "__main__": unittest.main()
