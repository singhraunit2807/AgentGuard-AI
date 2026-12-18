"""Offline contract tests. No real tokens, accounts, Redis or external calls."""
import unittest
from unittest.mock import Mock, patch
from fastapi import HTTPException
from fastapi.testclient import TestClient
from browser_extension.integration.api_candidate import create_extension_api

ORIGIN = "chrome-extension://" + "a" * 32
UID = "00000000-0000-4000-8000-000000000001"
TEXT = "---\nname: study-notes\ndescription: Summarize study notes\n---\nSummarize supplied notes.\n"
AUTH = "Bearer isolated-fixture-only"

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.classifier = Mock()
        self.classifier.classify.return_value = {"threat_score": 5, "flagged": False}
        self.verify = self.enterContext(patch("backend.api.api_guard.security.verify_user"))
        self.reserve = self.enterContext(patch("backend.api.api_guard.reserve"))
        self.account = self.enterContext(patch("backend.api.account_integration.security.enforce_quota"))
        self.history = self.enterContext(patch("backend.api.account_integration.security.record_history"))
        self.verify.side_effect = lambda auth: UID if auth == AUTH else self.invalid()
        self.reserve.return_value = 1
        self.client = TestClient(create_extension_api(self.classifier,
                                 extension_origin=ORIGIN, enabled=True))

    @staticmethod
    def invalid():
        raise HTTPException(401, "Invalid session")

    def post(self, origin=ORIGIN, auth=AUTH, text=TEXT, client=None):
        headers = {"Origin": origin}
        if auth is not None:
            headers["Authorization"] = auth
        return (client or self.client).post("/api/v1/scan",
                   headers=headers, json={"text": text})

    def test_disabled_default(self):
        client = TestClient(create_extension_api(self.classifier, extension_origin=ORIGIN))
        self.assertEqual(self.post(client=client).status_code, 503)
        self.verify.assert_not_called()

    def test_invalid_origin_config(self):
        for origin in ["*", "https://example.com", ORIGIN + "/path", "", None]:
            with self.assertRaises(ValueError):
                create_extension_api(self.classifier, extension_origin=origin)

    def test_wrong_origin_denied(self):
        response = self.post(origin="https://example.com")
        self.assertEqual(response.status_code,403)
        self.assertNotIn("access-control-allow-origin", response.headers)
        self.verify.assert_not_called()
        self.reserve.assert_not_called()

    def test_preflight_exact_origin(self):
        response = self.client.options("/api/v1/scan", headers={
            "Origin": ORIGIN, "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type"})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.headers["access-control-allow-origin"],ORIGIN)
        self.assertNotIn("access-control-allow-credentials",response.headers)
        self.verify.assert_not_called()
        self.reserve.assert_not_called()

    def test_preflight_other_origin(self):
        response = self.client.options("/api/v1/scan", headers={
            "Origin":"https://example.com","Access-Control-Request-Method":"POST"})
        self.assertEqual(response.status_code,400)
        self.assertNotIn("access-control-allow-origin",response.headers)

    def test_missing_token(self):
        self.assertEqual(self.post(auth=None).status_code,401)
        self.verify.assert_not_called()
        self.reserve.assert_not_called()

    def test_invalid_token(self):
        self.assertEqual(self.post(auth="Bearer invalid-fixture").status_code,401)
        self.reserve.assert_not_called()
        self.account.assert_not_called()

    def test_global_budget_exhausted(self):
        self.reserve.return_value=0
        self.assertEqual(self.post().status_code,429)
        self.account.assert_not_called()
        self.classifier.classify.assert_not_called()

    def test_global_budget_unavailable(self):
        self.reserve.return_value=-1
        self.assertEqual(self.post().status_code,503)
        self.account.assert_not_called()

    def test_account_quota(self):
        self.account.side_effect=HTTPException(429,"Daily scan limit reached")
        self.assertEqual(self.post().status_code,429)
        self.classifier.classify.assert_not_called()
        self.history.assert_not_called()

    def test_bounded_input(self):
        response=self.post(text="x"*16001)
        self.assertEqual(response.status_code,422)
        self.classifier.classify.assert_not_called()

    def test_authorized_static_review(self):
        response=self.post()
        self.assertEqual(response.status_code,200,response.text)
        data=response.json()
        self.assertEqual(data["verdict"],"REVIEW")
        self.assertFalse(data["execution_enabled"])
        self.assertEqual(data["static_report"]["risk_score"],0)
        self.assertEqual(data["ai_report"]["threat_score"],5)
        self.assertEqual(response.headers["access-control-allow-origin"],ORIGIN)
        self.assertEqual(response.headers["cache-control"],"no-store")
        self.verify.assert_called_once_with(AUTH)
        self.reserve.assert_called_once()
        self.account.assert_called_once_with(UID)
        self.history.assert_called_once_with(UID,"text",0,"REVIEW")
        self.classifier.classify.assert_called_once_with(TEXT)

    def test_ai_failure_stays_review(self):
        self.classifier.classify.side_effect=RuntimeError("fixture")
        response=self.post()
        self.assertEqual(response.status_code,200,response.text)
        data=response.json()
        self.assertEqual(data["ai_report"]["status"],"UNAVAILABLE")
        self.assertEqual(data["verdict"],"REVIEW")
        self.assertFalse(data["execution_enabled"])

    def test_only_text_route(self):
        for path in ["/api/v1/package","/api/v1/github","/docs","/openapi.json","/api/v1/scan/"]:
            for headers in [{}, {"Origin": ORIGIN, "Authorization": AUTH}]:
                response = self.client.post(path, headers=headers, json={"text":TEXT})
                self.assertEqual(response.status_code,404)
                self.assertNotIn("access-control-allow-origin",response.headers)
            preflight = self.client.options(path, headers={
                "Origin":ORIGIN,"Access-Control-Request-Method":"POST"})
            self.assertEqual(preflight.status_code,404)
        self.verify.assert_not_called()
        self.reserve.assert_not_called()
        self.account.assert_not_called()
        self.history.assert_not_called()
        self.classifier.classify.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
