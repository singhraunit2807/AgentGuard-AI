"""Verify exact preserved public browser files and homepage CSP hashes, offline."""
import base64
import hashlib
import json
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent

class SnapshotTests(unittest.TestCase):
    def test_public_files(self):
        manifest = json.loads((ROOT / "demo/release-source-verification.json").read_text())
        for path, expected in {**manifest["verified_public_assets"], **manifest["verified_account_backend"]}.items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha1((ROOT / path).read_bytes()).hexdigest(), expected)

    def test_homepage_script_hashes(self):
        config = json.loads((ROOT / "demo/vercel.json").read_text())
        home = (ROOT / "demo/frontend/index.html").read_text(encoding="utf-8")
        policy = next(h["value"] for rule in config["headers"] if rule["source"] == "/" for h in rule["headers"] if h["key"].lower() == "content-security-policy")
        scripts = [body for attrs, body in re.findall(r"<script\b([^>]*)>([\s\S]*?)</script>", home) if not re.search(r"\bsrc\s*=", attrs)]
        self.assertEqual(len(scripts), 2)
        directive = next(d.strip() for d in policy.split(";") if d.strip().startswith("script-src "))
        self.assertNotIn("'unsafe-inline'", directive)
        for body in scripts:
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
            self.assertIn("'sha256-" + digest + "'", directive)

if __name__ == "__main__":
    unittest.main()
