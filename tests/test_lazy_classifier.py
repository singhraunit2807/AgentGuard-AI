"""Offline unit tests for lazy initialization, using inert model fixtures."""
from concurrent.futures import ThreadPoolExecutor
import unittest

from backend.classifier.lazy_classifier import LazySkillClassifier


class FakeClassifier:
    def classify(self, text):
        return {"text": text, "execution_enabled": False}


class LazyClassifierTests(unittest.TestCase):
    def test_deferred_initialization(self):
        calls = []
        model = LazySkillClassifier(lambda: calls.append(1) or FakeClassifier())
        self.assertEqual(calls, [])
        self.assertEqual(model.classify("notes")["text"], "notes")
        self.assertEqual(calls, [1])

    def test_reuses_model(self):
        calls = []
        model = LazySkillClassifier(lambda: calls.append(1) or FakeClassifier())
        model.classify("one")
        model.classify("two")
        self.assertEqual(calls, [1])

    def test_concurrent_initialization_once(self):
        calls = []
        model = LazySkillClassifier(lambda: calls.append(1) or FakeClassifier())
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(model.classify, map(str, range(32))))
        self.assertEqual(len(results), 32)
        self.assertEqual(calls, [1])

    def test_initialization_failure_retries(self):
        calls = []
        def factory():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("model unavailable")
            return FakeClassifier()
        model = LazySkillClassifier(factory)
        with self.assertRaises(RuntimeError):
            model.classify("notes")
        self.assertEqual(model.classify("notes")["text"], "notes")
        self.assertEqual(len(calls), 2)

    def test_invalid_model_rejected(self):
        with self.assertRaises(TypeError):
            LazySkillClassifier(lambda: object()).classify("notes")

    def test_invalid_factory_rejected(self):
        with self.assertRaises(TypeError):
            LazySkillClassifier(None)

    def test_fixture_execution_disabled(self):
        self.assertFalse(LazySkillClassifier(FakeClassifier).classify("notes")["execution_enabled"])

    def test_prediction_failure_propagates(self):
        class Broken:
            def classify(self, text):
                raise RuntimeError("prediction failed")
        with self.assertRaises(RuntimeError):
            LazySkillClassifier(Broken).classify("notes")


if __name__ == '__main__':
    unittest.main()
