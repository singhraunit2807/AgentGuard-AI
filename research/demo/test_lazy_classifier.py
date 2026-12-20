"""Offline tests for the lazy model initializer; no model or network needed."""
import ast
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
import unittest


def load_lazy_classifier():
    tree = ast.parse(Path(__file__).with_name("app.py").read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.ClassDef)
                and n.name == "_LazySkillClassifier")
    namespace = {"Lock": Lock}
    exec(compile(ast.Module(body=[node], type_ignores=[]), "app.py", "exec"), namespace)
    return namespace["_LazySkillClassifier"]


class FakeClassifier:
    def classify(self, text):
        return {"text": text, "execution_enabled": False}


class LazyClassifierTests(unittest.TestCase):
    def setUp(self):
        self.lazy = load_lazy_classifier()

    def test_deferred_initialization(self):
        calls = []
        model = self.lazy(lambda: calls.append(1) or FakeClassifier())
        self.assertEqual(calls, [])
        self.assertEqual(model.classify("notes")["text"], "notes")
        self.assertEqual(calls, [1])

    def test_reuses_model(self):
        calls = []
        model = self.lazy(lambda: calls.append(1) or FakeClassifier())
        self.assertEqual(model.classify("one")["text"], "one")
        self.assertEqual(model.classify("two")["text"], "two")
        self.assertEqual(calls, [1])

    def test_concurrent_initialization_once(self):
        calls = []
        model = self.lazy(lambda: calls.append(1) or FakeClassifier())
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(model.classify, map(str, range(32))))
        self.assertEqual(len(results), 32)
        self.assertEqual(calls, [1])

    def test_initialization_failure_propagates_and_retries(self):
        calls = []
        def factory():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("model unavailable")
            return FakeClassifier()
        model = self.lazy(factory)
        with self.assertRaises(RuntimeError):
            model.classify("notes")
        self.assertEqual(model.classify("notes")["text"], "notes")
        self.assertEqual(len(calls), 2)

    def test_invalid_model_rejected(self):
        with self.assertRaises(TypeError):
            self.lazy(lambda: object()).classify("notes")

    def test_no_execution_permission_added(self):
        self.assertFalse(self.lazy(FakeClassifier).classify("notes")["execution_enabled"])

    def test_prediction_failure_propagates(self):
        class Broken:
            def classify(self, text):
                raise RuntimeError("prediction failed")
        with self.assertRaises(RuntimeError):
            self.lazy(Broken).classify("notes")


if __name__ == "__main__":
    unittest.main()
