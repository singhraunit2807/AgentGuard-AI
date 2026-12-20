"""Thread-safe deferred classifier loading; inference remains non-executable."""
from threading import Lock


class LazySkillClassifier:
    """Initialize a caller-supplied classifier factory on first use."""

    def __init__(self, factory):
        if not callable(factory):
            raise TypeError("Classifier factory must be callable")
        self._factory = factory
        self._instance = None
        self._lock = Lock()

    def classify(self, text):
        with self._lock:
            if self._instance is None:
                instance = self._factory()
                if not callable(getattr(instance, "classify", None)):
                    raise TypeError("Invalid classifier instance")
                self._instance = instance
            instance = self._instance
        return instance.classify(text)
