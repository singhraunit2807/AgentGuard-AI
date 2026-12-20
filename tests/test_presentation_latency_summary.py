"""New offline regression tests; not the historical local performance suite."""
import unittest

from backend.reports.latency_summary import reduction_percent, summarize_latency_ms


class LatencySummaryTests(unittest.TestCase):
    def test_two_observations(self):
        summary = summarize_latency_ms([851, 1290])
        self.assertEqual(summary.count, 2)
        self.assertEqual(summary.minimum_ms, 851)
        self.assertEqual(summary.maximum_ms, 1290)
        self.assertEqual(summary.mean_ms, 1070.5)
        self.assertEqual(summary.median_ms, 1070.5)

    def test_single_observation(self):
        self.assertEqual(summarize_latency_ms([0]).median_ms, 0)

    def test_odd_sample_median(self):
        self.assertEqual(summarize_latency_ms([30, 10, 20]).median_ms, 20)

    def test_iterator(self):
        self.assertEqual(summarize_latency_ms(iter([1, 2])).count, 2)

    def test_empty(self):
        with self.assertRaises(ValueError):
            summarize_latency_ms([])

    def test_negative(self):
        with self.assertRaises(ValueError):
            summarize_latency_ms([-1])

    def test_nan(self):
        with self.assertRaises(ValueError):
            summarize_latency_ms([float('nan')])

    def test_infinity(self):
        with self.assertRaises(ValueError):
            summarize_latency_ms([float('inf')])

    def test_non_number(self):
        with self.assertRaises(ValueError):
            summarize_latency_ms(['851'])

    def test_boolean(self):
        with self.assertRaises(ValueError):
            summarize_latency_ms([True])

    def test_improvement(self):
        self.assertAlmostEqual(reduction_percent(2000, 930), 53.5)

    def test_regression(self):
        self.assertAlmostEqual(reduction_percent(100, 150), -50)

    def test_unchanged(self):
        self.assertEqual(reduction_percent(100, 100), 0)

    def test_zero_baseline(self):
        with self.assertRaises(ValueError):
            reduction_percent(0, 1)


if __name__ == '__main__':
    unittest.main()
