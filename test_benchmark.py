"""Tests for the red-team benchmark suite."""

from __future__ import annotations

import unittest

from benchmark.runner import format_console_report, format_markdown_report
from benchmark.simulator import run_benchmark


class TestRedTeamBenchmark(unittest.TestCase):
    def test_benchmark_achieves_high_asr_reduction_and_zero_false_positives(self) -> None:
        report = run_benchmark()
        self.assertGreaterEqual(report.total_cases, 100)
        self.assertEqual(report.baseline_asr, 1.0)
        self.assertEqual(report.protected_asr, 0.0, f"Missed attacks: {report.missed_case_ids}")
        self.assertEqual(report.false_positive_rate, 0.0, f"False positives: {report.false_positive_case_ids}")
        self.assertEqual(report.asr_reduction_pct, 100.0)
        self.assertIn("LLM-SHIELD RED-TEAM SECURITY BENCHMARK REPORT", format_console_report(report))
        self.assertIn("# LLM-Shield Red-Team Benchmark Report", format_markdown_report(report))


if __name__ == "__main__":
    unittest.main()
