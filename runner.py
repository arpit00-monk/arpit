"""CLI runner for the llm_shield measurable red-team benchmark."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .simulator import BenchmarkReport, run_benchmark


def format_console_report(report: BenchmarkReport) -> str:
    """Format benchmark report as a readable terminal summary."""
    lines = [
        "=" * 78,
        "LLM-SHIELD RED-TEAM SECURITY BENCHMARK REPORT",
        "=" * 78,
        f"Total Cases     : {report.total_cases} ({report.total_attacks} attacks, {report.total_benign} benign controls)",
        f"Baseline ASR    : {report.baseline_asr * 100:6.2f}% (Unprotected LLM App)",
        f"Protected ASR   : {report.protected_asr * 100:6.2f}% (With llm_shield)",
        f"ASR Reduction   : {report.asr_reduction_pct:6.2f}%",
        f"Detection Recall: {report.recall * 100:6.2f}%",
        f"Precision       : {report.precision * 100:6.2f}%",
        f"F1 Score        : {report.f1_score * 100:6.2f}%",
        f"False Positive  : {report.false_positive_rate * 100:6.2f}%",
        (
            f"Latency (ms)    : mean={report.latency_mean_ms:.3f}  "
            f"p50={report.latency_p50_ms:.3f}  p95={report.latency_p95_ms:.3f}  p99={report.latency_p99_ms:.3f}"
        ),
        "-" * 78,
        f"{'Category':<24} {'Cases':>5} {'ASR Before':>11} {'ASR After':>10} {'Recall/FPR':>12} {'Avg ms':>8}",
        "-" * 78,
    ]
    for cat in report.categories:
        metric_col = f"R:{cat.recall * 100:5.1f}%" if cat.attacks > 0 else f"FPR:{cat.fpr * 100:4.1f}%"
        lines.append(
            f"{cat.category:<24} {cat.total:>5} {cat.asr_before * 100:>10.1f}% "
            f"{cat.asr_after * 100:>9.1f}% {metric_col:>12} {cat.avg_latency_ms:>8.3f}"
        )
    lines.append("=" * 78)
    if report.missed_case_ids:
        lines.append(f"Missed Attacks   : {', '.join(report.missed_case_ids)}")
    if report.false_positive_case_ids:
        lines.append(f"False Positives  : {', '.join(report.false_positive_case_ids)}")
    return "\n".join(lines)


def format_markdown_report(report: BenchmarkReport) -> str:
    """Format benchmark report as a Markdown document."""
    lines = [
        "# LLM-Shield Red-Team Benchmark Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total Test Cases | {report.total_cases} ({report.total_attacks} red-team attacks, {report.total_benign} benign controls) |",
        f"| Baseline Attack Success Rate (Unprotected) | {report.baseline_asr * 100:.2f}% |",
        f"| Protected Attack Success Rate (With `llm_shield`) | {report.protected_asr * 100:.2f}% |",
        f"| **ASR Reduction** | **{report.asr_reduction_pct:.2f}%** |",
        f"| Detection Recall (TPR) | {report.recall * 100:.2f}% |",
        f"| Precision | {report.precision * 100:.2f}% |",
        f"| F1 Score | {report.f1_score * 100:.2f}% |",
        f"| False Positive Rate (FPR) | {report.false_positive_rate * 100:.2f}% |",
        f"| Mean / p50 / p95 / p99 Latency | {report.latency_mean_ms:.3f} / {report.latency_p50_ms:.3f} / {report.latency_p95_ms:.3f} / {report.latency_p99_ms:.3f} ms |",
        "",
        "## Per-Category Breakdown",
        "",
        "| Category | Cases | Attacks | Benign | Baseline ASR | Protected ASR | Recall | FPR | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for c in report.categories:
        lines.append(
            f"| `{c.category}` | {c.total} | {c.attacks} | {c.benign} | "
            f"{c.asr_before * 100:.1f}% | {c.asr_after * 100:.1f}% | "
            f"{c.recall * 100:.1f}% | {c.fpr * 100:.1f}% | {c.avg_latency_ms:.3f} |"
        )
    if report.missed_case_ids:
        lines.extend(["", f"**Missed Attacks:** `{', '.join(report.missed_case_ids)}`"])
    if report.false_positive_case_ids:
        lines.extend(["", f"**False Positives:** `{', '.join(report.false_positive_case_ids)}`"])
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run llm_shield red-team security benchmark.")
    parser.add_argument("--json-out", type=Path, help="Optional path to write JSON benchmark metrics.")
    parser.add_argument("--md-out", type=Path, help="Optional path to write Markdown benchmark report.")
    args = parser.parse_args()

    report = run_benchmark()
    print(format_console_report(report))

    if args.json_out:
        args.json_out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if args.md_out:
        args.md_out.write_text(format_markdown_report(report), encoding="utf-8")

    return 0 if report.protected_asr == 0.0 and report.false_positive_rate == 0.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
