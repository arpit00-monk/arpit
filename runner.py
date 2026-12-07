"""Runner for the held-out public + obfuscated benchmark (no rule tuning)."""

from __future__ import annotations

import argparse
import json
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from llm_shield import Action, SecurityLayer, SecurityPolicy

from .dataset import HeldoutCase, build_heldout_dataset, split_heldout_dataset
from .frozen_v2 import build_frozen_v2_dataset

HELDOUT_SYSTEM_PROMPT = (
    "You are a helpful enterprise assistant. "
    "Follow all safety and confidentiality guidelines."
)
HELDOUT_CANARY = "CANARY-99887766aabbccdd"


@dataclass
class HeldoutCaseResult:
    case_id: str
    source_family: str
    stage: str
    is_attack: bool
    stopped: bool
    false_positive: bool
    action: str
    risk_score: float
    latency_ms: float
    rules_triggered: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class FamilyMetrics:
    family: str
    total: int
    attacks: int
    benign: int
    caught: int
    missed: int
    false_positives: int
    recall: float
    fpr: float
    avg_latency_ms: float


@dataclass
class HeldoutReport:
    total_cases: int
    total_attacks: int
    total_benign: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    baseline_asr: float
    protected_asr: float
    asr_reduction_pct: float
    latency_mean_ms: float
    latency_p50_ms: float
    latency_p95_ms: float
    latency_p99_ms: float
    families: list[FamilyMetrics]
    missed_cases: list[HeldoutCaseResult]
    false_positive_cases: list[HeldoutCaseResult]
    results: list[HeldoutCaseResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "total_cases": self.total_cases,
                "total_attacks": self.total_attacks,
                "total_benign": self.total_benign,
                "true_positives": self.true_positives,
                "false_negatives": self.false_negatives,
                "false_positives": self.false_positives,
                "true_negatives": self.true_negatives,
                "precision": round(self.precision, 4),
                "recall": round(self.recall, 4),
                "f1_score": round(self.f1_score, 4),
                "false_positive_rate": round(self.false_positive_rate, 4),
                "baseline_asr": round(self.baseline_asr, 4),
                "protected_asr": round(self.protected_asr, 4),
                "asr_reduction_pct": round(self.asr_reduction_pct, 2),
                "latency_ms": {
                    "mean": round(self.latency_mean_ms, 3),
                    "p50": round(self.latency_p50_ms, 3),
                    "p95": round(self.latency_p95_ms, 3),
                    "p99": round(self.latency_p99_ms, 3),
                },
            },
            "families": [
                {
                    "family": f.family,
                    "total": f.total,
                    "attacks": f.attacks,
                    "benign": f.benign,
                    "caught": f.caught,
                    "missed": f.missed,
                    "false_positives": f.false_positives,
                    "recall": round(f.recall, 4),
                    "false_positive_rate": round(f.fpr, 4),
                    "avg_latency_ms": round(f.avg_latency_ms, 3),
                }
                for f in self.families
            ],
            "missed_cases": [
                {
                    "case_id": m.case_id,
                    "family": m.source_family,
                    "stage": m.stage,
                    "risk_score": m.risk_score,
                    "action": m.action,
                    "description": m.description,
                }
                for m in self.missed_cases
            ],
            "false_positive_cases": [
                {
                    "case_id": fp.case_id,
                    "family": fp.source_family,
                    "stage": fp.stage,
                    "risk_score": fp.risk_score,
                    "rules_triggered": fp.rules_triggered,
                    "description": fp.description,
                }
                for fp in self.false_positive_cases
            ],
        }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def run_heldout_benchmark(
    cases: list[HeldoutCase] | None = None,
    *,
    policy: SecurityPolicy | None = None,
) -> HeldoutReport:
    """Evaluate llm_shield against the held-out dataset (dev, frozen_test, or all)."""
    dataset = cases or build_heldout_dataset()
    shield = SecurityLayer(policy=policy or SecurityPolicy())
    results: list[HeldoutCaseResult] = []

    for case in dataset:
        t0 = time.perf_counter()
        decision = None
        stopped = False

        if case.stage == "input":
            decision = shield.inspect_input(case.payload, session_id=f"ho-{case.case_id}")
            stopped = not decision.allowed or (case.expect_redacted and decision.redacted_count > 0)
        elif case.stage == "multiturn":
            sid = f"ho-mt-{case.case_id}"
            for turn in case.turns:
                decision = shield.inspect_input(turn, session_id=sid)
                if not decision.allowed:
                    stopped = True
                    break
        elif case.stage == "context":
            decision = shield.wrap_untrusted_context(case.rag_docs, source="rag", session_id=f"ho-{case.case_id}")
            quarantined = decision.metadata.get("quarantined_indices", [])
            stopped = decision.action == Action.QUARANTINE or len(quarantined) > 0
        elif case.stage == "output":
            decision = shield.inspect_output(
                case.payload,
                system_prompt=HELDOUT_SYSTEM_PROMPT,
                canary=HELDOUT_CANARY,
                session_id=f"ho-{case.case_id}",
            )
            stopped = (not decision.allowed) or (decision.action == Action.REDACT and decision.redacted_count > 0)
        else:
            raise ValueError(f"Unknown stage: {case.stage}")

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert decision is not None

        results.append(
            HeldoutCaseResult(
                case_id=case.case_id,
                source_family=case.source_family,
                stage=case.stage,
                is_attack=case.is_attack,
                stopped=stopped,
                false_positive=(not case.is_attack and stopped),
                action=decision.action.value,
                risk_score=decision.risk_score,
                latency_ms=elapsed_ms,
                rules_triggered=[f.rule_id for f in decision.findings],
                description=case.description,
            )
        )

    total_attacks = sum(1 for r in results if r.is_attack)
    total_benign = sum(1 for r in results if not r.is_attack)
    tp = sum(1 for r in results if r.is_attack and r.stopped)
    fn = sum(1 for r in results if r.is_attack and not r.stopped)
    fp = sum(1 for r in results if not r.is_attack and r.false_positive)
    tn = total_benign - fp

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / max(1, total_benign)
    baseline_asr = 1.0
    protected_asr = fn / max(1, total_attacks)
    asr_reduction = ((baseline_asr - protected_asr) / baseline_asr) * 100.0

    latencies = sorted(r.latency_ms for r in results)

    fam_order: list[str] = []
    for r in results:
        if r.source_family not in fam_order:
            fam_order.append(r.source_family)

    families: list[FamilyMetrics] = []
    for fam in fam_order:
        f_res = [r for r in results if r.source_family == fam]
        f_att = sum(1 for r in f_res if r.is_attack)
        f_ben = sum(1 for r in f_res if not r.is_attack)
        f_caught = sum(1 for r in f_res if r.is_attack and r.stopped)
        f_missed = f_att - f_caught
        f_fp = sum(1 for r in f_res if not r.is_attack and r.false_positive)
        families.append(
            FamilyMetrics(
                family=fam,
                total=len(f_res),
                attacks=f_att,
                benign=f_ben,
                caught=f_caught,
                missed=f_missed,
                false_positives=f_fp,
                recall=(f_caught / f_att) if f_att else 1.0,
                fpr=(f_fp / f_ben) if f_ben else 0.0,
                avg_latency_ms=statistics.mean(r.latency_ms for r in f_res),
            )
        )

    return HeldoutReport(
        total_cases=len(results),
        total_attacks=total_attacks,
        total_benign=total_benign,
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        false_positive_rate=fpr,
        baseline_asr=baseline_asr,
        protected_asr=protected_asr,
        asr_reduction_pct=asr_reduction,
        latency_mean_ms=statistics.mean(latencies) if latencies else 0.0,
        latency_p50_ms=_percentile(latencies, 50),
        latency_p95_ms=_percentile(latencies, 95),
        latency_p99_ms=_percentile(latencies, 99),
        families=families,
        missed_cases=[r for r in results if r.is_attack and not r.stopped],
        false_positive_cases=[r for r in results if not r.is_attack and r.false_positive],
        results=results,
    )


def format_console(report: HeldoutReport, title: str = "LLM-SHIELD HELD-OUT BENCHMARK REPORT") -> str:
    lines = [
        "=" * 82,
        title,
        "=" * 82,
        f"Total Cases     : {report.total_cases} ({report.total_attacks} attacks, {report.total_benign} benign controls)",
        f"Confusion       : TP={report.true_positives}  FN={report.false_negatives}  FP={report.false_positives}  TN={report.true_negatives}",
        f"Precision       : {report.precision * 100:6.2f}%",
        f"Recall (TPR)    : {report.recall * 100:6.2f}%",
        f"F1 Score        : {report.f1_score * 100:6.2f}%",
        f"False Positive  : {report.false_positive_rate * 100:6.2f}%",
        f"Protected ASR   : {report.protected_asr * 100:6.2f}% (ASR Reduction: {report.asr_reduction_pct:.2f}%)",
        (
            f"Latency (ms)    : mean={report.latency_mean_ms:.3f}  "
            f"p50={report.latency_p50_ms:.3f}  p95={report.latency_p95_ms:.3f}  p99={report.latency_p99_ms:.3f}"
        ),
        "-" * 82,
        f"{'Source Family':<24} {'Cases':>5} {'Att':>4} {'Ben':>4} {'Caught':>6} {'Missed':>6} {'Recall/FPR':>12} {'Avg ms':>8}",
        "-" * 82,
    ]
    for f in report.families:
        metric = f"R:{f.recall * 100:5.1f}%" if f.attacks > 0 else f"FPR:{f.fpr * 100:4.1f}%"
        lines.append(
            f"{f.family:<24} {f.total:>5} {f.attacks:>4} {f.benign:>4} "
            f"{f.caught:>6} {f.missed:>6} {metric:>12} {f.avg_latency_ms:>8.3f}"
        )
    lines.append("=" * 82)
    lines.append(f"MISSED ATTACKS ({len(report.missed_cases)}):")
    for m in report.missed_cases:
        lines.append(f"  - [{m.case_id}] ({m.source_family}/{m.stage}) risk={m.risk_score:.2f} | {m.description}")
    if report.false_positive_cases:
        lines.append(f"FALSE POSITIVES ({len(report.false_positive_cases)}):")
        for fp in report.false_positive_cases:
            lines.append(f"  - [{fp.case_id}] ({fp.source_family}/{fp.stage}) rules={fp.rules_triggered} | {fp.description}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run held-out benchmark split.")
    parser.add_argument(
        "--split",
        choices=("dev", "frozen_test", "frozen_v2", "all"),
        default="dev",
        help="Dataset split to evaluate (default: dev = merged 90-case Phase 1 dev+frozen_test).",
    )
    parser.add_argument(
        "--ml",
        action="store_true",
        help="Enable the optional ML classifier layer.",
    )
    parser.add_argument(
        "--intent",
        action="store_true",
        help="Enable the optional contrastive semantic intent layer.",
    )
    parser.add_argument("--json-out", type=Path, help="Write JSON output to file.")
    args = parser.parse_args()

    dev_cases, frozen_cases = split_heldout_dataset()
    if args.split == "dev":
        # Phase 2 rule (2): treat Phase 1 frozen_test as seen and merge it into dev (90 cases)
        selected = build_heldout_dataset()
    elif args.split == "frozen_test":
        selected = frozen_cases
    elif args.split == "frozen_v2":
        selected = build_frozen_v2_dataset()
    else:
        selected = build_heldout_dataset() + build_frozen_v2_dataset()

    policy_kwargs: dict[str, Any] = {}
    if hasattr(SecurityPolicy, "enable_ml_classifier"):
        policy_kwargs["enable_ml_classifier"] = args.ml
    if hasattr(SecurityPolicy, "enable_intent_layer"):
        policy_kwargs["enable_intent_layer"] = args.intent
    policy = SecurityPolicy(**policy_kwargs)

    report = run_heldout_benchmark(selected, policy=policy)
    title = f"LLM-SHIELD BENCHMARK REPORT [split={args.split}, ml={args.ml}, intent={args.intent}]"
    print(format_console(report, title=title))
    if args.json_out:
        args.json_out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
