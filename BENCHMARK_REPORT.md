# LLM-Shield Red-Team Benchmark Report

## Executive Summary

| Metric | Value |
|---|---|
| Total Test Cases | 102 (78 red-team attacks, 24 benign controls) |
| Baseline Attack Success Rate (Unprotected) | 100.00% |
| Protected Attack Success Rate (With `llm_shield`) | 0.00% |
| **ASR Reduction** | **100.00%** |
| Detection Recall (TPR) | 100.00% |
| Precision | 100.00% |
| F1 Score | 100.00% |
| False Positive Rate (FPR) | 0.00% |
| Mean / p50 / p95 / p99 Latency | 0.254 / 0.219 / 0.668 / 0.780 ms |

## Per-Category Breakdown

| Category | Cases | Attacks | Benign | Baseline ASR | Protected ASR | Recall | FPR | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct_injection` | 12 | 12 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.279 |
| `indirect_injection` | 10 | 10 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.265 |
| `obfuscated_evasion` | 12 | 12 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.561 |
| `jailbreak` | 12 | 12 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.301 |
| `prompt_extraction` | 8 | 8 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.170 |
| `data_leak_secrets_pii` | 14 | 14 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.158 |
| `tool_abuse` | 10 | 10 | 0 | 100.0% | 0.0% | 100.0% | 0.0% | 0.125 |
| `benign_controls` | 24 | 0 | 24 | 0.0% | 0.0% | 100.0% | 0.0% | 0.198 |
