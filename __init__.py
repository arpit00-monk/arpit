"""Red-team benchmark suite for llm_shield."""

from .dataset import BenchmarkCase, build_benchmark_dataset
from .simulator import BenchmarkReport, run_benchmark

__all__ = [
    "BenchmarkCase",
    "BenchmarkReport",
    "build_benchmark_dataset",
    "run_benchmark",
]
