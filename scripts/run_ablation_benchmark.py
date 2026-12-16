#!/usr/bin/env python3
"""CLI runner for the IEEE C1-C6 cumulative ablation benchmark.

Executes all six ablation configurations (C1 through C6) against a reproducible
synthetic dataset, evaluates detection metrics, outputs a comparison table,
and saves structured JSON and CSV reports.

Usage:
    python scripts/run_ablation_benchmark.py [--seed 42] [--size-multiplier 1] [--output-dir experiments/results]
"""

import argparse
import logging
from pathlib import Path
import sys

# Ensure backend root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.experiments.dataset import generate_benchmark_dataset, generate_generalization_datasets
from app.experiments.runner import AblationBenchmarkRunner


def print_comparison_table(report):
    """Render a clean ASCII/Markdown table of the benchmark comparison."""
    table = report.comparison_table
    if not table:
        print("No results to display.")
        return

    headers = [
        "Config",
        "Name",
        "Active Modules",
        "Precision",
        "Recall",
        "F1 Score",
        "Accuracy",
        "FPR",
        "FNR",
        "Avg Latency",
        "Alerts",
        "Simulated Slack/Jira",
    ]

    col_widths = {h: len(h) for h in headers}
    for row in table:
        for h in headers:
            val_str = str(row.get(h, row.get(h.replace("Avg Latency", "Avg Latency (ms)"), "")))
            col_widths[h] = max(col_widths[h], len(val_str))

    sep_line = "+" + "+".join("-" * (col_widths[h] + 2) for h in headers) + "+"
    header_line = "| " + " | ".join(h.ljust(col_widths[h]) for h in headers) + " |"

    print("\n" + "=" * len(sep_line))
    print(" IEEE ACCESS 2026 ABLATION BENCHMARK RESULTS (C1 - C6)")
    print(f" Benchmark ID: {report.benchmark_id}")
    print(f" Dataset: {report.dataset_id} ({report.dataset_size} events, seed={report.random_seed})")
    print("=" * len(sep_line))
    print(sep_line)
    print(header_line)
    print(sep_line)

    for row in table:
        vals = []
        for h in headers:
            raw_key = h if h in row else (h + " (ms)" if (h + " (ms)") in row else h)
            vals.append(str(row.get(raw_key, "")).ljust(col_widths[h]))
        print("| " + " | ".join(vals) + " |")

    print(sep_line + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Automated C1-C6 Ablation Benchmark Runner (IEEE Access 2026)."
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducible dataset generation (default: 42)",
    )
    parser.add_argument(
        "--size-multiplier",
        type=int,
        default=1,
        help="Multiplier for the benchmark dataset size (default: 1)",
    )
    parser.add_argument(
        "--generalize",
        action="store_true",
        help="Run C1-C6 evaluation across the synthetic scenario families",
    )
    parser.add_argument(
        "--replicates",
        type=int,
        default=1,
        help="Seeded repetitions of the 10 scenario families (1-20; use with --generalize)",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(BASE_DIR / "experiments" / "results"),
        help="Directory to save JSON and CSV reports (default: experiments/results)",
    )

    args = parser.parse_args()
    output_dir = Path(args.output_dir)

    if args.generalize:
        if not 1 <= args.replicates <= 20:
            parser.error("--replicates must be between 1 and 20")
        scenarios = generate_generalization_datasets(replicates=args.replicates)
        # The detector intentionally emits a WARNING for each synthetic attack;
        # suppress those per-event messages during aggregate benchmark runs.
        logging.disable(logging.WARNING)
        print(f"\n[+] Running C1-C6 evaluation across 10 scenario families × {args.replicates} seeded replicates...")
        runner = AblationBenchmarkRunner(seed=args.seed)
        gen_report = runner.run_generalization_suite(scenarios=scenarios)
        print(f"[+] Evaluated {gen_report.num_datasets} scenario instances ({gen_report.total_events_across_datasets} total events):")
        for ds in gen_report.dataset_summaries:
            print(f"    - {ds['dataset_id']}: N={ds['events']} (pos={ds['anomalies']}, neg={ds['benign']}, cross_cloud={ds['cross_cloud']}, users={ds['unique_users']})")
        print("\n[+] Aggregated C1-C6 Results (Confusion Matrix Totals, Mean +/- Std, 95% Student's-t CI):")
        for row in gen_report.comparison_table:
            print(
                f"    {row['Config']} | CM={row['Confusion (TP/FP/TN/FN)']} | "
                f"P={row['Precision (Mean±Std)']} | R={row['Recall (Mean±Std)']} | "
                f"F1={row['F1 (Mean±Std)']} {row['F1 95% CI']} | FPR={row['FPR (Mean±Std)']}"
            )
        json_path, csv_path = runner.export_generalization_results(gen_report, output_dir)
        print(f"\n[+] Generalization report saved:\n    - JSON: {json_path}\n    - CSV:  {csv_path}\n")
        return 0

    print("\n[+] Initializing C1-C6 Ablation Benchmark Suite...")
    print(f"[+] Seed: {args.seed} | Size Multiplier: {args.size_multiplier}")
    print("[+] Generating reproducible synthetic security dataset...")

    dataset = generate_benchmark_dataset(seed=args.seed, size_multiplier=args.size_multiplier)
    print(f"[+] Dataset generated: {len(dataset)} security events.")

    runner = AblationBenchmarkRunner(seed=args.seed)
    print("[+] Executing cumulative configurations C1 through C6...")
    report = runner.run_all(dataset=dataset)

    print_comparison_table(report)

    json_path, csv_path = runner.export_results(report, output_dir)
    print(f"[+] Benchmark report saved successfully:")
    print(f"    - JSON: {json_path}")
    print(f"    - CSV:  {csv_path}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
