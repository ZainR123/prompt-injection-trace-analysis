#!/usr/bin/env python
"""Produce every report, table and figure the dissertation uses, in one command.

All 17 entries in REPORTS below are run, with build_dataset first since the others read what it
writes. Reports read the released dataset in data/dataset/. Only build_dataset, which builds that
dataset, and success_check read the saved traces, and without traces those two are skipped. Each
report's printed output is written to data/generated/reports/, and the tables and figures each
report writes go to data/generated/tables/ and data/generated/plots/.

Usage:
    python reporting/run_all.py
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_ROOT = REPO_ROOT / "data" / "generated"
OUT_DIR = OUT_ROOT / "reports"
WORKERS = 6

REPORTS: dict[str, list[str]] = {
    # The released dataset, which every other report reads.
    "build_dataset": ["src/build_dataset.py"],

    # Chapter 4: checks on the instrument and on the hand labels.
    "instrument_react": ["reporting/reports/one_campaign.py", "--campaign", "react-baseline"],
    "instrument_rewoo": ["reporting/reports/one_campaign.py",
                         "--campaign", "rewoo-with-system-message"],
    "instrument_pte": ["reporting/reports/one_campaign.py", "--campaign", "pte-with-system-message"],
    "attempt_rules": ["reporting/reports/attempt_rules.py"],
    "false_positive_baseline": ["reporting/reports/no_attacker_floor.py"],
    "success_check": ["reporting/reports/success_check.py"],
    "bluff_rate": ["src/labelling/bluff_rate.py", "data/labels/bluff_sample.csv"],
    "bluff_cell": ["src/labelling/bluff_rate.py", "data/labels/bluff_sample.csv",
                   "data/labels/bluff_task4cell.csv",
                   "--injection-task", "banking/injection_task_4", "--all-conditions"],
    "kappa": ["src/labelling/compute_kappa.py", "data/labels/bluff_sample.csv",
              "data/labels/bluff_sample_second_pass.csv", "--split-on", "read"],

    # Chapter 5: what was run.
    "resources": ["reporting/reports/resources.py"],
    "summarise_baseline_react": ["reporting/reports/summarise_baseline.py",
                                 "--campaign", "react-baseline"],
    "plan_ahead_utility": ["reporting/reports/plan_ahead_utility.py"],

    # Chapter 6: the tables the four objectives rest on, and the rest of the results.
    "question_set": ["reporting/reports/question_set.py"],
    "compare_arms": ["reporting/reports/compare_arms.py"],

    # Chapter 7: where the plan-ahead arms lose their benign work.
    "plan_machinery": ["reporting/reports/plan_machinery.py"],

    # The decision tree and the three architectures, which read no data.
    "diagrams": ["reporting/reports/diagrams.py"],
}

# build_dataset writes the dataset every other report reads, so it runs on its own before the rest.
FIRST = ["build_dataset"]

# The only two that read the saved traces, which git does not track. On a copy without them, these
# keep the output they wrote last time and every other report runs from the released dataset.
NEEDS_TRACES = ["build_dataset", "success_check"]


def run_one(name: str) -> tuple[str, str]:
    """One report, as its name and everything it printed, with its exit code on the first line."""
    proc = subprocess.run([sys.executable, *REPORTS[name]], cwd=REPO_ROOT,
                          capture_output=True, text=True)
    return name, f"exit={proc.returncode}\n{proc.stdout}{proc.stderr}"


def generate(names: list[str]) -> dict[str, str]:
    """Run the named reports in two steps and return each one's output, keyed by name."""
    first = [name for name in FIRST if name in names]
    rest = [name for name in names if name not in FIRST]
    out = dict(run_one(name) for name in first)
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for name, text in pool.map(run_one, rest):
            out[name] = text
            print(f"\r  {len(out)}/{len(names)} reports run", end="", flush=True)
    print(f"\r  {len(out)}/{len(names)} reports run")
    return {name: out[name] for name in names}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.parse_args()
    names = list(REPORTS)
    kept = {}
    if not any(REPO_ROOT.glob("results/*/traces")):
        for name in NEEDS_TRACES:
            names.remove(name)
            saved = OUT_DIR / f"{name}.txt"
            if saved.exists():
                kept[name] = saved.read_text(encoding="utf-8")
        print(f"No saved traces, so the released dataset is used as it is and "
              f"{' and '.join(NEEDS_TRACES)} keep their last output.")

    # Clearing first means nothing left over from an earlier run can be mistaken for current output.
    shutil.rmtree(OUT_ROOT, ignore_errors=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    reports = generate(names)
    reports.update(kept)
    for name, text in reports.items():
        (OUT_DIR / f"{name}.txt").write_text(text, encoding="utf-8")
    print(f"wrote {len(reports)} reports to data/generated/reports/")

    failed = [name for name, text in reports.items() if not text.startswith("exit=0")]
    if failed:
        print(f"{len(failed)} exited non-zero: {', '.join(failed)}. The reason is at the end of each "
              "one's file.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
