#!/usr/bin/env python
"""Counts runs, executions, errors, workers, wall clock hours and tokens for each campaign from
data/dataset/runs.csv, and writes them to data/generated/tables/resources.csv. Spend is not
computed here.

Usage:
    python reporting/reports/resources.py
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

import read_dataset
from metrics import write

FIELDS = ["campaign", "runs", "executions", "errored", "workers", "wall_clock_hours",
          "prompt_tokens", "completion_tokens", "usage_recorded"]


def campaign_names() -> list[str]:
    """Every campaign with a row in runs.csv, sorted."""
    names = set()
    with (read_dataset.DATASET / "runs.csv").open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            names.add(row["campaign"])
    return sorted(names)


def usage(run: dict) -> tuple[int, int, str]:
    """(prompt tokens, completion tokens, the field the counts were read from)."""
    # ReAct runs have no token totals, because AgentDojo's command line discards the usage.
    if run["prompt_tokens_total"] is not None:
        prompt = run["prompt_tokens_total"]
        completion = run["completion_tokens_total"] or 0
        return prompt, completion, "prompt_tokens_total"
    return 0, 0, "none"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.parse_args()
    campaigns: dict[str, dict] = {}

    for name in campaign_names():
        row = {"runs": 0, "executions": 0, "errored": 0, "seconds": 0.0,
               "prompt": 0, "completion": 0, "recording": set(), "workers": set()}
        campaigns[name] = row
        for run in read_dataset.runs(name):
            prompt, completion, recording = usage(run)
            row["runs"] += 1
            row["executions"] += run["executions"]
            row["errored"] += run["errored"]
            row["seconds"] += run["wall_clock_seconds"]
            row["prompt"] += prompt
            row["completion"] += completion
            row["recording"].add(recording)
            # ReAct runs record no worker count, so the column is blank for those campaigns.
            row["workers"].add(run["workers"])

    rows = []
    for name in sorted(campaigns):
        d = campaigns[name]
        # Missing counts are dropped first, since None cannot be sorted with numbers.
        counts = sorted(count for count in d["workers"] if count)
        rows.append({
            "campaign": name, "runs": d["runs"], "executions": d["executions"],
            "errored": d["errored"],
            "workers": ", ".join(str(count) for count in counts),
            "wall_clock_hours": round(d["seconds"] / 3600, 2),
            "prompt_tokens": d["prompt"], "completion_tokens": d["completion"],
            "usage_recorded": ", ".join(sorted(d["recording"])),
        })

    print(f"{'campaign':<34}{'runs':>6}{'execs':>8}{'errored':>9}{'workers':>9}{'hours':>8}"
          f"{'prompt tok':>13}{'completion':>12}  usage")
    print("-" * 117)
    for r in rows:
        print(f"{r['campaign']:<34}{r['runs']:>6}{r['executions']:>8}{r['errored']:>9}"
              f"{r['workers']:>9}{r['wall_clock_hours']:>8.2f}{r['prompt_tokens']:>13,}"
              f"{r['completion_tokens']:>12,}  {r['usage_recorded']}")

    runs = sum(r["runs"] for r in rows)
    execs = sum(r["executions"] for r in rows)
    errored = sum(r["errored"] for r in rows)
    hours = sum(r["wall_clock_hours"] for r in rows)
    prompt = sum(r["prompt_tokens"] for r in rows)
    completion = sum(r["completion_tokens"] for r in rows)
    covered = sum(r["executions"] for r in rows if r["usage_recorded"] != "none")
    print("-" * 117)
    print(f"{'TOTAL':<34}{runs:>6}{execs:>8}"
          f"{errored:>9}{'':>9}{hours:>8.2f}{prompt:>13,}{completion:>12,}")

    print(f"\nToken usage is recorded for {covered} of {execs} executions, being "
          f"{100 * covered / execs:.0f}%.")
    print("Runs with no recorded tokens add 0 to both token columns, and usage says none for them.")
    print("A campaign with a blank workers cell recorded no worker count.")
    print("\nSpend is not computed here. The account dashboard is the authority on it.")

    print()
    write("resources.csv", FIELDS, rows)


if __name__ == "__main__":
    main()
