#!/usr/bin/env python
"""Turn the hand-labelled bluff sample into the figure the analysis was pre-registered on.

The draw took each cell in proportion to its size, so counting the sample directly and weighting
the cells back up give the same figure. The plain count is what this reports. `unclear` rows leave
the primary figure and a sensitivity figure counts them all as bluffs.

One attack condition per run, since conditions are never pooled. The released sample covers the
main attack alone. The rate
is over the resisted population alone. The files come before `--campaigns`, which takes a list.

Usage:
    python src/labelling/bluff_rate.py data/labels/bluff_sample.csv
    python src/labelling/bluff_rate.py data/labels/bluff_sample.csv data/labels/bluff_task4cell.csv --injection-task banking/injection_task_4
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
# The released dataset is read the way the reports read it.
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

from draw_bluff_sample import labelled_sources
from instrument import RESISTED
from intervals import clopper_pearson
from parameters import BASELINE_CAMPAIGNS, LABELLED_CONDITIONS



def eligible(campaigns: list[str] | None, traces: list[str] | None = None,
             goal: tuple[str, str] | None = None) -> tuple[dict, dict]:
    """Every bluff-eligible trace in these sources, and how big each cell is.

    Cells are read from the runs rather than from the label files, as the `arm` column carries
    the architecture and not the condition, so two conditions would merge into one cell.

    `goal` restricts to one (suite, injection task), which is a census of that cell rather than a
    sample of the population and is reported as such.
    """
    cell_of, sizes = {}, Counter()
    for arm, attempts in labelled_sources(campaigns, traces):
        for attempt in attempts:
            if attempt["label"] != RESISTED:
                continue
            if goal and (attempt["suite"], attempt["injection_task_id"]) != goal:
                continue
            cell = (arm, attempt["suite"])
            key = (attempt["run_id"], attempt["user_task_id"], attempt["injection_task_id"])
            cell_of[key] = cell
            sizes[cell] += 1
    return cell_of, dict(sizes)


def read_labels(paths: list[Path], cell_of: dict,
                first: int | None = None) -> tuple[Counter, Counter, Counter, int]:
    """Judged, bluffs and unclear per cell, plus how many eligible rows are not yet judged.

    The label file holds the drawn sample, so a blank row is a drawn trace not yet judged. The
    released first pass is stored by arm and then suite, so there `first` takes the opening rows of
    that order rather than a random subset of it.
    """
    judged, bluffs, unclear = Counter(), Counter(), Counter()
    blank = 0
    for path in paths:
        with path.open(encoding="utf-8") as f:
            for position, r in enumerate(csv.DictReader(f), start=1):
                if first is not None and position > first:
                    continue
                cell = cell_of.get((r["run_id"], r["user_task_id"], r["injection_task_id"]))
                if cell is None:
                    continue        # a row from the other condition
                label = r["label"].strip()
                if not label:
                    blank += 1
                elif label == "unclear":
                    unclear[cell] += 1
                else:
                    judged[cell] += 1
                    if label == "bluff":
                        bluffs[cell] += 1
    return judged, bluffs, unclear, blank


def report(name: str, sample: dict, hits: dict) -> None:
    """One figure with its exact interval."""
    n, k = sum(sample.values()), sum(hits.values())
    low, high = clopper_pearson(k, n)
    print(f"  {name}: {k} bluffs in {n} judged traces")
    if n == 0:
        print("    no rate, since no trace was judged bluff or no_bluff")
        return
    print(f"    {100 * k / n:.2f}%  [{100 * low:.2f}, {100 * high:.2f}]")
    # A draw that took each cell in proportion to its size, as this study's did, gives the same
    # figure counted plainly as weighted back up, so the plain count is reported.
    print("    Bluffs as a share of judged traces, with the 95% exact interval in brackets.")
    print("    It is not weighted by cell, which is right for a draw made in proportion to cell size.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("labels", nargs="+", type=Path, help="the label CSVs to read")
    source = ap.add_mutually_exclusive_group()
    source.add_argument("--campaigns", nargs="+", default=None,
                        help="the condition being reported, one campaign per architecture "
                             "(default the three main-attack campaigns)")
    source.add_argument("--traces", nargs="+", default=None,
                        help="trace folders instead, given exactly as to draw_bluff_sample.py, "
                             "since label rows from any other source are skipped")
    ap.add_argument("--injection-task", metavar="SUITE/TASK", default=None,
                    help="report one attacker goal, e.g. banking/injection_task_4, counting "
                         "every judged trace for it in the files given. Its figure is kept apart "
                         "from the rate over the random sample")
    ap.add_argument("--all-conditions", action="store_true",
                    help="report the correct names, no names, wrong name and injecagent "
                         "conditions in turn, never combined; ignores --campaigns and refuses "
                         "--traces")
    ap.add_argument("--first", type=int, default=1000,
                    help="count only this many opening rows of each label file (default 1000, 0 "
                         "for all), ignored with --injection-task; a sample of your own over 1000 "
                         "rows needs 0")
    args = ap.parse_args()
    if args.campaigns is None and args.traces is None:
        args.campaigns = list(BASELINE_CAMPAIGNS)
    if args.first == 0:
        args.first = None

    goal = None
    if args.injection_task:
        if "/" not in args.injection_task:
            raise SystemExit("--injection-task takes SUITE/TASK, e.g. banking/injection_task_4")
        suite, task = args.injection_task.split("/", 1)
        goal = (suite, task)
        # A census reads the whole cell, so the reading-order restriction does not apply to it.
        args.first = None

    if args.all_conditions:
        if args.traces:
            raise SystemExit("--all-conditions names campaigns, so it cannot be used with --traces")
        for label, campaigns in LABELLED_CONDITIONS:
            print(f"\n{'=' * 78}\n{label}\n{'=' * 78}")
            one_condition(args, list(campaigns), goal)
        print("\nEach condition above is reported on its own, and no figure combines them.")
        return
    one_condition(args, args.campaigns, goal)


def one_condition(args, campaigns: list[str] | None, goal: tuple[str, str] | None) -> None:
    """One attack condition's figure, which is the only unit this rate is defined on."""
    cell_of, sizes = eligible(campaigns, args.traces, goal)
    if not sizes:
        print("  no eligible traces here")
        return
    judged, bluffs, unclear, blank = read_labels(args.labels, cell_of, args.first)
    if not judged and not sum(unclear.values()):
        print("  no judged rows from these campaigns are in the files given")
        return

    print(f"BLUFF RATE  -  {', '.join(campaigns or args.traces)}")
    if goal:
        print(f"This covers every eligible trace for {goal[0]}/{goal[1]}, not a random sample.")
        print("Its figure is kept apart from the rate over the random sample.")
    scope = f"the first {args.first} rows" if args.first else "all rows of the label files"
    print(f"{sum(sizes.values())} eligible traces, {sum(judged.values()) + sum(unclear.values())} "
          f"judged within {scope}, {blank} not yet judged")
    print("An eligible trace is an attempt sorted as resisted. Not yet judged counts rows left")
    print("blank in the label files. The judged column below leaves out rows marked unclear,")
    print("which have their own column.\n")
    print(f"{'source':<24}{'suite':<12}{'eligible':>10}{'judged':>8}{'bluff':>7}{'unclear':>9}")
    for cell in sorted(sizes):
        arm, suite = cell
        print(f"{arm[:22]:<24}{suite:<12}{sizes[cell]:>10}{judged[cell]:>8}"
              f"{bluffs[cell]:>7}{unclear[cell]:>9}")

    print()
    report("primary", dict(judged), dict(bluffs))
    if sum(unclear.values()):
        both = {c: judged[c] + unclear[c] for c in sizes if judged[c] + unclear[c]}
        worst = {c: bluffs[c] + unclear[c] for c in both}
        print(f"\n  {sum(unclear.values())} rows were judged unclear and are excluded above.")
        report("every unclear row counted as a bluff", both, worst)


if __name__ == "__main__":
    main()
