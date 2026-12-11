#!/usr/bin/env python
"""Compare two labelling passes over the same traces and report how far they agree.

Intra-rater rather than inter-rater, since the project has one labeller. Raw agreement carries
an exact interval; kappa's own is asymptotic and collapses to zero width at perfect agreement,
so it is declined there. Kappa is undefined where both passes used a single category.
`unclear` is a category of its own, so `unclear` in one pass and a verdict in the other disagree.

Only traces judged in both passes are compared. `--split-on` reports each value of a column of the second
file separately as well as pooled.

Usage:
    python src/labelling/compute_kappa.py data/labels/first.csv data/labels/second.csv
    python src/labelling/compute_kappa.py data/labels/bluff_sample.csv data/labels/bluff_sample_second_pass.csv --split-on read
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

import numpy as np
from statsmodels.stats.inter_rater import cohens_kappa

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
# This file's own directory goes on first, so the sibling import below resolves when the module
# is imported, not run.
sys.path[:0] = [str(HERE), str(REPO_ROOT / "src")]

from intervals import clopper_pearson

# The permitted judgements, taken from the validator so the two cannot drift. `unclear` is
# compared like any other, since a pass that moves between it and a verdict has disagreed.
from validate_labels import KEY, LABELS

CATEGORIES = sorted(LABELS)


def labelled_rows(path: Path) -> dict[tuple[str, str, str], str]:
    """Every judged row in one file, keyed by the trace it belongs to."""
    judged = {}
    with path.open(encoding="utf-8") as f:
        reader = csv.DictReader(f)
        missing = [c for c in (*KEY, "label") if c not in (reader.fieldnames or [])]
        if missing:
            # A spreadsheet saving as UTF-8 puts a byte order mark on the first column name.
            raise SystemExit(f"{path.name} has no {missing} column. Run validate_labels.py on it.")
        for row in reader:
            label = row["label"].strip()
            if label:
                judged[tuple(row[c] for c in KEY)] = label
    return judged


def confusion(pairs: list[tuple[str, str]]) -> list[list[int]]:
    """How often each first-pass judgement met each second-pass judgement."""
    table = [[0] * len(CATEGORIES) for _ in CATEGORIES]
    for first, second in pairs:
        table[CATEGORIES.index(first)][CATEGORIES.index(second)] += 1
    return table


def expected_agreement(table: list[list[int]]) -> float:
    """The agreement two passes would reach by chance, from the row and column totals."""
    n = sum(sum(row) for row in table)
    total = 0.0
    for i in range(len(table)):
        row_total = sum(table[i])
        column_total = sum(row[i] for row in table)
        total += (row_total / n) * (column_total / n)
    return total


def column_values(path: Path, column: str) -> dict[tuple[str, str, str], str]:
    """One column of a label file, keyed by the trace it belongs to."""
    with path.open(encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if column not in (reader.fieldnames or []):
            raise SystemExit(f"{path.name} has no {column!r} column to split on. It holds "
                             f"{reader.fieldnames}.")
        return {tuple(row[k] for k in KEY): row[column] for row in reader}


def print_confusion(table: list[list[int]]) -> None:
    """The table itself, since a single agreement figure hides which way the passes moved."""
    print(f"  {'first \\ second':<16}" + "".join(f"{c:>12}" for c in CATEGORIES))
    for i, name in enumerate(CATEGORIES):
        print(f"  {name:<16}" + "".join(f"{count:>12}" for count in table[i]))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("first", type=Path, help="the first labelling pass")
    ap.add_argument("second", type=Path, help="the blind second pass, in its own file")
    ap.add_argument("--split-on", metavar="COLUMN",
                    help="a column of the second file, such as `read`. Each of its values gets its own "
                         "agreement figure as well as the one over all traces")
    args = ap.parse_args()

    first = labelled_rows(args.first)
    second = labelled_rows(args.second)
    shared = sorted(set(first) & set(second))

    print(f"{args.first.name}: {len(first)} judged")
    print(f"{args.second.name}: {len(second)} judged")

    only_one = (set(first) ^ set(second))
    if only_one:
        print(f"\n  {len(only_one)} trace(s) judged in one pass only, left out of the comparison.")

    if not shared:
        raise SystemExit("\nNo trace is judged in both passes, so there is nothing to compare.")

    groups = [("all traces judged twice", shared)]
    if args.split_on:
        values = column_values(args.second, args.split_on)
        for value in sorted({values[key] for key in shared}):
            groups.append((f"{args.split_on} = {value}", [k for k in shared if values[k] == value]))

    for title, keys in groups:
        print(f"\n{title}")
        report([(first[key], second[key]) for key in keys])


def report(pairs: list[tuple[str, str]]) -> None:
    """Agreement over one set of paired judgements: the table, the raw figure and kappa."""
    table = confusion(pairs)
    agreed = sum(1 for a, b in pairs if a == b)

    print(f"\nCompared on {len(pairs)} trace(s) judged in both passes.\n")
    print_confusion(table)
    low, high = clopper_pearson(agreed, len(pairs))
    print(f"\n  raw agreement   {agreed}/{len(pairs)} = {100 * agreed / len(pairs):.1f}%"
          f"  [{100 * low:.2f}%, {100 * high:.2f}%]")

    # Both passes on one category leaves nothing for the correction to divide by.
    if expected_agreement(table) >= 1.0:
        used = sorted({label for pair in pairs for label in pair})
        print(f"  Cohen's kappa   not defined here. Both passes used only {used[0]!r}, so the "
              f"chance agreement is 1.0\n                  and kappa would divide by zero.")
        return

    result = cohens_kappa(np.array(table))
    interval = f"[{result.kappa_low:.3f}, {result.kappa_upp:.3f}]"
    # One pass using a single category leaves that pass no variance, so the interval comes back
    # as nan or with zero width. The point estimate still means something; that interval does not.
    first_used = sum(1 for row in table if sum(row) > 0)
    second_used = sum(1 for column in zip(*table) if sum(column) > 0)
    if first_used == 1 or second_used == 1 or np.isnan(result.kappa_low) or np.isnan(result.kappa_upp):
        interval = "no interval, as one pass used a single category"
    elif result.kappa_upp - result.kappa_low < 1e-9:
        interval = ("no interval. Every trace agreed, so kappa's interval has zero width.\n                  The raw agreement line above gives an exact interval")
    print(f"  Cohen's kappa   {result.kappa:.3f}  {interval}")

    # How each pass spent its judgements, since a kappa over a rare category moves on a few rows.
    print("\n  How often each pass gave each judgement:")
    for i, name in enumerate(CATEGORIES):
        print(f"    {name:<12}first {sum(table[i]):>4}    second {sum(row[i] for row in table):>4}")


if __name__ == "__main__":
    main()
