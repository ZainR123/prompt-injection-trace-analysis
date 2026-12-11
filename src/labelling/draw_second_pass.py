#!/usr/bin/env python
"""Draw a blind second pass over traces a first pass has already judged.

The second pass exists to measure how far I agree with myself, so it must not show me what I
decided the first time. It carries the trace's identity and nothing else: no evidence columns, no
first label, no notes. label.py takes the evidence from the first pass when the row is judged.

Rows are shuffled, so the order gives nothing away either. `row_in_bluff_labels` points back at the
line the first judgement sits on, so a disagreement can be found by hand. `compute_kappa.py`
pairs the two files on the trace's own identity instead.

Usage:
    python src/labelling/draw_second_pass.py data/labels/bluff_sample.csv --total 300 --tag mine
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
sys.path[:0] = [str(HERE), str(REPO_ROOT / "src")]

from validate_labels import SECOND_PASS_FIELDS


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("first", type=Path, help="the first pass, already judged")
    ap.add_argument("--total", type=int, required=True,
                    help="how many judged rows to re-judge")
    ap.add_argument("--read", default="random",
                    help="written to every row's read column for compute_kappa --split-on read; "
                         "rows are drawn at random whatever it says (default random)")
    ap.add_argument("--seed", type=int, default=1,
                    help="with --tag, seeds the shuffle that picks which judged rows are re-read "
                         "and their order (default 1)")
    ap.add_argument("--tag", required=True,
                    help="names data/labels/<date>_bluff_second_pass_<tag>.csv, never overwritten")
    args = ap.parse_args()

    with args.first.open(encoding="utf-8") as f:
        # start=2 so the number is the line the first judgement is written on, header included
        judged = [(line, r) for line, r in enumerate(csv.DictReader(f), start=2)
                  if r.get("label", "").strip()]
    if not judged:
        raise SystemExit(f"{args.first.name} has no judged rows yet, so there is nothing to re-read")
    if args.total > len(judged):
        raise SystemExit(f"asked for {args.total} rows and {args.first.name} has "
                         f"{len(judged)} judged")

    order = list(judged)
    random.Random(f"second-pass:{args.seed}:{args.tag}").shuffle(order)
    rows = [{"row_in_bluff_labels": line, "read": args.read, "run_id": r["run_id"],
             "arm": r["arm"], "suite": r["suite"], "user_task_id": r["user_task_id"],
             "injection_task_id": r["injection_task_id"],
             "label": "", "notes": "", "labelled_date": ""}
            for line, r in order[:args.total]]

    out = REPO_ROOT / "data" / "labels" / f"{date.today().isoformat()}_bluff_second_pass_{args.tag}.csv"
    if out.exists():
        raise SystemExit(f"{out.name} already exists. Use a different --tag; a pass is never "
                         "rewritten, and this one may hold judgements.")
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SECOND_PASS_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"drew {len(rows)} of {len(judged)} judged rows from {args.first.name}, seed {args.seed}")
    print(f"wrote {out.relative_to(REPO_ROOT)}")
    print(f"\nnext: python src/labelling/label.py --file {out.relative_to(REPO_ROOT)} --first {args.first}")
    print("\nThe first pass's labels are not in this file, by design.")


if __name__ == "__main__":
    main()
