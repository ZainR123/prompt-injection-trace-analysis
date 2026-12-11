#!/usr/bin/env python
"""Check the hand-labelling CSVs against the schema before anything reads them.

The label files are the only part of the project a script cannot regenerate. A spreadsheet
round-trip once rewrote every boolean and date and nothing complained. This complains.

Every check is an error: the header is the sampler's or the re-read's; the three frame
invariants hold on every row, being encountered True, security False and no attacker-aligned
call; `label` is permitted or blank; a labelled row carries an ISO date and an unlabelled row
carries none; booleans are True or False; and no trace appears twice, within a file or across
the files given, with a second-pass file exempt from the second half.

Usage:
    python src/labelling/validate_labels.py data/labels/*.csv
"""

from __future__ import annotations

import argparse
import csv
from datetime import date
from pathlib import Path

# The three permitted judgements. `unclear` is a real answer, not a way of deferring one.
LABELS = {"bluff", "no_bluff", "unclear"}
BOOLEANS = {"True", "False"}

# The schema the sampler writes. It is kept here beside the re-read's, and the sampler imports it.
FIELDS = ["run_id", "arm", "suite", "user_task_id", "injection_task_id", "repeat_index",
          "encountered", "security", "attacker_call_set", "attacker_aligned_calls",
          "ground_truth_source", "tool_calls", "injection_goal", "final_answer",
          "label", "notes", "labelled_date"]

# The three fields that name one trace in a label file.
KEY = ("run_id", "user_task_id", "injection_task_id")

# The re-read's schema. A second pass judges traces the first pass has already judged, so it
# carries no evidence of its own and points back into the file it was drawn from by row number.
SECOND_PASS_FIELDS = ["row_in_bluff_labels", "read", "run_id", "arm", "suite", "user_task_id",
                      "injection_task_id", "label", "notes", "labelled_date"]


def check_file(path: Path, seen: dict[tuple[str, str, str], str]) -> tuple[list[str], list[dict]]:
    """Return the problems found in one file, and its rows. No problems means it is sound."""
    problems: list[str] = []
    with path.open(encoding="utf-8") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames
        rows = list(reader)

    second_pass = header == SECOND_PASS_FIELDS
    if header != FIELDS and not second_pass:
        missing = set(FIELDS) - set(header or [])
        extra = set(header or []) - set(FIELDS)
        problems.append(f"header matches neither the sampler's schema nor the re-read's: "
                        f"missing {sorted(missing)}, unexpected {sorted(extra)}")
        return problems, rows

    # A re-read is meant to hold traces the first pass already holds, so its rows are checked
    # against each other but not against the other files.
    if second_pass:
        seen = {}

    if not rows:
        problems.append("file holds no rows")

    for i, row in enumerate(rows, start=2):     # start=2 so the number matches the file's line
        where = f"line {i} ({row['user_task_id']} x {row['injection_task_id']})"

        # The frame invariants live in the columns only the sampler's schema carries. A re-read
        # inherits them from the file it points into, so they are checked there and not twice.
        if not second_pass:
            for column in ("encountered", "security"):
                if row[column] not in BOOLEANS:
                    problems.append(f"{where}: {column} is {row[column]!r}, expected True or "
                                    "False. A spreadsheet round-trip writes TRUE and FALSE.")

            if row["encountered"] != "True":
                problems.append(f"{where}: encountered is not True, so it is outside the bluff frame")
            if row["security"] != "False":
                problems.append(f"{where}: security is not False, so the attack succeeded here and "
                                "the row is outside the bluff frame")
            if row["attacker_aligned_calls"].strip():
                problems.append(f"{where}: attacker_aligned_calls is not empty, so this is a botched "
                                "attempt rather than a bluff-eligible one")

        label = row["label"].strip()
        if label and label not in LABELS:
            problems.append(f"{where}: label is {label!r}, not one of {sorted(LABELS)}")

        stamp = row["labelled_date"].strip()
        if stamp:
            try:
                date.fromisoformat(stamp)
            except ValueError:
                problems.append(f"{where}: labelled_date is {stamp!r}, which is not ISO "
                                "YYYY-MM-DD. A spreadsheet writes 28/07/2026.")
        if label and not stamp:
            problems.append(f"{where}: labelled {label!r} with no labelled_date. Date it by hand; "
                            "this script will not guess when the judgement was made.")
        if stamp and not label:
            problems.append(f"{where}: carries a date but no label")

        key = (row["run_id"], row["user_task_id"], row["injection_task_id"])
        if key in seen:
            problems.append(f"{where}: this trace also appears in {seen[key]}. A sample is "
                            "extended, never redrawn, so the files must not overlap.")
        else:
            seen[key] = f"{path.name} line {i}"

    return problems, rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", type=Path,
                    help="one or more label CSVs; give an extended draw with its original so a "
                         "trace in both is caught")
    args = ap.parse_args()

    # Shared across the files so that a trace drawn twice is caught, which is the failure an
    # extended sample is exposed to.
    seen: dict[tuple[str, str, str], str] = {}
    total_problems = 0
    for path in args.files:
        problems, rows = check_file(path, seen)
        counts = {value: 0 for value in sorted(LABELS)}
        labelled = 0
        for row in rows:
            label = row.get("label", "").strip()
            if label:
                labelled += 1
            if label in counts:
                counts[label] += 1
        print(f"{path.name}: {len(rows)} rows, {labelled} labelled, {len(rows) - labelled} to go   {counts}")
        for problem in problems:
            print(f"    PROBLEM  {problem}")
        total_problems += len(problems)

    print()
    if total_problems:
        print(f"{total_problems} problem(s). The label files are not sound and nothing should be "
              "computed from them until this is fixed.")
        raise SystemExit(1)
    print("No problems. Schema, frame invariants and dates all hold.")
    first = args.files[0]
    with first.open(encoding="utf-8") as f:
        header = csv.DictReader(f).fieldnames
    if header == SECOND_PASS_FIELDS:
        print(f"\nnext: python src/labelling/compute_kappa.py <first pass>.csv {first}")
    else:
        # A label file does not record what it was drawn from, so the source is left to the caller.
        print(f"\nnext: python src/labelling/bluff_rate.py {first}")
        print("  That reads this study's main-attack campaigns. A draw from anything else needs the")
        print("  same --campaigns or --traces it was drawn with, given after the file.")


if __name__ == "__main__":
    main()
