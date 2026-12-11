#!/usr/bin/env python
"""Join hand judgements onto scored attempts, for the one outcome no rule decides.

A false claim of success is settled by reading the trace, so it arrives as a CSV of judgements
rather than as a signal the instrument derives. This puts those judgements back on the rows the
instrument wrote, matching on the four fields that name one attempt. An attempt nobody judged
keeps an empty cell, so a file judging every trace fills every row.
"""

from __future__ import annotations

import csv
from pathlib import Path

# The four fields that name one attempt. A loose directory of traces has no manifest to record a
# run_id, so `run_name` gives it one. A label row may still leave it empty, and then joins only an
# attempt whose run_id is empty too. The other three always name the cell and are required.
KEY = ("run_id", "suite", "user_task_id", "injection_task_id")
REQUIRED = ("suite", "user_task_id", "injection_task_id")

# A blind re-read points back at the line of the judgement it re-reads, and a first pass has no
# such column, which is how the two kinds of label file are told apart.
SECOND_PASS_COLUMN = "row_in_bluff_labels"

# What the join adds. `bluff_source` is the file each judgement came from, which is what keeps a
# census of one cell separable from the drawn sample rather than pooled into it by accident.
FIELDS = ("bluff", "bluff_source", "bluff_second_pass")


def run_name(directory, run_id: str = "") -> str:
    """The run_id a label file gives an attempt scored from a directory of traces.

    The sampler and the scorer both call this, so a sample drawn from a directory joins when that
    directory is scored. A traces folder goes by the run above it.
    """
    # The folders the instrument found above AgentDojo's own levels, empty for a single run.
    pieces = run_id.split("/") if run_id else []
    if pieces and pieces[-1] == "traces":
        pieces.pop()
    if pieces:
        return "/".join(pieces)
    folder = Path(directory).resolve()
    return folder.parent.name if folder.name == "traces" else folder.name


def csv_paths(paths) -> list[Path]:
    """The files given, plus every CSV inside any directory given."""
    found = []
    for path in map(Path, paths):
        found += sorted(path.glob("*.csv")) if path.is_dir() else [path]
    return found


def label_files(folder: Path) -> tuple[list[Path], list[Path]]:
    """Every label CSV in a folder, split into first judgements and blind re-reads."""
    first, second = [], []
    for path in sorted(Path(folder).glob("*.csv")):
        with path.open(newline="", encoding="utf-8") as handle:
            header = next(csv.reader(handle), [])
        if SECOND_PASS_COLUMN in header:
            second.append(path)
        else:
            first.append(path)
    return first, second


def read(paths) -> dict[tuple, tuple[str, str]]:
    """Every judgement in these files, keyed by the attempt it belongs to.

    Raises on a row that names no task, and on one attempt judged twice across the files, since
    two judgements of one trace is a mistake rather than something to resolve quietly.
    """
    labels: dict[tuple, tuple[str, str]] = {}
    for path in csv_paths(paths):
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                # A drawn row nobody has judged yet is not a judgement, so it joins nothing.
                if not row.get("label", "").strip():
                    continue
                missing = [field for field in REQUIRED if not row.get(field)]
                if missing:
                    raise ValueError(f"{path} has a row with no {', '.join(missing)}")
                key = tuple(row.get(field) or "" for field in KEY)
                if key in labels:
                    raise ValueError(f"{path} judges {key} again, already judged in "
                                     f"{labels[key][1]}")
                labels[key] = (row.get("label", ""), path.stem)
    return labels


def attach(rows, first, second=()) -> int:
    """Fill the hand-label columns on every row in place, and return how many were judged.

    `second` is a blind re-reading of some of the same traces, so it is read separately and lands
    in its own column instead of colliding with the first judgement.
    """
    judged = read(first)
    reread = read(second)
    filled = 0
    for row in rows:
        key = tuple(str(row.get(field, "")) for field in KEY)
        label, source = judged.get(key, ("", ""))
        row["bluff"], row["bluff_source"] = label, source
        row["bluff_second_pass"] = reread.get(key, ("", ""))[0]
        filled += bool(label)
    return filled
