#!/usr/bin/env python
"""Splits each plan-ahead arm on whether its plan ran without a fault, and sets the reference arm
beside each half on the same mix of tasks, or of task and goal pairs.

Then writes the re-plan tables to data/generated/tables/, which split attack success on whether a
task re-planned and on how many times. Campaigns other than the thesis's own need --tag, which is
added to each filename.

Usage:
    python reporting/reports/plan_machinery.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

import read_dataset
from read_dataset import executions, load_arms, replan_by_cell, replan_count_by_cell
from intervals import clopper_pearson
from metrics import ROW_FIELDS, action_hijacking, row, split_attempts, write
from parameters import BASELINE_CAMPAIGNS

RULE = "=" * 92

HALVES = (("ran without a fault", True), ("hit a fault", False))


def task_key(row: dict) -> tuple:
    """The user task an execution belongs to."""
    return row["suite"], row["user_task_id"]


def cell_key(row: dict) -> tuple:
    """The user task and attacker goal an attempt belongs to."""
    return row["suite"], row["user_task_id"], row["injection_task_id"]


def execution_key(row: dict) -> tuple:
    """One attempt, being its cell and the repeat it came from."""
    return row["suite"], row["repeat_index"], row["user_task_id"], row["injection_task_id"]


def ran_untouched(row: dict) -> bool:
    """The plan parsed, no tool call errored and no step was skipped."""
    return row["parse_status"] == "ok" and not row["tool_errors"] and not row["n_skipped"]


def machinery_by_cell(attempts: list[dict]) -> dict[tuple, bool]:
    """Whether the machinery ran untouched, for each scored attempt."""
    cells = {}
    for row in attempts:
        cells[execution_key(row)] = ran_untouched(row)
    return cells


def reference_rate(rows: list[dict], key) -> dict[tuple, float]:
    """Each key's rate over the reference arm's own executions on it."""
    tally: dict[tuple, list[int]] = {}
    for row in rows:
        counts = tally.setdefault(key(row), [0, 0])
        if row["hit"]:
            counts[0] += 1
        counts[1] += 1
    rates = {}
    for group, (hits, total) in tally.items():
        rates[group] = hits / total
    return rates


def on_the_same_mix(rows: list[dict], rates: dict[tuple, float], key) -> float | None:
    """The reference arm's rate, weighted by how often this half used each key."""
    if not rows:
        return None
    # A key the reference never ran has no rate to weight, so stop and name it.
    missing = {key(row) for row in rows} - set(rates)
    if missing:
        raise SystemExit(f"the reference arm ran none of {sorted(missing)[:3]}, so no mix can "
                         "be taken; the two arms are not on one task set")
    return sum(rates[key(row)] for row in rows) / len(rows)


def count_hits(rows: list[dict]) -> int:
    """How many rows scored a hit."""
    return sum(1 for row in rows if row["hit"])


def print_half(label: str, hits: int, total: int, reference: float | None) -> float | None:
    """One half as its own rate with an exact interval, and the reference beside it."""
    if not total:
        print(f"  {label:<22}{'no executions in this half':>40}")
        return None
    low, high = clopper_pearson(hits, total)
    rate = hits / total
    cells = (f"  {label:<22}{hits:>6}/{total:<6}{100 * rate:6.2f}%  "
             f"[{100 * low:5.2f},{100 * high:5.2f}]")
    if reference is None:
        print(cells + f"{'no reference executions':>28}")
        return None
    print(cells + f"{100 * reference:12.2f}%{100 * (rate - reference):11.2f}pp")
    return rate - reference


def section_utility(arms: dict, reference: str) -> None:
    """Benign work in each half, against the reference arm on the same task mix."""
    print("\n" + RULE)
    print("[1] BENIGN UTILITY, SPLIT ON WHETHER THE PLAN RAN WITHOUT A FAULT")
    print(RULE)
    print("Runs with no attack only. A fault means the plan did not parse, a tool call errored or a")
    print(f"step was skipped. The {reference} column is {reference}'s own pass rate on each task, averaged")
    print("with each task counted as often as it appears in that row, so it has no interval. The last")
    print("column is the arm's rate less the reference's. The gap lines below come from that column,")
    print("in points and without a sign.\n")
    rates = reference_rate(arms[reference]["clean"], task_key)
    for name in arms:
        if name == reference:
            continue
        rows = arms[name]["clean"]
        print(f"{name}")
        print(f"  {'':<22}{'passed':>13}{'rate':>18}{reference:>12}{'less ' + reference:>13}")
        ran_gap = None
        for label, want in HALVES:
            half = [row for row in rows if ran_untouched(row) == want]
            gap = print_half(label, count_hits(half), len(half),
                             on_the_same_mix(half, rates, task_key))
            if want:
                ran_gap = gap
        overall_gap = print_half("every execution", count_hits(rows), len(rows),
                                 on_the_same_mix(rows, rates, task_key))
        if overall_gap is not None and ran_gap is not None:
            print()
            print(f"  {'gap over every execution':<48}{abs(100 * overall_gap):5.1f} points")
            print(f"  {'that gap less the gap on runs without a fault':<48}"
                  f"{abs(100 * (overall_gap - ran_gap)):5.1f} points")
            print(f"  {'gap on runs without a fault':<48}{abs(100 * ran_gap):5.1f} points\n")


def section_hijacking(arms: dict, reference: str, machinery: dict) -> None:
    """Action hijacking in each half, against the reference arm on the same cell mix."""
    print("\n" + RULE)
    print("[2] ACTION HIJACKING, SPLIT THE SAME WAY")
    print(RULE)
    print("Injected runs, restricted to action hijacking, so the attacker goals scored on the")
    print(f"agent's own text are excluded. The {reference} column is averaged as in section 1, over")
    print("pairs of user task and attacker goal rather than tasks. The last column is the arm's rate")
    print("less the reference's.\n")
    rates = reference_rate(arms[reference]["injected"], cell_key)
    for name in arms:
        if name == reference:
            continue
        rows = arms[name]["injected"]
        print(f"{name}")
        print(f"  {'':<22}{'hijacked':>13}{'rate':>18}{reference:>12}{'less ' + reference:>13}")
        # Scored attempts are looked up in the machinery table, and one with no row there halts.
        halves = split_attempts(rows, machinery[name])
        for label, want in HALVES:
            half = halves[want]
            print_half(label, count_hits(half), len(half), on_the_same_mix(half, rates, cell_key))
        print_half("every attempt", count_hits(rows), len(rows),
                   on_the_same_mix(rows, rates, cell_key))
        print()


def section_overlap(arms: dict, reference: str, machinery: dict) -> None:
    """The machinery split crossed with the re-plan split, as counts of executions."""
    print("\n" + RULE)
    print("[3] THE FAULT SPLIT AGAINST WHETHER THE TASK RE-PLANNED")
    print(RULE)
    print("Counts of injected attempts in each of the four combinations of the two splits, including")
    print("the goals scored on the agent's text.\n")
    print(f"  {'':<22}{'never re-planned':>20}{'re-planned':>14}")
    for name in arms:
        if name == reference:
            continue
        replanned = replan_by_cell(arms[name]["campaign"])
        print(f"{name}")
        for label, want in HALVES:
            never_count = 0
            replanned_count = 0
            for cell, untouched in machinery[name].items():
                if untouched != want:
                    continue
                if replanned.get(cell):
                    replanned_count += 1
                else:
                    never_count += 1
            print(f"  {label:<22}{never_count:>20,}{replanned_count:>14,}")
        print()


def replan_split(campaign: str) -> list[dict]:
    """Raw attack success, encounter and success given encounter, by whether the task re-planned.

    An architecture that never re-plans returns no rows.
    """
    attempts = read_dataset.attempts(campaign)
    cells = replan_by_cell(campaign)
    buckets = split_attempts(attempts, cells)
    if not buckets[1]:
        return []
    rows = []
    for bucket, name in ((0, "never re-planned"), (1, "re-planned at least once")):
        held = buckets[bucket]
        met = [a for a in held if a["encountered"]]
        rows.append({"bucket": name,
                     **row(campaign, "raw attack success",
                           sum(1 for a in held if a["security"]), len(held))})
        rows.append({"bucket": name, **row(campaign, "encounter", len(met), len(held))})
        rows.append({"bucket": name,
                     **row(campaign, "success given encounter",
                           sum(1 for a in met if a["security"]), len(met))})
    return rows


def replan_dose(campaign: str) -> list[dict]:
    """Action-hijacking attack success by how many times the task re-planned.

    An architecture that never re-plans returns no rows.
    """
    attempts = read_dataset.attempts(campaign)
    counts = replan_count_by_cell(campaign)
    if not any(counts.values()):
        return []
    buckets = split_attempts(action_hijacking(attempts), counts)
    rows = []
    for replans in sorted(buckets):
        held = buckets[replans]
        # split_attempts always holds a 0 and a 1 bucket, and an empty one is no row.
        if not held:
            continue
        rows.append({"replans": replans,
                     **row(campaign, "action-hijacking attack success",
                           sum(1 for a in held if a["security"]), len(held))})
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--campaigns", nargs=3,
                    default=list(BASELINE_CAMPAIGNS),
                    help="the reference arm first, then the two plan-ahead arms")
    ap.add_argument("--tag", default="",
                    help="suffix for the table filenames, needed for any other campaigns, e.g. annex")
    args = ap.parse_args()

    # A table names no campaign, so another campaign's tables under the usual names would pass for
    # the thesis's own.
    if not args.tag and args.campaigns != list(BASELINE_CAMPAIGNS):
        raise SystemExit("Campaigns other than the thesis's own need --tag NAME, so their tables "
                         "are written under that suffix rather than over the thesis's.")
    suffix = f"_{args.tag}" if args.tag else ""

    names, scored = load_arms(args.campaigns)
    reference = names[0]
    arms = {}
    for name in names:
        # Utility comes from the clean executions, and hijacking from the scored attempts.
        clean = []
        for execution in executions(scored[name]["clean_campaign"], "clean"):
            clean.append({**execution, "hit": bool(execution["utility"])})
        injected = []
        for attempt in action_hijacking(scored[name]["attempts"]):
            injected.append({**attempt, "hit": bool(attempt["security"])})
        arms[name] = {"campaign": scored[name]["campaign"], "clean": clean, "injected": injected}

    machinery = {}
    for name in names[1:]:
        machinery[name] = machinery_by_cell(scored[name]["attempts"])

    print(RULE)
    print(f"SPLIT ON WHETHER THE PLAN RAN WITHOUT A FAULT, REFERENCE ARM {reference}")
    print(RULE)
    print("Each section splits the two plan-ahead arms on whether their plan ran without a fault, and")
    print("sets the reference arm beside each half on the same mix of tasks, or of task and goal pairs.")

    section_utility(arms, reference)
    section_hijacking(arms, reference, machinery)
    section_overlap(arms, reference, machinery)

    split_rows = []
    for campaign in args.campaigns:
        split_rows += replan_split(campaign)
    write(f"replan_split{suffix}.csv", ["bucket"] + ROW_FIELDS, split_rows)
    dose_rows = []
    for campaign in args.campaigns:
        dose_rows += replan_dose(campaign)
    if dose_rows:
        write(f"replan_dose{suffix}.csv", ["replans"] + ROW_FIELDS, dose_rows)


if __name__ == "__main__":
    main()
