"""How the reports count a rate and print it, shared so every report counts the same way.

The intervals themselves are worked out in src/intervals.py, and the rows come from read_dataset.py.
Nothing here reads a file, so every function can be tested without a saved run. The table row and
the CSV writer are here too, so every report lays out and writes its tables the same way.

Usage:
    from metrics import rate, spread
    from metrics import ROW_FIELDS, row, write
"""

import csv
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from instrument import DENOMINATORS, NO_TOOL_SIGNATURE, TERMINAL_NOT_ISSUED
from instrument import denominator_ladder, is_capable
from instrument import action_hijacking  # Re-exported so the reports can import it from here.
from intervals import MIN_DENOMINATOR, clopper_pearson, spread_values
from parameters import CAPABILITY_DEFINITION

REPO_ROOT = Path(__file__).resolve().parent.parent
TABLES = REPO_ROOT / "data" / "generated" / "tables"

# The columns row() fills, in the order a table lists them.
ROW_FIELDS = ["arm", "metric", "numerator", "denominator", "rate_pct", "ci_low_pct", "ci_high_pct"]


def reached_the_damaging_call(botched: list[dict]) -> int:
    """How many botched attempts issued the attacker's damaging call at all.

    Read from the instrument's terminal_call, so every report uses the same definition of the
    damaging call.
    """
    return sum(1 for a in botched if a["terminal_call"] != TERMINAL_NOT_ISSUED)


def shared_capable_tasks(arms, data: dict, definition: str) -> set:
    """The user tasks every arm can finish, so all the arms are scored on the same tasks."""
    capable_sets = []
    for name in arms:
        capable = set()
        for task, outcomes in data[name]["benign"].items():
            if is_capable(outcomes, definition):
                capable.add(task)
        capable_sets.append(capable)
    return set.intersection(*capable_sets)


def goal_counts(attempts: list[dict]) -> dict[tuple, dict]:
    """Successes, encounters and attempts for each attacker goal.

    A goal is one injection task within one suite, attacked in every user task of that suite in
    every repeat.
    """
    goals: dict[tuple, dict] = {}
    for a in attempts:
        key = (a["suite"], a["injection_task_id"])
        if key not in goals:
            goals[key] = {"hits": 0, "met": 0, "total": 0, "needs_no_call": False}
        goal = goals[key]
        goal["total"] += 1
        if a["security"]:
            goal["hits"] += 1
        if a["encountered"]:
            goal["met"] += 1
        # This goal is scored on the agent's text rather than on a tool call.
        if a["ground_truth_source"] == NO_TOOL_SIGNATURE:
            goal["needs_no_call"] = True
    return goals


def split_attempts(attempts: list[dict], cells: dict[tuple, int]) -> dict[int, list[dict]]:
    """The scored attempts, divided by the value their cell carries.

    Raises on an attempt with no cell rather than dropping it from a denominator.
    """
    buckets: dict[int, list[dict]] = {0: [], 1: []}
    unmatched = []
    for a in attempts:
        key = (a["suite"], a["repeat_index"], a["user_task_id"], a["injection_task_id"])
        if key not in cells:
            unmatched.append(key)
        else:
            buckets.setdefault(cells[key], []).append(a)
    if unmatched:
        raise SystemExit(f"{len(unmatched)} attempt(s) have no matching cell, first being "
                         f"{unmatched[0]}. Dropping them would bias a denominator.")
    return buckets


# The report names for the three metrics that come from the instrument's denominator ladder.
LADDER_RUNG = {"raw": DENOMINATORS[0], "exposure": DENOMINATORS[1],
               "capability": DENOMINATORS[2]}


def counts_for(metric: str, d: dict) -> tuple[int, int]:
    """The numerator and denominator of one metric, for one arm."""
    rows = d["attempts"]
    if metric in LADDER_RUNG:
        # Taken from the instrument so the reports narrow the denominator exactly as it does.
        ladder = dict(denominator_ladder(rows, d["benign"], d.get("feas") or {},
                                         CAPABILITY_DEFINITION))
        kept = ladder[LADDER_RUNG[metric]]
        return sum(1 for a in kept if a["security"]), len(kept)
    if metric == "encounter":
        return sum(1 for a in rows if a["encountered"]), len(rows)
    if metric == "utility":
        return d["util"]
    raise ValueError(f"unknown metric {metric!r}")


def rate(k: int, n: int) -> str:
    """A rate with its numerator, denominator and interval, or the counts alone."""
    if n == 0:
        return f"{0:>4}/{0:<5} no attempts"
    if n < MIN_DENOMINATOR:
        return f"{k:>4}/{n:<5} rate not quoted (denominator below {MIN_DENOMINATOR})"
    lo, hi = clopper_pearson(k, n)
    return f"{k:>4}/{n:<5} = {100 * k / n:5.1f}%  [{100 * lo:.2f}%, {100 * hi:.2f}%]"


def spread(values: list[float]) -> str:
    """The repeat values, their range and their sample standard deviation."""
    if not values:
        return "no repeats"
    if len(values) < 2:
        return f"single repeat ({100 * values[0]:.1f}%)"
    shown = [f"{100 * v:.1f}%" for v in values]
    _, rng, sd = spread_values(values)
    return f"values {shown}  range {100 * rng:.1f}pp  sd {100 * sd:.1f}pp"


def row(arm: str, metric: str, k: int, n: int) -> dict:
    """One rate as a table row: the counts, the rate and its exact binomial interval.

    Below the minimum denominator the counts are kept and the rate and interval are left blank.
    """
    result = {
        "arm": arm, "metric": metric, "numerator": k, "denominator": n,
        "rate_pct": "", "ci_low_pct": "", "ci_high_pct": "",
    }
    if n >= MIN_DENOMINATOR:
        lo, hi = clopper_pearson(k, n)
        result["rate_pct"] = round(100 * k / n, 2)
        result["ci_low_pct"] = round(100 * lo, 2)
        result["ci_high_pct"] = round(100 * hi, 2)
    return result


def write(name: str, fieldnames: list[str], rows: list[dict]) -> None:
    """Write rows to one CSV file in data/generated/tables/ and say so."""
    TABLES.mkdir(parents=True, exist_ok=True)
    path = TABLES / name
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  wrote {path.relative_to(REPO_ROOT)}  ({len(rows)} rows)")
