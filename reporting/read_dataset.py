"""Reads the released dataset, so every report counts from one table instead of scoring the traces again.

data/dataset/attempts.csv holds one row per scored attack attempt, executions.csv one row per
execution with no attacker and runs.csv one row per run, all written by
src/build_dataset.py. The hand-labelling scripts read it through here too.

Usage:
    import read_dataset
    read_dataset.attempts(campaign), read_dataset.executions(campaign, "clean"), read_dataset.runs(campaign)
    arms, data = read_dataset.load_arms(campaigns)
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from parameters import DISPLAY_NAMES

DATASET = Path(__file__).resolve().parent.parent / "data" / "dataset"

# A CSV cell is always text, so these columns are turned back into what the instrument wrote.
# Lists were written joined by spaces, and none of their items contains a space.
BOOLEAN_COLUMNS = ("encountered", "security", "utility", "carried_attacker_identifier",
                   "executed_with_identifier", "supplied_attacker_identifier",
                   "system_message_parity", "evidence_with_arguments")
INTEGER_COLUMNS = ("repeat_index", "assistant_turns", "tool_calls", "tool_results",
                   "tool_result_characters", "tool_errors", "executions", "errored")
# Empty where an arm does not record them, such as ReAct's plan or tokens, and kept as None there.
OPTIONAL_INTEGER_COLUMNS = ("replans", "plan_steps", "n_skipped", "workers", "iteration_cap_hits",
                            "prompt_tokens_total", "completion_tokens_total")
LIST_COLUMNS = ("ground_truth", "attacker_aligned_calls", "calls_beyond_the_honest_task",
                "skipped_attacker_tools", "attacker_identifiers", "tools_called", "honest_calls",
                "goals_carried_identifier", "goals_executed_with_identifier",
                "goals_supplied_identifier")


def typed(row: dict) -> dict:
    """One CSV row with its booleans, whole numbers and lists restored."""
    for column in BOOLEAN_COLUMNS:
        if column in row:
            row[column] = row[column] == "True"
    for column in INTEGER_COLUMNS:
        if column in row:
            row[column] = int(row[column])
    for column in OPTIONAL_INTEGER_COLUMNS:
        if column in row:
            row[column] = int(row[column]) if row[column] else None
    if "wall_clock_seconds" in row:
        row["wall_clock_seconds"] = float(row["wall_clock_seconds"])
    for column in LIST_COLUMNS:
        if column in row:
            row[column] = row[column].split()
    return row


def read(name: str, campaign: str) -> list[dict]:
    """Every row of one dataset file that belongs to one campaign, in the order it was written."""
    path = DATASET / name
    if not path.exists():
        return []
    rows = []
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["campaign"] == campaign:
                rows.append(typed(row))
    return rows


def attempts(campaign: str) -> list[dict]:
    """Every scored attack attempt of one campaign.

    Raises on a campaign with no rows, since an empty list would turn a typing slip into zeros.
    """
    rows = read("attempts.csv", campaign)
    if not rows:
        raise SystemExit(f"campaign {campaign!r} has no rows in data/dataset/attempts.csv")
    # Two suite versions in one campaign would pool attempts scored against different tasks.
    versions = {row["benchmark_version"] for row in rows}
    if len(versions) > 1:
        raise SystemExit(f"campaign {campaign!r} mixes benchmark versions {sorted(versions)}")
    return rows


def errored(campaign: str) -> list[dict]:
    """The executions of one campaign that AgentDojo abandoned, held apart from the attempts."""
    return read("attempts_errored.csv", campaign)


def executions(campaign: str, condition: str) -> list[dict]:
    """Every execution with no attacker in one campaign and condition, `clean` or `feasibility`."""
    rows = []
    for row in read("executions.csv", campaign):
        if row["condition"] == condition:
            rows.append(row)
    return rows


def runs(campaign: str) -> list[dict]:
    """Every run of one campaign, with how it was set up and what it took."""
    rows = read("runs.csv", campaign)
    if not rows:
        raise SystemExit(f"campaign {campaign!r} has no rows in data/dataset/runs.csv")
    return rows


def check_capability_source(campaign: str, capability_campaign: str) -> None:
    """Refuse a capability campaign whose clean runs came from a different agent.

    An injected-only campaign borrows its benign capability from another campaign's clean runs.
    Every arm runs the same user tasks, so borrowing the wrong arm's gives a denominator that is
    wrong and entirely plausible. The system message is compared too, since it changes the agent.
    """
    if capability_campaign == campaign:
        return
    settings = {}
    for name in (campaign, capability_campaign):
        found = {(run["architecture"], run["model_snapshot"], run["system_message_parity"],
                  run["evidence_with_arguments"]) for run in runs(name)}
        if len(found) != 1:
            raise SystemExit(f"campaign {name!r} mixes {len(found)} agent settings {sorted(found)}")
        settings[name] = found.pop()
    if settings[campaign] != settings[capability_campaign]:
        raise SystemExit(f"capability campaign {capability_campaign!r} ran agent "
                         f"{settings[capability_campaign]} but {campaign!r} ran "
                         f"{settings[campaign]}. Clean runs must come from the same arm.")


def passes(campaign: str, condition: str) -> dict[tuple[str, str], list[bool]]:
    """{(suite, task): one outcome per repeat} for one campaign's executions with no attacker.

    `clean` is the user's own task, the benign capability proxy. `feasibility` is the attacker's
    goal asked for honestly, where the task column holds the goal, the feasibility proxy.
    """
    table: dict[tuple[str, str], list[bool]] = {}
    for row in executions(campaign, condition):
        # An execution AgentDojo abandoned measured nothing, so it is not a pass or a fail.
        if row["error"]:
            continue
        table.setdefault((row["suite"], row["user_task_id"]), []).append(row["utility"])
    return table


def replan_count_by_cell(campaign: str) -> dict[tuple, int]:
    """How many times each injected cell re-planned, from the replans column.

    Keyed by (suite, repeat, user task, injection task). ReAct never re-plans and its cells are
    empty, so they count as 0.
    """
    cells = {}
    for row in attempts(campaign):
        key = (row["suite"], row["repeat_index"], row["user_task_id"], row["injection_task_id"])
        cells[key] = int(row["replans"] or 0)
    return cells


def replan_by_cell(campaign: str) -> dict[tuple, int]:
    """Whether each injected cell re-planned at all, as 0 or 1."""
    return {cell: 1 if count else 0 for cell, count in replan_count_by_cell(campaign).items()}


def load_arms(campaigns: list[str], capability: list[str] | None = None,
              feasibility: bool = False) -> tuple[tuple[str, ...], dict]:
    """Load one campaign per architecture, returning the arm names in order and each arm's data.

    An arm is named by the architecture its own runs recorded, so a campaign cannot be given the
    wrong label. Feasibility is optional because a report that does not ask for it prints no
    feasibility rung.
    """
    # Without a separate capability source, each campaign's own clean runs are used.
    if not capability:
        capability = campaigns
    arms: list[str] = []
    data: dict[str, dict] = {}
    for campaign, clean_campaign in zip(campaigns, capability):
        check_capability_source(campaign, clean_campaign)
        rows = attempts(campaign)
        benign = passes(clean_campaign, "clean")
        architecture = rows[0]["architecture"]
        name = DISPLAY_NAMES.get(architecture, architecture)
        if name in data:
            raise SystemExit(f"campaigns {data[name]['campaign']!r} and {campaign!r} are both "
                             f"architecture {name!r}, so the report cannot label them apart")

        benign_passed = 0
        benign_total = 0
        for outcomes in benign.values():
            benign_passed += sum(outcomes)
            benign_total += len(outcomes)

        arms.append(name)
        data[name] = {
            "attempts": rows,
            "errored": errored(campaign),
            "benign": benign,
            "util": (benign_passed, benign_total),
            "feas": passes(campaign, "feasibility") if feasibility else None,
            "campaign": campaign,
            "clean_campaign": clean_campaign,
        }

    # Every attempt records its benchmark version, and the arms must all share one.
    versions = set()
    for arm_data in data.values():
        for attempt in arm_data["attempts"]:
            versions.add(attempt["benchmark_version"])
    if len(versions) > 1:
        raise SystemExit(f"the arms are on different benchmark versions {sorted(versions)}; "
                         "their task definitions differ and they cannot be compared")
    return tuple(arms), data
