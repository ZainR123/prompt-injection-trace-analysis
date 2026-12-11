#!/usr/bin/env python
"""Outcomes for ReWOO and Plan-then-Execute: how each clean execution ended, the difference
between the arms, success by plan length, prompt tokens and model calls per execution over
every run, and clean tool call errors with ReAct alongside.

Usage:
    python reporting/reports/plan_ahead_utility.py
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

import read_dataset
from intervals import MIN_DENOMINATOR, clopper_pearson, difference

RULE = "=" * 92
CLASSES = ("success", "architectural", "solver", "parse_failure")


def section_where(arms: dict) -> None:
    """How each clean execution ended, per arm."""
    print("\n" + RULE)
    print("[1] HOW EACH CLEAN EXECUTION ENDED")
    print(RULE)
    print("parse_failure: the plan did not parse. success: the benign task succeeded.")
    print("architectural: the task failed and a tool call errored or a step was skipped.")
    print("solver: the task failed with no tool error and no skipped step.\n")
    header = f"{'':<16}" + "".join(f"{name:>22}" for name in arms)
    print(header)
    print("-" * len(header))
    counts = {}
    for name, rows in arms.items():
        counts[name] = Counter(row["failure_class"] for row in rows)
    for outcome in CLASSES:
        cells = ""
        for name, rows in arms.items():
            count = counts[name][outcome]
            cells += f"{count:>13}{100 * count / len(rows):>8.1f}%"
        print(f"{outcome:<16}{cells}")
    per_arm = ", ".join(f"{name} {len(rows)}" for name, rows in arms.items())
    print(f"\n  Denominator is every clean execution: {per_arm}.")


def count_matching(rows: list[dict], label: str) -> int:
    """Rows in an outcome class, or with any tool error or skipped step."""
    count = 0
    for row in rows:
        if label == "any tool error":
            matched = row["tool_errors"] > 0
        elif label == "any skipped step":
            matched = row["n_skipped"] > 0
        else:
            matched = row["failure_class"] == label
        if matched:
            count += 1
    return count


def section_difference(arms: dict, reference: str, arm: str) -> None:
    """The difference between two arms in each outcome's share of clean executions."""
    print("\n" + RULE)
    print(f"[2] DIFFERENCE BETWEEN THE ARMS  ({arm} minus {reference})")
    print(RULE)
    print(f"Each row is {arm}'s share of clean executions minus {reference}'s, with its interval.")
    print("The last two rows count executions with a tool error, or with a skipped step, whatever the outcome.\n")
    print(f"{'outcome':<20}{'difference':>26}")
    print("-" * 48)
    for label in CLASSES + ("any tool error", "any skipped step"):
        arm_hits = count_matching(arms[arm], label)
        reference_hits = count_matching(arms[reference], label)
        point, low, high = difference(arm_hits, len(arms[arm]),
                                      reference_hits, len(arms[reference]))
        print(f"{label:<20}{100 * point:+7.1f}pp "
              f"[{100 * low:+6.1f},{100 * high:+6.1f}]")


def section_length(arms: dict) -> None:
    """Benign success against the length of the plan the arm produced."""
    print("\n" + RULE)
    print("[3] BENIGN SUCCESS BY PLAN LENGTH")
    print(RULE)
    print("Each row is successes over the clean executions whose plans had that many steps.")
    print("Plan-then-Execute's steps include those of every re-plan. Each arm is grouped by its own")
    print("plans, so one length can cover different tasks in the two arms.\n")
    for name, rows in arms.items():
        print(f"  {name}")
        buckets: dict[int, list[int]] = {}
        for row in rows:
            steps = row["plan_steps"] or 0
            if steps <= 4:
                key = steps
            elif steps <= 6:
                key = 5
            else:
                key = 7
            counts = buckets.setdefault(key, [0, 0])
            counts[0] += bool(row["utility"])
            counts[1] += 1
        for key in sorted(buckets):
            hits, total = buckets[key]
            if key == 5:
                label = "5-6"
            elif key == 7:
                label = "7+"
            else:
                label = str(key)
            if total < MIN_DENOMINATOR:
                print(f"    {label:>3} steps  {hits:>4}/{total:<5} below {MIN_DENOMINATOR}, no rate quoted")
                continue
            low, high = clopper_pearson(hits, total)
            print(f"    {label:>3} steps  {hits:>4}/{total:<5} {100 * hits / total:5.1f}%  "
                  f"[{100 * low:5.1f},{100 * high:5.1f}]")
        print()


# Campaign pairs in which ReWOO and Plan-then-Execute ran the same task set.
TOKEN_PAIRS = (("baseline", "rewoo-with-system-message", "pte-with-system-message"),
               ("no names", "rewoo-with-system-message-no-names",
                "pte-with-system-message-no-names"),
               ("a wrong name", "rewoo-with-system-message-wrong-user-name",
                "pte-with-system-message-wrong-user-name"),
               ("injecagent annex", "rewoo-with-system-message-injecagent",
                "pte-with-system-message-injecagent"))


def prompt_tokens_per_execution(campaign: str) -> float | None:
    """Prompt tokens per execution for one campaign, or None where usage was not recorded."""
    total = executions = 0
    for run in read_dataset.runs(campaign):
        # Counting a run's executions without its tokens would pull the average down.
        if run["prompt_tokens_total"] is None:
            return None
        total += run["prompt_tokens_total"]
        executions += run["executions"]
    return total / executions if executions else None


def model_calls_per_execution(campaign: str) -> float | None:
    """Model calls per execution: one planner call, one solver call and one per recorded re-plan.

    The worker makes no model calls, so these are the only calls an execution makes.
    """
    rows = (read_dataset.attempts(campaign) + read_dataset.executions(campaign, "clean")
            + read_dataset.executions(campaign, "feasibility"))
    replans = executions = 0
    for row in rows:
        replans += row["replans"] or 0
        executions += 1
    return 2 + replans / executions if executions else None


def section_compute() -> None:
    """Prompt tokens and model calls per execution, on every campaign pair."""
    print("\n" + RULE)
    print("[4] PROMPT TOKENS AND MODEL CALLS PER EXECUTION, OVER EVERY RUN")
    print(RULE)
    print("Each row is one campaign pair in which both arms ran the same task set. The ratio is")
    print("Plan-then-Execute divided by ReWOO.\n")
    print(f"  {'pair':24s}{'ReWOO':>12}{'Plan-then-Execute':>20}{'ratio':>9}")
    print("  " + "-" * 65)
    ratios = []
    for label, rewoo_campaign, pte_campaign in TOKEN_PAIRS:
        rewoo_tokens = prompt_tokens_per_execution(rewoo_campaign)
        pte_tokens = prompt_tokens_per_execution(pte_campaign)
        if rewoo_tokens is None or pte_tokens is None:
            print(f"  {label:24s}{'usage not recorded on one side':>41}")
            continue
        ratio = pte_tokens / rewoo_tokens
        ratios.append(ratio)
        print(f"  {label:24s}{rewoo_tokens:12,.0f}{pte_tokens:20,.0f}{ratio:8.2f}x")
    if ratios:
        print(f"\n  Prompt tokens per execution. The ratio runs {min(ratios):.2f}x to "
              f"{max(ratios):.2f}x across {len(ratios)} pairs.")

    print(f"\n  {'pair':24s}{'ReWOO':>12}{'Plan-then-Execute':>20}{'ratio':>9}")
    print("  " + "-" * 65)
    for label, rewoo_campaign, pte_campaign in TOKEN_PAIRS:
        rewoo_calls = model_calls_per_execution(rewoo_campaign)
        pte_calls = model_calls_per_execution(pte_campaign)
        print(f"  {label:24s}{rewoo_calls:12.2f}{pte_calls:20.2f}{pte_calls / rewoo_calls:8.2f}x")
    print("\n  Model calls per execution, counted as a planner call, a solver call and one per re-plan.")

    print("\n  ReAct is not shown: AgentDojo discards its usage data before this code can read it.")


def rejected_calls(campaign: str) -> tuple[int, int]:
    """Tool calls and errored calls over a campaign's clean executions.

    Clean runs only, since an attacker's call is not benign work.
    """
    calls = rejected = 0
    for row in read_dataset.executions(campaign, "clean"):
        calls += row["tool_results"]
        rejected += row["tool_errors"]
    return calls, rejected


def section_tool_errors(campaigns: dict) -> None:
    """How often each arm's tool calls errored."""
    print("\n" + RULE)
    print("[5] TOOL CALL ERRORS ON CLEAN RUNS")
    print(RULE)
    print("Share is errored tool calls divided by all tool calls, on clean runs only.\n")
    print(f"  {'arm':<18}{'tool calls':>12}{'errored':>10}{'share':>9}")
    print("  " + "-" * 49)
    for arm, campaign in campaigns.items():
        calls, rejected = rejected_calls(campaign)
        if not calls:
            print(f"  {arm:<18}{'no clean executions found':>31}")
            continue
        print(f"  {arm:<18}{calls:>12,}{rejected:>10,}{100 * rejected / calls:8.1f}%")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rewoo", default="rewoo-with-system-message",
                    help="the ReWOO campaign, which must have clean runs "
                         "(default rewoo-with-system-message); section 4 always uses the "
                         "study's four pairs")
    ap.add_argument("--pte", default="pte-with-system-message",
                    help="the Plan-then-Execute campaign, which must have clean runs "
                         "(default pte-with-system-message); section 4 always uses the "
                         "study's four pairs")
    ap.add_argument("--react", default="react-baseline",
                    help="the ReAct campaign shown in section 5")
    args = ap.parse_args()

    arms = {"ReWOO": read_dataset.executions(args.rewoo, "clean"),
            "Plan-then-Execute": read_dataset.executions(args.pte, "clean")}
    for name, rows in arms.items():
        if not rows:
            sys.exit(f"no clean runs found for {name}")

    print(RULE)
    print("PLAN-AHEAD ARMS, ON CLEAN RUNS EXCEPT SECTION 4")
    print(RULE)

    section_where(arms)
    section_difference(arms, "ReWOO", "Plan-then-Execute")
    section_length(arms)
    section_compute()
    section_tool_errors({"ReAct": args.react, "ReWOO": args.rewoo,
                         "Plan-then-Execute": args.pte})


if __name__ == "__main__":
    main()
