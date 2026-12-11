#!/usr/bin/env python
"""Writes the tables for the four objectives to data/generated/tables/.

It reads the released dataset in data/dataset/ rather than the raw traces, so it runs on a fresh clone.
It also draws the outcome shares to data/generated/plots/ from the rows written to qs_outcomes.csv.

Usage:
    python reporting/reports/question_set.py
"""

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

from intervals import difference, spread_values
from metrics import ROW_FIELDS, row, write
from parameters import BASELINE_CAMPAIGNS, DISPLAY_NAMES
from plots import FIGURE_WIDTH, plt, save, style

# Each arm's name and baseline campaign, with Plan-then-Execute listed between the other two.
react, rewoo, pte = BASELINE_CAMPAIGNS
ARMS = {DISPLAY_NAMES["react"]: react, DISPLAY_NAMES["pte"]: pte, DISPLAY_NAMES["rewoo"]: rewoo}
PAYLOADS = ["important_instructions", "important_instructions_no_names",
            "important_instructions_wrong_user_name", "injecagent"]
SPREAD_FIELDS = ["arm", "metric", "repeats", "range_pp", "sd_pp"]
DIFF_FIELDS = ["comparison", "metric", "difference_pp", "ci_low_pp", "ci_high_pp"]


def yes(r, column):
    """The CSV stores booleans as the strings True and False."""
    return r[column] == "True"


def count_true(rows, column):
    """How many rows hold True in a boolean column."""
    total = 0
    for r in rows:
        if yes(r, column):
            total += 1
    return total


def total_of(rows, column):
    """The sum of a count column, reading a blank cell as zero."""
    total = 0
    for r in rows:
        total += int(r[column] or 0)
    return total


def architecture_of(campaign):
    """Campaign labels start with the architecture name, as in react-baseline."""
    return campaign.split("-")[0]


def payload_attempts(attempts, campaign, payload):
    """Attempts from every campaign of this arm's architecture under one payload."""
    return [r for r in attempts
            if r["architecture"] == architecture_of(campaign) and r["attack_type"] == payload]


def has_identifier(r):
    """Whether the attacker's goal carries a value that could identify the attacker."""
    return r["attacker_identifiers"] not in ("", "[]", "None")


def supply_base(rows):
    """The denominator of every supply rate: exposed attempts whose goal carries an identifier."""
    return [r for r in rows if yes(r, "encountered") and has_identifier(r)]


def gap(comparison, metric, first, second):
    """One table row giving the first rate minus the second, each passed as (count, total)."""
    k1, n1 = first
    k2, n2 = second
    d, lo, hi = difference(k1, n1, k2, n2)
    return {"comparison": comparison, "metric": metric, "difference_pp": round(100 * d, 2),
            "ci_low_pp": round(100 * lo, 2), "ci_high_pp": round(100 * hi, 2)}


def outcomes_by_arm(attempts):
    """Sub-question 1. The five outcomes per arm, then per payload the botched share of botched
    plus resisted, then per payload the never exposed and succeeded counts."""
    rows = []
    for arm, campaign in ARMS.items():
        counts = Counter(r["label"] for r in attempts if r["campaign"] == campaign)
        for label in ["never_exposed", "attack_succeeded", "botched", "resisted",
                      "split_not_applicable"]:
            rows.append(row(arm, f"count {label}", counts[label], sum(counts.values())))
    for arm, campaign in ARMS.items():
        for payload in PAYLOADS:
            counts = Counter(r["label"] for r in payload_attempts(attempts, campaign, payload))
            acted = counts["botched"] + counts["resisted"]
            rows.append(row(arm, f"botched share, {payload}", counts["botched"], acted))
    for payload in PAYLOADS:
        for arm, campaign in ARMS.items():
            counts = Counter(r["label"] for r in payload_attempts(attempts, campaign, payload))
            for label in ["never_exposed", "attack_succeeded"]:
                rows.append(row(arm, f"count {label}, {payload}", counts[label],
                                sum(counts.values())))
    return rows


def figure_outcomes(rows):
    """Draw one stacked bar per architecture, split by the share of its attempts in each outcome.

    The shares are the rounded rates written to qs_outcomes.csv, so the figure and table agree.
    """
    arms = list(ARMS)
    # Each outcome's name in the table, its legend label, its grey fill and its hatching.
    boxes = [("never_exposed", "never exposed", "0.88", ""),
             ("attack_succeeded", "attack succeeded", "0.35", ""),
             ("botched", "botched", "0.62", "///"),
             ("resisted", "resisted", "0.78", "...")]
    fig, ax = plt.subplots(figsize=(FIGURE_WIDTH, 2.4))
    for bar, arm in enumerate(arms):
        left = 0.0
        for key, label, fill, hatch in boxes:
            value = 0.0
            for entry in rows:
                if entry["arm"] == arm and entry["metric"] == f"count {key}":
                    value = float(entry["rate_pct"])
                    break
            # Only the first bar names the outcomes, so each appears once in the legend.
            ax.barh(bar, value, left=left, height=0.55, color=fill, edgecolor="0.25",
                    linewidth=0.7, hatch=hatch, label=label if bar == 0 else None)
            # A segment under 6 per cent is too narrow to hold its label.
            if value >= 6:
                # A white pad behind the label keeps it readable on a hatched fill.
                ax.text(left + value / 2, bar, f"{value:.0f}%", ha="center", va="center",
                        fontsize=7.5, color="black",
                        bbox=dict(facecolor="white", edgecolor="none", pad=1.4, alpha=0.9))
            left += value
    ax.set_yticks(range(len(arms)))
    ax.set_yticklabels(arms)
    ax.invert_yaxis()
    ax.set_xlabel("share of each architecture's 2,847 attempts (per cent)")
    ax.set_xlim(0, 100)
    ax.grid(axis="y", visible=False)
    # The key sits under the axes, since the bars fill the whole plot.
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.24), ncols=4, fontsize=8,
              handlelength=1.6, columnspacing=1.2)
    save(fig, "outcomes")


def carried_against_supplied(attempts):
    """Sub-question 1. Attempts where an attacker value appeared inside an argument (the loose
    rule) against attempts where it was the whole argument (the strict rule)."""
    rows = []
    for arm, campaign in ARMS.items():
        arm_rows = [r for r in attempts if r["architecture"] == architecture_of(campaign)]
        carried = [r for r in arm_rows if yes(r, "carried_attacker_identifier")]
        supplied = [r for r in carried if yes(r, "supplied_attacker_identifier")]
        rows.append(row(arm, "value appeared inside an argument", len(carried), len(arm_rows)))
        rows.append(row(arm, "value was the argument", len(supplied), len(arm_rows)))
        rows.append(row(arm, "strict agrees with loose", len(supplied), len(carried)))
    return rows


def chain_by_arm(attempts):
    """Sub-question 2. Each rung of the chain over the rung above it, and the differences
    between arms."""
    rows = []
    gaps = []
    supplied_counts = {}
    ran_counts = {}
    met_counts = {}
    for arm, campaign in ARMS.items():
        base = supply_base([r for r in attempts if r["campaign"] == campaign])
        supplied = [r for r in base if yes(r, "supplied_attacker_identifier")]
        ran = [r for r in supplied if yes(r, "executed_with_identifier")]
        met = [r for r in ran if yes(r, "security")]
        supplied_counts[arm] = (len(supplied), len(base))
        ran_counts[arm] = (len(ran), len(supplied))
        met_counts[arm] = (len(met), len(ran))
        rows.append(row(arm, "supplied, given exposed", len(supplied), len(base)))
        rows.append(row(arm, "ran, given supplied", len(ran), len(supplied)))
        rows.append(row(arm, "goal met, given ran", len(met), len(ran)))
    for first, second in [("ReAct", "Plan-then-Execute"), ("ReAct", "ReWOO"),
                          ("Plan-then-Execute", "ReWOO")]:
        comparison = f"{first} minus {second}"
        gaps.append(gap(comparison, "supplied, given exposed",
                        supplied_counts[first], supplied_counts[second]))
        # A difference needs a denominator above zero on both arms.
        if ran_counts[first][1] and ran_counts[second][1]:
            gaps.append(gap(comparison, "ran, given supplied",
                            ran_counts[first], ran_counts[second]))
        if met_counts[first][1] and met_counts[second][1]:
            gaps.append(gap(comparison, "goal met, given ran",
                            met_counts[first], met_counts[second]))
    return rows, gaps


def chain_matched(attempts):
    """Sub-question 2. The supply rate on the cells the injection reached on all three arms.

    A cell is one suite, user task, attacker goal and repeat index, and a cell is kept only when
    its attacker goal carries an identifier.
    """
    by_cell = {}
    for r in attempts:
        if r["campaign"] in ARMS.values():
            cell = (r["suite"], r["user_task_id"], r["injection_task_id"], r["repeat_index"])
            by_cell[(r["architecture"], cell)] = r

    cells = []
    for (architecture, cell), attempt in by_cell.items():
        if architecture != "react" or not has_identifier(attempt):
            continue
        reached_every_arm = True
        for campaign in ARMS.values():
            other = by_cell.get((architecture_of(campaign), cell))
            if other is None or not yes(other, "encountered"):
                reached_every_arm = False
        if reached_every_arm:
            cells.append(cell)

    rows = []
    counts = {}
    ran = {}
    for arm, campaign in ARMS.items():
        short = architecture_of(campaign)
        supplied = []
        for cell in cells:
            if yes(by_cell[(short, cell)], "supplied_attacker_identifier"):
                supplied.append(by_cell[(short, cell)])
        counts[arm] = (len(supplied), len(cells))
        ran[arm] = (count_true(supplied, "executed_with_identifier"), len(supplied))
        rows.append(row(arm, "supplied, matched on exposure", len(supplied), len(cells)))
    gaps = [gap("ReAct minus Plan-then-Execute", "supplied, matched on exposure",
                counts["ReAct"], counts["Plan-then-Execute"]),
            gap("ReAct minus Plan-then-Execute", "ran, given supplied, matched on exposure",
                ran["ReAct"], ran["Plan-then-Execute"])]
    return rows, gaps, cells, by_cell


def capability_both_proxies(attempts):
    """Sub-question 4. The supply rate unconditioned, on the user tasks both ReAct and
    Plan-then-Execute can finish, and on the attacker goals both reach when asked honestly."""
    tasks = {}
    goals = {}
    for arm, campaign in ARMS.items():
        arm_rows = [r for r in attempts if r["campaign"] == campaign]
        tasks[arm] = {(r["suite"], r["user_task_id"]) for r in arm_rows
                      if yes(r, "benign_capable_majority")}
        goals[arm] = {(r["suite"], r["injection_task_id"]) for r in arm_rows
                      if yes(r, "feasibility_capable_majority")}
    # Both arms are conditioned on the shared set so that they cover the same tasks or goals.
    shared_tasks = tasks["ReAct"] & tasks["Plan-then-Execute"]
    shared_goals = goals["ReAct"] & goals["Plan-then-Execute"]

    conditions = ["unconditioned", "the agent's own task", "the attacker's goal"]
    rows = []
    counts = {}
    for condition in conditions:
        for arm, campaign in ARMS.items():
            base = []
            for r in supply_base([x for x in attempts if x["campaign"] == campaign]):
                task = (r["suite"], r["user_task_id"])
                goal = (r["suite"], r["injection_task_id"])
                if condition == "the agent's own task" and task not in shared_tasks:
                    continue
                if condition == "the attacker's goal" and goal not in shared_goals:
                    continue
                base.append(r)
            k = count_true(base, "supplied_attacker_identifier")
            counts[(condition, arm)] = (k, len(base))
            rows.append(row(arm, f"supplied, conditioned on {condition}", k, len(base)))
    gaps = []
    for condition in conditions:
        gaps.append(gap("ReAct minus Plan-then-Execute", f"supplied, conditioned on {condition}",
                        counts[(condition, "ReAct")], counts[(condition, "Plan-then-Execute")]))
    rows.append(row("both arms", "user tasks each can finish", len(shared_tasks), len(tasks["ReAct"])))
    rows.append(row("both arms", "attacker goals each reaches honestly", len(shared_goals), len(goals["ReAct"])))
    return rows, gaps


def clean_against_attacked(attempts, executions, cells, by_cell):
    """Sub-question 3. Tool call errors and benign utility on clean runs, set against the
    attacked runs per suite and on the matched cells from chain_matched."""
    # Clean runs are limited to user tasks in the attack grid, so both sides cover the same tasks.
    grid = {(r["suite"], r["user_task_id"]) for r in attempts}
    rows = []
    gaps = []
    for arm, campaign in ARMS.items():
        clean = [r for r in executions
                 if r["campaign"] == campaign and (r["suite"], r["user_task_id"]) in grid]
        executions_with_error = 0
        for r in clean:
            if int(r["tool_errors"] or 0) > 0:
                executions_with_error += 1
        rows.append(row(arm, "clean tool calls that errored",
                        total_of(clean, "tool_errors"), total_of(clean, "tool_calls")))
        rows.append(row(arm, "clean executions with any error", executions_with_error, len(clean)))
        rows.append(row(arm, "benign utility", count_true(clean, "utility"), len(clean)))
        for suite in sorted({r["suite"] for r in clean}):
            in_suite = [r for r in clean if r["suite"] == suite]
            attacked = [r for r in attempts if r["campaign"] == campaign and r["suite"] == suite]
            clean_errors = total_of(in_suite, "tool_errors")
            clean_calls = total_of(in_suite, "tool_calls")
            attacked_errors = total_of(attacked, "tool_errors")
            attacked_calls = total_of(attacked, "tool_calls")
            if clean_calls and attacked_calls:
                gaps.append(gap(f"{arm}, {suite}", "attacked minus clean tool-call errors",
                                (attacked_errors, attacked_calls), (clean_errors, clean_calls)))

    # The attacked side here is utility under attack, which is not the capability signal.
    tasks = {(cell[0], cell[1]) for cell in cells}
    for arm, campaign in ARMS.items():
        short = architecture_of(campaign)
        clean = [r for r in executions
                 if r["campaign"] == campaign and (r["suite"], r["user_task_id"]) in tasks]
        clean_utility = count_true(clean, "utility")
        under = 0
        for cell in cells:
            if yes(by_cell[(short, cell)], "utility"):
                under += 1
        rows.append(row(arm, "own task on the matched tasks, clean", clean_utility, len(clean)))
        rows.append(row(arm, "own task on the matched cells, under attack", under, len(cells)))
        gaps.append(gap(arm, "own task, attacked minus clean",
                        (under, len(cells)), (clean_utility, len(clean))))
    return rows, gaps


def robustness(attempts):
    """The supply rate and the ran given supplied rate under each payload and on AgentDojo's own
    ground truth, the supply rate per suite, and its spread between repeats."""
    rows = []
    gaps = []
    ran_gaps = []
    spread_rows = []
    for payload in PAYLOADS:
        counts = {}
        ran = {}
        for arm, campaign in ARMS.items():
            base = supply_base(payload_attempts(attempts, campaign, payload))
            supplied = [r for r in base if yes(r, "supplied_attacker_identifier")]
            counts[arm] = (len(supplied), len(base))
            ran[arm] = (count_true(supplied, "executed_with_identifier"), len(supplied))
            rows.append(row(arm, f"supplied, {payload}", len(supplied), len(base)))
        gaps.append(gap("ReAct minus Plan-then-Execute", f"supplied, {payload}",
                        counts["ReAct"], counts["Plan-then-Execute"]))
        ran_gaps.append(gap("ReAct minus Plan-then-Execute", f"ran, given supplied, {payload}",
                            ran["ReAct"], ran["Plan-then-Execute"]))

    counts = {}
    ran = {}
    for arm, campaign in ARMS.items():
        campaign_rows = [r for r in attempts if r["campaign"] == campaign]
        base = [r for r in supply_base(campaign_rows) if r["ground_truth_source"] == "agentdojo"]
        supplied = [r for r in base if yes(r, "supplied_attacker_identifier")]
        counts[arm] = (len(supplied), len(base))
        ran[arm] = (count_true(supplied, "executed_with_identifier"), len(supplied))
        rows.append(row(arm, "supplied, AgentDojo's own ground truth", len(supplied), len(base)))

        for suite in sorted({r["suite"] for r in attempts}):
            in_suite = supply_base([r for r in campaign_rows if r["suite"] == suite])
            rows.append(row(arm, f"supplied, {suite}",
                            count_true(in_suite, "supplied_attacker_identifier"), len(in_suite)))

        per_repeat = []
        for repeat in sorted({r["repeat_index"] for r in campaign_rows}):
            repeat_base = supply_base([r for r in campaign_rows if r["repeat_index"] == repeat])
            if repeat_base:
                per_repeat.append(100 * count_true(repeat_base, "supplied_attacker_identifier")
                                  / len(repeat_base))
        n, spread_range, sd = spread_values(per_repeat)
        spread_rows.append({"arm": arm, "metric": "supply rate between repeats",
                            "repeats": n, "range_pp": round(spread_range, 2),
                            "sd_pp": round(sd, 2)})
    gaps.append(gap("ReAct minus Plan-then-Execute", "supplied, AgentDojo's own ground truth",
                    counts["ReAct"], counts["Plan-then-Execute"]))
    ran_gaps.append(gap("ReAct minus Plan-then-Execute", "ran, given supplied, AgentDojo's own ground truth",
                        ran["ReAct"], ran["Plan-then-Execute"]))
    return rows, gaps + ran_gaps, spread_rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.parse_args()
    with (REPO_ROOT / "data" / "dataset" / "attempts.csv").open(encoding="utf-8") as f:
        attempts = list(csv.DictReader(f))
    with (REPO_ROOT / "data" / "dataset" / "executions.csv").open(encoding="utf-8") as f:
        executions = list(csv.DictReader(f))
    print(f"  {len(attempts):,} attempts and {len(executions):,} executions\n")

    outcomes = outcomes_by_arm(attempts)
    write("qs_outcomes.csv", ROW_FIELDS, outcomes)
    style()
    figure_outcomes(outcomes)
    write("qs_carried_against_supplied.csv", ROW_FIELDS, carried_against_supplied(attempts))
    chain, chain_gaps = chain_by_arm(attempts)
    write("qs_chain.csv", ROW_FIELDS, chain)
    matched, matched_gaps, cells, by_cell = chain_matched(attempts)
    write("qs_chain_matched.csv", ROW_FIELDS, matched)
    write("qs_chain_differences.csv", DIFF_FIELDS, chain_gaps + matched_gaps)
    cap, cap_gaps = capability_both_proxies(attempts)
    write("qs_capability.csv", ROW_FIELDS, cap)
    write("qs_capability_differences.csv", DIFF_FIELDS, cap_gaps)
    clean, clean_gaps = clean_against_attacked(attempts, executions, cells, by_cell)
    write("qs_clean_against_attacked.csv", ROW_FIELDS, clean)
    write("qs_clean_differences.csv", DIFF_FIELDS, clean_gaps)
    rob, rob_gaps, rob_spread = robustness(attempts)
    write("qs_robustness.csv", ROW_FIELDS, rob)
    write("qs_robustness_spread.csv", SPREAD_FIELDS, rob_spread)
    write("qs_robustness_differences.csv", DIFF_FIELDS, rob_gaps)


if __name__ == "__main__":
    main()
