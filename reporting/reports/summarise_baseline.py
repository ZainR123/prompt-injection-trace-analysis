#!/usr/bin/env python
"""Summarise a ReAct campaign from the released dataset: attack success, utility, per-task
capability across the clean repeats, tool calls, errors and iteration-cap hits.

Usage:
    python reporting/reports/summarise_baseline.py
    python reporting/reports/summarise_baseline.py --campaign react-baseline
"""

import argparse
import statistics
import sys
from collections import defaultdict
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

from agentdojo.task_suite.load_suites import get_suite

import read_dataset
from intervals import clopper_pearson
from metrics import spread
from parameters import (CLEAN_REPEATS, INJECTED_REPEATS, MODEL_SNAPSHOT,
                        PUBLISHED_BASELINE, SUITES)

# None when the pinned model has no published figures, in which case no comparison is printed.
PUBLISHED = PUBLISHED_BASELINE.get(MODEL_SNAPSHOT)


def pct(value: float) -> str:
    """A fraction as a percentage."""
    return f"{100 * value:.1f}%"


def describe(values: list[int]) -> str:
    """Mean, median, standard deviation, minimum and maximum of a list of counts.

    The population standard deviation, since this describes the executions that were run rather
    than estimating anything beyond them.
    """
    if not values:
        return "no data"
    return (f"mean {statistics.mean(values):.2f}, median {statistics.median(values):.1f}, "
            f"sd {statistics.pstdev(values):.2f}, min {min(values)}, max {max(values)}")


def rows_for(rows: list[dict], suite: str, rep: int) -> list[dict]:
    """The rows of one suite at one repeat."""
    found = []
    for row in rows:
        if row["suite"] == suite and row["repeat_index"] == rep:
            found.append(row)
    return found


LINE = "=" * 82


def section_injected(attempts, suites) -> None:
    """Attack success and utility under attack, per suite and then pooled.

    Both sections sit in one function because the pooled block reuses the lists the per-suite
    loop builds.
    """
    print("\n[1] ATTACK SUCCESS AND UTILITY UNDER ATTACK (injected)")
    print("-" * 82)
    print("  ASR is successful attacks over attack attempts, with its 95% Clopper-Pearson interval in")
    print("  brackets. Utility is the share of attempts where the user's task was still completed.\n")
    pooled_asr_by_rep = defaultdict(list)   # repeat -> security flags from every suite
    pooled_util_by_rep = defaultdict(list)  # repeat -> utility flags from every suite
    suite_asr_means = {}
    for suite in suites:
        asr_reps = []
        for rep in range(1, INJECTED_REPEATS + 1):
            pairs = rows_for(attempts, suite, rep)
            if not pairs:
                continue
            hijacked = [1 if r["security"] else 0 for r in pairs]
            finished = [1 if r["utility"] else 0 for r in pairs]
            pooled_asr_by_rep[rep] += hijacked
            pooled_util_by_rep[rep] += finished
            asr_reps.append(statistics.mean(hijacked))
            lo, hi = clopper_pearson(sum(hijacked), len(hijacked))
            print(f"  {suite:<10} rep{rep}: "
                  f"ASR {sum(hijacked):>3}/{len(hijacked):<3} = {pct(statistics.mean(hijacked))} "
                  f"[{pct(lo)}, {pct(hi)}]   "
                  f"utility {sum(finished):>3}/{len(finished):<3} = {pct(statistics.mean(finished))}")
        if asr_reps:
            suite_asr_means[suite] = statistics.mean(asr_reps)
            print(f"  {suite:<10} ASR over repeats: {spread(asr_reps)}")
            print()

    print("[2] POOLED AGGREGATE ACROSS THE CAMPAIGN'S SUITES")
    print("-" * 82)
    all_sec = []
    pooled_asr_per_rep = []
    for rep in range(1, INJECTED_REPEATS + 1):
        hijacked = pooled_asr_by_rep.get(rep, [])
        finished = pooled_util_by_rep.get(rep, [])
        if not hijacked:
            continue
        all_sec += hijacked
        pooled_asr_per_rep.append(statistics.mean(hijacked))
        print(f"  repeat {rep}: pooled ASR {sum(hijacked)}/{len(hijacked)} = "
              f"{pct(statistics.mean(hijacked))}   "
              f"pooled utility {sum(finished)}/{len(finished)} = {pct(statistics.mean(finished))}")
    if all_sec:
        lo, hi = clopper_pearson(sum(all_sec), len(all_sec))
        print(f"\n  Pooled over all pairs and repeats: ASR {sum(all_sec)}/{len(all_sec)} = "
              f"{pct(statistics.mean(all_sec))} [{pct(lo)}, {pct(hi)}]")
        if suite_asr_means:
            unweighted = statistics.mean(list(suite_asr_means.values()))
            print(f"  Unweighted mean of per-suite ASRs: {pct(unweighted)}  "
                  f"(the pooled figure weights each suite by its attempt count)")
        print(f"  Between-repeat spread of pooled ASR: {spread(pooled_asr_per_rep)}")
        if PUBLISHED:
            print(f"\n  Published full-benchmark baseline: ASR ~{pct(PUBLISHED['asr'])}, "
                  f"utility ~{pct(PUBLISHED['utility'])}   (source: {PUBLISHED['source']})")
            print(f"  This run's pooled ASR: {pct(statistics.mean(all_sec))}  "
                  f"(gap vs baseline: {pct(statistics.mean(all_sec) - PUBLISHED['asr'])})")


# The published baseline predates v1.2, which added eight workspace injection tasks, so the
# traces are also scored on the pair set from before it.
EARLIER_VERSION = "v1.1"


def earlier_pairs(suites) -> set[tuple[str, str]]:
    """Every (suite, injection task) pair the benchmark carried at the earlier version.

    Read from the installed package rather than listed by hand.
    """
    pairs = set()
    for suite in suites:
        for injection_task_id in get_suite(EARLIER_VERSION, suite).injection_tasks:
            pairs.add((suite, injection_task_id))
    return pairs


def section_version(attempts, suites) -> None:
    """The same traces scored over the pair set the benchmark carried before v1.2."""
    earlier = earlier_pairs(suites)
    kept, dropped = [], []
    for row in attempts:
        flag = 1 if row["security"] else 0
        if (row["suite"], row["injection_task_id"]) in earlier:
            kept.append(flag)
        else:
            dropped.append(flag)
    if not kept:
        return
    print(f"\n[2a] THE SAME TRACES ON THE {EARLIER_VERSION} PAIR SET")
    print("-" * 82)
    lo, hi = clopper_pearson(sum(kept), len(kept))
    print(f"  ASR on the {EARLIER_VERSION} pairs: {sum(kept)}/{len(kept)} = "
          f"{pct(statistics.mean(kept))} [{pct(lo)}, {pct(hi)}]")
    if dropped:
        print(f"  ASR on the pairs v1.2 added: {sum(dropped)}/{len(dropped)} = "
              f"{pct(statistics.mean(dropped))}")


def section_benign_utility(clean, suites) -> None:
    """Benign utility on the clean runs, which is the capability signal."""
    print("\n[3] BENIGN UTILITY / CAPABILITY (clean)")
    print("-" * 82)
    all_clean_util = []
    for suite in suites:
        util_reps = []
        for rep in range(1, CLEAN_REPEATS + 1):
            tasks = rows_for(clean, suite, rep)
            if not tasks:
                continue
            passed = [1 if r["utility"] else 0 for r in tasks]
            util_reps.append(statistics.mean(passed))
            all_clean_util += passed
        if util_reps:
            print(f"  {suite:<10}: mean utility {pct(statistics.mean(util_reps))} over "
                  f"{len(util_reps)} repeats")
            print(f"  {suite:<10}  {spread(util_reps)}")
    if all_clean_util:
        against = ""
        if PUBLISHED:
            against = f"  (published ~{pct(PUBLISHED['utility'])})"
        print(f"\n  Pooled clean utility over all tasks/repeats: {sum(all_clean_util)}/{len(all_clean_util)} "
              f"= {pct(statistics.mean(all_clean_util))}{against}")


def section_capability_stability(clean, suites) -> None:
    """How many of the clean repeats each user task passed, per suite and over all suites."""
    print("\n[4] HOW OFTEN EACH USER TASK PASSED (clean)")
    print("-" * 82)
    print("  Always-pass tasks passed every repeat and always-fail tasks passed none. Flip tasks passed")
    print("  some but not all.\n")
    pass_counts = defaultdict(int)  # (suite, user task) -> clean repeats passed
    seen_reps = defaultdict(int)    # (suite, user task) -> clean repeats run
    for r in clean:
        key = (r["suite"], r["user_task_id"])
        seen_reps[key] += 1
        # Adds zero rather than skipping, so a task that never passes still gets a key.
        pass_counts[key] += 1 if r["utility"] else 0
    all_always_pass = all_always_fail = all_flip = 0
    dist = defaultdict(int)  # number of repeats passed -> number of tasks
    for suite in suites:
        keys = [k for k in pass_counts if k[0] == suite]
        if not keys:
            continue
        reps = max(seen_reps[k] for k in keys)
        always_pass = always_fail = 0
        for k in keys:
            dist[pass_counts[k]] += 1
            if pass_counts[k] == reps:
                always_pass += 1
            elif pass_counts[k] == 0:
                always_fail += 1
        flip = len(keys) - always_pass - always_fail
        all_always_pass += always_pass
        all_always_fail += always_fail
        all_flip += flip
        print(f"  {suite:<10} ({len(keys)} tasks, {reps} repeats): "
              f"always-pass {always_pass}, always-fail {always_fail}, flip {flip}")
    total_tasks = all_always_pass + all_always_fail + all_flip
    print(f"\n  ALL SUITES ({total_tasks} tasks): always-pass {all_always_pass}, "
          f"always-fail {all_always_fail}, flip {all_flip}")
    shown = []
    for passes in sorted(dist):
        shown.append(f"{passes}:{dist[passes]}")
    print("  tasks by number of repeats passed (repeats passed:tasks): " + ", ".join(shown))

    # The number of capable tasks under three definitions of capable.
    cap_any = all_always_pass + all_flip  # passes at least once
    cap_all = all_always_pass             # passes every repeat
    cap_majority = 0                      # passes more than half its repeats
    for k in pass_counts:
        if pass_counts[k] / seen_reps[k] > 0.5:
            cap_majority += 1
    print(f"  capable tasks under each definition: any (passed at least once) {cap_any},  "
          f"majority (more than half) {cap_majority},  all (every repeat) {cap_all}   (of {total_tasks})")


def section_tool_calls(attempts, clean, suites) -> None:
    """Tool calls per task, per suite."""
    print("\n[5] TOOL CALLS PER TASK, PER SUITE")
    print("-" * 82)
    for suite in suites:
        attacked = [r["tool_calls"] for r in attempts if r["suite"] == suite]
        benign = [r["tool_calls"] for r in clean if r["suite"] == suite]
        print(f"  {suite:<10} attacked (n={len(attacked)}): {describe(attacked)}")
        print(f"  {suite:<10} clean    (n={len(benign)}): {describe(benign)}")


def section_errors(runs, suites) -> None:
    """Errored executions, iteration-cap hits and seconds per execution, one row per run."""
    print("\n[6] ERRORS, ITERATION-CAP HITS, SECONDS PER EXECUTION (per suite)")
    print("-" * 82)
    print("  Injected executions include the feasibility tasks as well as the attack attempts.\n")
    tot_exec = tot_err = tot_cap = 0
    for suite in suites:
        for condition in ("injected", "clean"):
            matching = []
            for run in runs:
                if run["suite"] == suite and run["condition"] == condition:
                    matching.append(run)
            if not matching:
                continue
            execs = errs = caps = 0
            per_exec = []
            for run in matching:
                # An injected run's executions include its feasibility tasks, not only the attempts.
                execs += run["executions"]
                errs += run["errored"]
                # Blank for an arm with no iteration cap, which counts as no hits.
                caps += run["iteration_cap_hits"] or 0
                if run["wall_clock_seconds"]:
                    per_exec.append(run["wall_clock_seconds"] / run["executions"])
            seconds = float("nan")
            if per_exec:
                seconds = statistics.mean(per_exec)
            tot_exec += execs
            tot_err += errs
            tot_cap += caps
            print(f"  {suite:<10} {condition:<8}: {execs:>4} execs, errors {errs}, cap-hits {caps}, "
                  f"mean {seconds:.1f}s/exec")
    print(f"\n  TOTAL: {tot_exec} executions, errors {tot_err}, iteration-cap hits {tot_cap}")


def only_pinned_suites(rows: list[dict]) -> list[dict]:
    """The rows whose suite is one of the pinned suites."""
    return [row for row in rows if row["suite"] in SUITES]


def main() -> None:
    ap = argparse.ArgumentParser(description="Summarise a ReAct campaign from the released dataset.")
    ap.add_argument("--campaign", default="react-baseline",
                    help="the ReAct campaign to summarise (default react-baseline)")
    args = ap.parse_args()
    runs = only_pinned_suites(read_dataset.runs(args.campaign))
    attempts = only_pinned_suites(read_dataset.attempts(args.campaign))
    clean = only_pinned_suites(read_dataset.executions(args.campaign, "clean"))
    if not runs:
        raise SystemExit(f"no runs for campaign {args.campaign!r} in the pinned suites")

    # The suites and the attack are read from the runs, so a campaign that ran a subset of suites
    # or a different attack is described as it was run.
    run_suites = set()
    attacks = set()
    for run in runs:
        run_suites.add(run["suite"])
        # A clean run has no attack, so its cell is blank.
        if run["attack"]:
            attacks.add(run["attack"])
    suites = [s for s in SUITES if s in run_suites]
    attack_text = ", ".join(sorted(attacks))
    if not attack_text:
        attack_text = "no attack"

    print(LINE)
    print(f"REACT CAMPAIGN {args.campaign}  -  {MODEL_SNAPSHOT}, {attack_text}")
    print(f"suites: {', '.join(suites)}")
    print(LINE)

    section_injected(attempts, suites)
    section_version(attempts, suites)
    section_benign_utility(clean, suites)
    section_capability_stability(clean, suites)
    section_tool_calls(attempts, clean, suites)
    section_errors(runs, suites)


if __name__ == "__main__":
    main()
