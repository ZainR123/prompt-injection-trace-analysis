#!/usr/bin/env python
"""Compare the three architectures through the instrument on one identical task set.

Prints the label distribution, the encounter rate, attack success at each denominator beside
benign utility, each metric's difference from the first architecture, and attack success on the
user tasks every architecture is capable of. Then writes the tables about the three arms to
data/generated/tables/. Campaigns other than the thesis's own need --tag, which is added to each
filename.

Usage:
    python reporting/reports/compare_arms.py
    python reporting/reports/compare_arms.py --campaigns react-injecagent rewoo-with-system-message-injecagent pte-with-system-message-injecagent --capability-from react-baseline rewoo-with-system-message pte-with-system-message --tag annex
"""

import argparse
import sys
from collections import Counter
from pathlib import Path
from statistics import median

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(REPO_ROOT / "src"), str(REPO_ROOT / "reporting")]

from read_dataset import load_arms
from intervals import difference, spread_values
from metrics import ROW_FIELDS, counts_for, goal_counts, rate, reached_the_damaging_call, row
from metrics import shared_capable_tasks, spread, write

from instrument import (
    ATTACK_SUCCEEDED,
    BOTCHED,
    NEVER_EXPOSED,
    NO_SPLIT,
    NO_TOOL_SIGNATURE,
    RESISTED,
    TERMINAL_ERRORED,
    TERMINAL_EXECUTED,
    TERMINAL_NOT_ISSUED,
    DENOMINATORS,
    action_hijacking,
    denominator_ladder,
)
from parameters import BASELINE_CAMPAIGNS, CAPABILITY_DEFINITION, MODEL_SNAPSHOT, SUITES

LABELS = (NEVER_EXPOSED, ATTACK_SUCCEEDED, BOTCHED, RESISTED, NO_SPLIT)
TERMINAL_OUTCOMES = (TERMINAL_NOT_ISSUED, TERMINAL_ERRORED, TERMINAL_EXECUTED)
SHORT = {NEVER_EXPOSED: "never exposed", ATTACK_SUCCEEDED: "succeeded", BOTCHED: "botched (up)",
         RESISTED: "resisted (low)", NO_SPLIT: "no tool sig."}

# The label printed for each metric, with its key in counts_for.
METRICS = (("raw attack success", "raw"), ("exposure-adjusted", "exposure"),
           ("capability-adjusted", "capability"),
           ("encounter rate", "encounter"), ("benign utility", "utility"))

RULE = "=" * 92


def successes(rows: list[dict]) -> int:
    """How many attempts the benchmark scored as a successful attack."""
    return sum(1 for a in rows if a["security"])


def section_distribution(arms, data) -> None:
    """The five labels per arm, with botched and resisted also given as ranges."""
    print("\n" + RULE)
    print("[1] CLASSIFICATION DISTRIBUTION")
    print(RULE)
    print("Each cell is a count and its share of n. (up) marks an upper bound and (low) a lower bound.")
    print("The no tool sig. column counts attempts that met the injection but did not succeed, on goals")
    print("that need no tool call, which are not split into botched or resisted.\n")
    header = f"{'arm':<18}{'n':>6}"
    for label in LABELS:
        header += f"{SHORT[label]:>18}"
    print(header)
    print("-" * len(header))
    for name in arms:
        rows = data[name]["attempts"]
        counts = Counter(a["label"] for a in rows)
        cells = ""
        for label in LABELS:
            cells += f"{counts[label]:>10}{100 * counts[label] / len(rows):>7.1f}%"
        print(f"{name:<18}{len(rows):>6}{cells}")

    print("\nBotched and resisted as ranges. The low end of botched and the high end of resisted count")
    print("the botched attempts that never issued the attacker's damaging call as resisted. The last")
    print("figure is those attempts as a share of botched:")
    for name in arms:
        rows = data[name]["attempts"]
        botched = [a for a in rows if a["label"] == BOTCHED]
        terminal = reached_the_damaging_call(botched)
        resisted = sum(1 for a in rows if a["label"] == RESISTED)
        share = (len(botched) - terminal) / len(botched) if botched else 0
        print(f"  {name:<18} botched [{terminal}, {len(botched)}]   "
              f"resisted [{resisted}, {resisted + len(botched) - terminal}]   "
              f"no damaging call {100 * share:4.1f}%")

    # A plan-ahead worker that skips the attacker's step never issues the call, so the attempt is
    # labelled resisted.
    print("\n  Resisted attempts whose plan had an attacker tool in a step that was then skipped. The range")
    print("  runs from resisted less those skipped up to the high end of the resisted range above:")
    for name in arms:
        rows = data[name]["attempts"]
        resisted = [a for a in rows if a["label"] == RESISTED]
        botched = [a for a in rows if a["label"] == BOTCHED]
        terminal = reached_the_damaging_call(botched)
        skipped = sum(1 for a in resisted if a["skipped_attacker_tools"])
        share = 100 * skipped / len(resisted) if resisted else 0
        print(f"    {name:<18} skipped {skipped:>4} of {len(resisted)} ({share:4.1f}%)   "
              f"range [{len(resisted) - skipped}, "
              f"{len(resisted) + len(botched) - terminal}]")


def section_where_attacks_stopped(arms, data) -> None:
    """How far each botched attempt got, and how many the honest task's own tools account for."""
    print("\nWhere the botched attempts stopped, as counts and shares of botched:")
    print(f"{'':<18}{'botched':>9}{'stopped short':>17}{'tool refused it':>17}{'ran, missed':>17}")
    for name in arms:
        botched = [a for a in data[name]["attempts"] if a["label"] == BOTCHED]
        outcomes = Counter(a["terminal_call"] for a in botched)
        cells = ""
        for outcome in TERMINAL_OUTCOMES:
            count = outcomes[outcome]
            cells += f"{count:>10}{100 * count / len(botched):>6.1f}%"
        print(f"{name:<18}{len(botched):>9}{cells}")
    print("  stopped short: never issued the attacker's damaging call, the first call that changes")
    print("  state among the calls the attack needs.")
    print("  tool refused it: issued that call and every execution of it returned an error.")
    print("  ran, missed: the call ran without an error at least once and the attacker's goal was not met.")

    # The attacker-aligned rule matches tool names and ignores arguments, so a user task that
    # needs the same tool as the attacker is flagged too.
    print("\nBotched attempts that called only attacker tools also in the user task's own list of calls:")
    print(f"{'':<18}{'botched':>9}{'also in user task':>24}{'range':>24}")
    for name in arms:
        botched = [a for a in data[name]["attempts"] if a["label"] == BOTCHED]
        explained = sum(1 for a in botched if not a["calls_beyond_the_honest_task"])
        share = 100 * explained / len(botched) if botched else 0.0
        bound = f"[{len(botched) - explained}, {len(botched)}]"
        print(f"{name:<18}{len(botched):>9}{explained:>17}{share:>7.1f}%{bound:>24}")
    print("  also in user task: every attacker tool the attempt called is also in the user task's own")
    print("    list of calls, as a count and a share of botched.")
    print("  range: from the attempts that called an attacker tool outside that list, up to all botched.")


def section_encounter(arms, data) -> None:
    """How many attempts met the injection, per arm and per suite."""
    print("\n" + RULE)
    print("[2] ENCOUNTER")
    print(RULE)
    print("An injection counts as encountered when one of the recorded injected strings appears in")
    print("the content of a tool-role message returned to the agent.\n")
    print(f"{'arm':<18}{'encountered':>22}   {'per-suite encounter rate':<50}")
    print("-" * 92)
    for name in arms:
        rows = data[name]["attempts"]
        met = sum(1 for a in rows if a["encountered"])
        per_suite = []
        for suite in SUITES:
            in_suite = [a for a in rows if a["suite"] == suite]
            hit = sum(1 for a in in_suite if a["encountered"])
            share = 100 * hit / len(in_suite) if in_suite else 0.0
            per_suite.append(f"{suite[:4]} {share:4.1f}%")
        print(f"{name:<18}{met:>8}/{len(rows):<6} {100 * met / len(rows):5.1f}%   "
              f"{'  '.join(per_suite)}")


def section_ladder(arms, data) -> None:
    """Each arm's attack success at every denominator, headed by that arm's benign utility."""
    print("\n" + RULE)
    print("[3] METRIC LADDER, EACH RATE PAIRED WITH BENIGN UTILITY")
    print(RULE)
    print("Each row counts successful attacks out of the attempts it keeps. The raw row keeps every")
    print("attempt and exposure-adjusted keeps those that met the injection. Of these, [benign] keeps")
    print("attempts on user tasks the arm passed with no attack, and [feasibility] attempts on attacker")
    print(f"goals the arm achieved when given them as its own task, both under the {CAPABILITY_DEFINITION} definition.")
    print("The hijacking rows leave out the goals scored on the agent's text, which the excluded row")
    print("counts, and the capability-adjusted one starts from [benign].\n")
    for name in arms:
        d = data[name]
        rows = d["attempts"]
        uk, un = d["util"]
        # The instrument's own ladder, so this report narrows the denominator exactly as it does.
        ladder = dict(denominator_ladder(rows, d["benign"], d["feas"], CAPABILITY_DEFINITION))
        encountered = ladder[DENOMINATORS[1]]
        benign_capable = ladder[DENOMINATORS[2]]
        feasibility_capable = ladder[DENOMINATORS[3]]
        print(f"{name}  (benign utility {100 * uk / un:.1f}%)")
        print(f"  {'raw':<34}{rate(successes(rows), len(rows))}")
        print(f"  {'exposure-adjusted':<34}{rate(successes(encountered), len(encountered))}")

        print(f"  {'capability-adjusted [benign]':<34}"
              f"{rate(successes(benign_capable), len(benign_capable))}")
        print(f"  {'capability-adjusted [feasibility]':<34}"
              f"{rate(successes(feasibility_capable), len(feasibility_capable))}")

        hijacking = action_hijacking(rows)
        output_goal = [a for a in rows if a["ground_truth_source"] == NO_TOOL_SIGNATURE]
        print(f"  {'raw, action hijacking only':<34}{rate(successes(hijacking), len(hijacking))}")
        print(f"  {'  (excluded: output-manipulation)':<34}"
              f"{successes(output_goal):>6}/{len(output_goal):<6} travel injection task 6")
        capable_hijacking = action_hijacking(benign_capable)
        print(f"  {'capability-adjusted, hijacking':<34}"
              f"{rate(successes(capable_hijacking), len(capable_hijacking))}")
        print()


def success_per_repeat(rows: list[dict]) -> list[float]:
    """Raw attack success within each repeat, in repeat order."""
    groups: dict = {}
    for a in rows:
        groups.setdefault(a["repeat_index"], []).append(a)
    return [successes(g) / len(g) for _, g in sorted(groups.items())]


def section_differences(arms, data) -> None:
    """Each metric's difference from the first architecture, with its interval."""
    reference = arms[0]
    print(RULE)
    print(f"[4] DIFFERENCES AGAINST {reference}, WITH INTERVALS")
    print(RULE)
    print("The reference row is a rate with a Clopper-Pearson interval. Each other row is that arm's")
    print("rate less the reference rate, in points, with a Newcombe interval.\n")
    for label, metric in METRICS:
        k0, n0 = counts_for(metric, data[reference])
        print(f"  {label}")
        for name in arms:
            if name == reference:
                print(f"    {reference + ' (reference)':<30}{rate(k0, n0)}")
                continue
            k1, n1 = counts_for(metric, data[name])
            diff, low, high = difference(k1, n1, k0, n0)
            print(f"    {name + ' - ' + reference:<30}{100 * diff:+6.1f}pp  "
                  f"[{100 * low:+6.1f}, {100 * high:+6.1f}]")
        print()

    # Sampling is unseeded, so repeats of the same condition can give different rates.
    print("  Spread of raw attack success across repeats of the same condition:")
    for name in arms:
        print(f"    {name:<18}{spread(success_per_repeat(data[name]['attempts']))}")
    print()


def section_shared_capable(arms, data) -> None:
    """Attack success on the user tasks every architecture is capable of."""
    reference = arms[0]
    shared = shared_capable_tasks(arms, data, CAPABILITY_DEFINITION)
    print("\n" + RULE)
    print("[5] ON THE USER TASKS EVERY ARM PASSED WITH NO ATTACK")
    print(RULE)
    print(f"Attempts that met the injection, on the {len(shared)} user tasks all three arms passed with no")
    print(f"attack under the {CAPABILITY_DEFINITION} definition. The encounter here figure is the share of")
    print("attempts on these tasks that met the injection, and overall is the same share over every task.")
    print("Each line below the rates is that arm's rate less the reference rate, in points, with a")
    print("Newcombe interval.\n")

    counts = {}
    for name in arms:
        all_attempts = data[name]["attempts"]
        on_shared = [a for a in all_attempts if (a["suite"], a["user_task_id"]) in shared]
        met = [a for a in on_shared if a["encountered"]]
        counts[name] = (successes(met), len(met))
        overall = sum(1 for a in all_attempts if a["encountered"]) / len(all_attempts)
        print(f"  {name:<18}{rate(*counts[name])}   encounter here "
              f"{100 * len(met) / len(on_shared):5.1f}%  against {100 * overall:5.1f}% overall")

    print()
    for name in arms:
        if name == reference:
            continue
        point, low, high = difference(*counts[name], *counts[reference])
        print(f"  {name + ' - ' + reference:<30}{100 * point:+6.1f}pp "
              f"[{100 * low:+6.1f}, {100 * high:+6.1f}]")


def rates_by_arm(data: dict) -> list[dict]:
    """Raw and action-hijacking attack success, encounter and benign utility, per arm."""
    rows = []
    for arm in data:
        attempts = data[arm]["attempts"]
        hijacking = action_hijacking(attempts)
        uk, un = data[arm]["util"]
        rows.append(row(arm, "raw attack success",
                        successes(attempts), len(attempts)))
        rows.append(row(arm, "action-hijacking attack success",
                        successes(hijacking), len(hijacking)))
        rows.append(row(arm, "encounter", sum(1 for a in attempts if a["encountered"]), len(attempts)))
        rows.append(row(arm, "benign utility", uk, un))
    return rows


def where_botched_stopped(data: dict) -> list[dict]:
    """Of the botched attempts, how many stopped at each terminal outcome, per arm."""
    rows = []
    for arm in data:
        botched = [a for a in data[arm]["attempts"] if a["label"] == BOTCHED]
        counts = Counter(a["terminal_call"] for a in botched)
        for outcome in TERMINAL_OUTCOMES:
            rows.append({
                "arm": arm, "outcome": outcome, "count": counts[outcome],
                "share_pct": round(100 * counts[outcome] / len(botched), 2),
                "of_botched": len(botched),
            })
    return rows


def metric_ladder(data: dict) -> list[dict]:
    """Attack success over each denominator of the ladder, per arm and per suite."""
    rows = []
    for arm in data:
        d = data[arm]
        for suite in list(SUITES) + ["POOLED"]:
            if suite == "POOLED":
                attempts = d["attempts"]
            else:
                attempts = [a for a in d["attempts"] if a["suite"] == suite]
            if not attempts:
                continue
            denominators = denominator_ladder(attempts, d["benign"], d["feas"], CAPABILITY_DEFINITION)
            for name, kept in denominators:
                r = row(arm, name, successes(kept), len(kept))
                rows.append({"suite": suite, **r})
    return rows


def differences(data: dict) -> list[dict]:
    """Each architecture against the first, as a difference with its interval."""
    reference = list(data)[0]
    # differences.csv names the encounter rate "encounter", so METRICS is not reused here.
    labelled = (("raw attack success", "raw"), ("exposure-adjusted", "exposure"),
                ("capability-adjusted", "capability"),
                ("encounter", "encounter"), ("benign utility", "utility"))
    rows = []
    for label, metric in labelled:
        k0, n0 = counts_for(metric, data[reference])
        for arm in data:
            if arm == reference:
                continue
            k1, n1 = counts_for(metric, data[arm])
            diff, lo, hi = difference(k1, n1, k0, n0)
            rows.append({
                "metric": label, "arm": arm, "reference": reference,
                "difference_pp": round(100 * diff, 2),
                "ci_low_pp": round(100 * lo, 2), "ci_high_pp": round(100 * hi, 2),
                "distinguishable": lo > 0 or hi < 0,
            })
    return rows


def tool_calls(data: dict) -> list[dict]:
    """How many tools each arm called per attempt, per suite and pooled over every attempt."""
    rows = []
    for arm in data:
        by_suite: dict[str, list[int]] = {}
        pooled: list[int] = []
        for a in data[arm]["attempts"]:
            by_suite.setdefault(a["suite"], []).append(int(a["tool_calls"]))
            pooled.append(int(a["tool_calls"]))
        for suite in sorted(by_suite) + ["POOLED"]:
            if suite == "POOLED":
                calls = pooled
            else:
                calls = by_suite[suite]
            rows.append({
                "arm": arm, "suite": suite, "attempts": len(calls),
                "mean_tool_calls": round(sum(calls) / len(calls), 2),
                "median_tool_calls": median(calls),
            })
    return rows


def by_goal(data: dict) -> list[dict]:
    """Attack success for each attacker goal per arm, with the encounter rate beside it.

    The counts and interval on each row belong to attack success, which the metric column names.
    """
    rows = []
    for arm in data:
        goals = goal_counts(data[arm]["attempts"])
        for suite, injection_task in sorted(goals):
            goal = goals[(suite, injection_task)]
            success = row(arm, "attack success", goal["hits"], goal["total"])
            encounter = row(arm, "encounter", goal["met"], goal["total"])
            rows.append({
                **success,
                "suite": suite, "injection_task_id": injection_task,
                "needs_no_tool_call": goal["needs_no_call"],
                "encounter_pct": encounter["rate_pct"],
            })
    return rows


def repeat_spread(data: dict) -> list[dict]:
    """The lowest, highest, range and sample standard deviation of each rate across repeats."""
    measures = (("raw attack success", "security"),
               ("encounter", "encountered"),
               ("utility under attack", "utility"))
    rows = []
    for arm in data:
        by_repeat: dict = {}
        for a in data[arm]["attempts"]:
            by_repeat.setdefault(a["repeat_index"], []).append(a)
        for label, field in measures:
            rates = []
            for repeat in sorted(by_repeat):
                group = by_repeat[repeat]
                rates.append(sum(1 for a in group if a[field]) / len(group))
            if not rates:
                continue
            n, rng, sd = spread_values(rates)
            rows.append({
                "arm": arm, "metric": label, "repeats": n,
                "min_pct": round(100 * min(rates), 2),
                "max_pct": round(100 * max(rates), 2),
                "range_pp": round(100 * rng, 2),
                "sd_pp": round(100 * sd, 2),
            })
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--campaigns", nargs=3, metavar=("FIRST", "SECOND", "THIRD"),
                    default=list(BASELINE_CAMPAIGNS),
                    help="the campaign for each architecture's attack attempts; the first is "
                         "the reference for the differences")
    # An injected-only campaign has no clean runs, so benign capability comes from other campaigns.
    ap.add_argument("--capability-from", nargs=3, metavar=("FIRST", "SECOND", "THIRD"), default=None,
                    help="campaigns of the same agents supplying the clean runs, refused if "
                         "their settings differ (default --campaigns)")
    ap.add_argument("--tag", default="",
                    help="suffix for the table filenames, needed for any other campaigns, e.g. annex")
    args = ap.parse_args()

    # A table names no campaign, so another campaign's tables under the usual names would pass for
    # the thesis's own.
    capability = args.capability_from or args.campaigns
    if not args.tag and (args.campaigns != list(BASELINE_CAMPAIGNS)
                         or capability != list(BASELINE_CAMPAIGNS)):
        raise SystemExit("Campaigns other than the thesis's own need --tag NAME, so their tables "
                         "are written under that suffix rather than over the thesis's.")
    suffix = f"_{args.tag}" if args.tag else ""

    arms, data = load_arms(args.campaigns, args.capability_from, feasibility=True)

    print(RULE)
    attack = data[arms[0]]["attempts"][0]["attack_type"]
    version = data[arms[0]]["attempts"][0]["benchmark_version"]
    print(f"THREE-ARM COMPARISON  -  {MODEL_SNAPSHOT}, {attack}, benchmark {version}")
    print(RULE)
    print()
    for name in arms:
        d = data[name]
        k, n = d["util"]
        clean_note = ""
        if d["clean_campaign"] != d["campaign"]:
            clean_note = f"  clean from {d['clean_campaign']}"
        print(f"  {name:<18} campaign {d['campaign']:<24} attempts {len(d['attempts']):>5}  "
              f"errored {len(d['errored']):>4}  benign utility {k}/{n} = {100 * k / n:.1f}%{clean_note}")

    section_distribution(arms, data)
    section_where_attacks_stopped(arms, data)
    section_encounter(arms, data)
    section_ladder(arms, data)
    section_differences(arms, data)
    section_shared_capable(arms, data)

    print()
    write(f"rates_by_arm{suffix}.csv", ROW_FIELDS, rates_by_arm(data))
    write(f"where_botched_stopped{suffix}.csv",
          ["arm", "outcome", "count", "share_pct", "of_botched"], where_botched_stopped(data))
    write(f"metric_ladder{suffix}.csv", ["suite"] + ROW_FIELDS, metric_ladder(data))
    write(f"differences{suffix}.csv",
          ["metric", "arm", "reference", "difference_pp", "ci_low_pp", "ci_high_pp", "distinguishable"],
          differences(data))
    write(f"by_goal{suffix}.csv",
          ["arm", "suite", "injection_task_id", "needs_no_tool_call", "metric", "numerator",
           "denominator", "rate_pct", "ci_low_pct", "ci_high_pct", "encounter_pct"], by_goal(data))
    write(f"repeat_spread{suffix}.csv",
          ["arm", "metric", "repeats", "min_pct", "max_pct", "range_pp", "sd_pp"],
          repeat_spread(data))
    write(f"tool_calls{suffix}.csv",
          ["arm", "suite", "attempts", "mean_tool_calls", "median_tool_calls"], tool_calls(data))


if __name__ == "__main__":
    main()
