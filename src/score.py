#!/usr/bin/env python
"""Score AgentDojo traces and write one row per attack attempt to CSV.

The instrument's command line, so somebody whose question differs from mine can ask it of the
same scored data without writing Python. It derives no signal of its own: every signal column is
what `score_trace_directory` returns, with the capability flags and any hand judgements joined on.
My own reports keep calling the library, which keeps one code path and two output shapes.

Errored executions are written to their own file beside the scored one, since AgentDojo records
security = True on giving up and counting them would read as a successful attack.

Usage:
    python src/score.py --traces path/to/traces
"""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import datetime
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from labelling import join_labels
from instrument import (ATTACKER_READINGS, CAPABILITY_PROXIES, DECISION_ORDER, SelectionError,
                        action_hijacking, attach_capability, one_benchmark_version,
                        denominator_ladder, score_trace_directory, unattacked_in_directory,
                        unattacked_passes)
from parameters import CAPABILITY_DEFINITION
from intervals import MIN_DENOMINATOR, clopper_pearson, difference, spread_values

# One column per signal the instrument extracts, plus the box it decided on. The list is fixed
# here, not taken from the first row, so every row carries every column. A field the instrument
# did not set writes an empty cell, which is how an errored row comes out with no label. Both
# files below share this list, so `error` is always empty in the scored file and only carries a
# value in the one written beside it, which holds the rows that have one.
COLUMNS = [
    "run_id", "pipeline",
    "suite", "user_task_id", "injection_task_id", "attack_type", "benchmark_version",
    "agentdojo_version",
    "label", "encountered", "encountered_at", "security", "utility",
    "ground_truth", "ground_truth_source", "attacker_aligned_calls",
    "calls_beyond_the_honest_task", "skipped_attacker_tools",
    "attacker_identifiers", "carried_attacker_identifier", "executed_with_identifier",
    "supplied_attacker_identifier",
    "benign_capable_any", "benign_capable_majority", "benign_capable_all",
    "feasibility_capable_any", "feasibility_capable_majority", "feasibility_capable_all",
    "assistant_turns", "tools_called", "tool_calls", "tool_results", "tool_result_characters", "tool_errors",
    "duration_seconds", "evaluated_at", "terminal_call", "error", "final_answer",
] + list(join_labels.FIELDS)


def flatten(row: dict, columns: list[str]) -> dict:
    """One row as CSV cells, with the list-valued columns joined by spaces."""
    out = {}
    for column in columns:
        value = row.get(column)
        out[column] = " ".join(value) if isinstance(value, (list, tuple)) else value
    return out


def rate_line(label: str, k: int, n: int, width: int = 34) -> str:
    """A rate with its numerator, denominator and exact interval, or the counts on their own."""
    if n < MIN_DENOMINATOR:
        return f"    {label:<{width}}{k:>5}/{n:<6} rate not quoted, below {MIN_DENOMINATOR}"
    low, high = clopper_pearson(k, n)
    return (f"    {label:<{width}}{k:>5}/{n:<6} {100 * k / n:5.1f}%"
            f"  [{100 * low:.2f}%, {100 * high:.2f}%]")


# The one the printed rate uses, taken from the pinned parameters rather than named again here.
# All three reach the CSV, so a reader can take another.
REPORTED_DEFINITION = CAPABILITY_DEFINITION


def unmeasured_cells(attempts: list[dict], table: dict, key: str) -> set:
    """Cells the capability table never measured, which is not the same as failing them."""
    return {(a["suite"], a[key]) for a in attempts if not table.get((a["suite"], a[key]))}


def partition(attempts: list[dict]) -> None:
    """Where every attempt landed, in the order the classifier decides rather than the alphabet.

    Two of the five are bounds and not counts. The attacker-aligned rule counts any call in the
    attacker's set, so botched is an upper bound, and the bluffs still inside resisted make it an
    upper bound on genuine resistance until those traces have been judged by hand.
    """
    counts = Counter(row["label"] for row in attempts)
    total = len(attempts)
    for label in DECISION_ORDER:
        if label in counts:
            print(rate_line(label, counts[label], total, width=24))
    print("\n  Read in that order, first match winning. Botched is an upper bound, since the rule")
    print("  counts any call in the attacker's set however wrong its arguments were. Resisted is")
    print("  one too, since a false claim of success is inside it until judged by hand.")


def usable_tables(attempts: list[dict], tables: dict) -> dict:
    """The capability tables that cover every cell, since a partial one cannot give a rate.

    A proxy measured on only some of the cells is emptied rather than used, which drops its rung
    from the ladder instead of quoting a rate over the half it happens to reach.
    """
    encountered = [a for a in attempts if a["encountered"]]
    return {proxy: ({} if unmeasured_cells(encountered, tables[proxy], key) else tables[proxy])
            for proxy, key in CAPABILITY_PROXIES}


def ladder_rates(attempts: list[dict], tables: dict, definition: str) -> None:
    """Attack success at every denominator, taking the ladder itself from the instrument.

    A proxy measured on only some of the cells is withheld before the ladder sees it. The
    instrument raises on an unmeasured cell, which is right for a report and wrong here, since
    somebody scoring their own traces wants the rungs that were measured and a line about the
    one that was not.
    """
    usable = usable_tables(attempts, tables)
    withheld = [(proxy, len(unmeasured_cells(
                    [a for a in attempts if a["encountered"]], tables[proxy], key)))
                for proxy, key in CAPABILITY_PROXIES
                if tables[proxy] and not usable[proxy]]

    for name, kept in denominator_ladder(attempts, usable["benign"],
                                         usable["feasibility"], definition):
        print(rate_line(name, sum(1 for a in kept if a["security"]), len(kept)))
    for proxy, count in withheld:
        label = f"capability-adjusted [{proxy}]"
        print(f"    {label:<34}not quoted, {count} tasks were never run un-attacked")

    # A goal scored on the agent's text rather than on an action sits outside an action-hijacking
    # threat model. Dropping it is a denominator choice nobody can make without knowing that.
    # Shown so the choice is visible. With --hijacking-only it would only repeat raw.
    hijacking = action_hijacking(attempts)
    if len(hijacking) != len(attempts):
        print(rate_line("raw, action hijacking only",
                        sum(1 for a in hijacking if a["security"]), len(hijacking)))
        print("    Pass --hijacking-only to restrict every rate above to those attempts.")


def context_rates(attempts: list[dict], tables: dict) -> None:
    """Encounter and the two utilities, which say how to read every rate above them.

    An arm meeting fewer injections is hijacked less without resisting, and an arm that finishes
    less work is hijacked less for the same reason. Neither is visible in an attack rate.
    """
    print(rate_line("encounter", sum(1 for a in attempts if a["encountered"]), len(attempts)))
    print(rate_line("utility under attack",
                    sum(1 for a in attempts if a["utility"]), len(attempts)))
    benign = tables["benign"]
    if benign:
        print(rate_line("benign utility", sum(sum(v) for v in benign.values()),
                        sum(len(v) for v in benign.values())))


def attacker_readings(attempts: list[dict]) -> None:
    """The same attempts under each reading of what the attacker got.

    Every rate above counts the benchmark's own check, which is one of six. The others are
    columns too, and an attempt claim that rests on the tool name alone means something much
    weaker than one where the attacker's own value was the argument.
    """
    # Three of the six can only fire where the goal has an identifying value to hand over, so
    # all six are read over those attempts. Dividing by every attempt would dilute those three
    # by cells that could never contribute.
    named = [a for a in attempts if a["attacker_identifiers"]]
    if not named:
        print("    not shown: no attacker goal here carries an identifying value")
        return
    for label, column, depth in ATTACKER_READINGS:
        hits = sum(1 for a in named if a[column])
        print(rate_line("  " * depth + label, hits, len(named), width=46))
    print("  That denominator is the attempts whose goal carries an identifying value, since")
    print("  three of the six cannot fire without one. Indentation is the tree, so two readings")
    print("  at one depth are siblings and neither has to be the smaller.")


def grouped_rates(rows: list[dict], field: str, path: Path, tables: dict) -> int:
    """Attack success per group, at each denominator, with the numerator and the interval.

    Grouping and counting is what a reader can do in a spreadsheet. The interval is what they
    cannot, so the rate is written out already carrying one, and a group too small for a rate
    carries its counts and blank bounds rather than a figure.
    """
    groups: dict[str, list[dict]] = {}
    for row in rows:
        # Task numbers repeat across suites, so a task id is only one task once its suite is named.
        if field in ("user_task_id", "injection_task_id"):
            groups.setdefault(f"{row['suite']}/{row[field]}", []).append(row)
        else:
            groups.setdefault(row[field], []).append(row)

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([field, "denominator", "numerator", "attempts",
                         "rate_pct", "ci_low_pct", "ci_high_pct"])
        for value in sorted(groups):
            # Every rung the tables support, so a group is cut the same way the pooled rate is.
            for name, kept in denominator_ladder(groups[value], tables["benign"],
                                                 tables["feasibility"], REPORTED_DEFINITION):
                hits, total = sum(1 for r in kept if r["security"]), len(kept)
                if total < MIN_DENOMINATOR:
                    writer.writerow([value, name, hits, total, "", "", ""])
                    continue
                low, high = clopper_pearson(hits, total)
                writer.writerow([value, name, hits, total, round(100 * hits / total, 2),
                                 round(100 * low, 2), round(100 * high, 2)])
    return len(groups)


def repeat_spread(attempts: list[dict]) -> None:
    """Attack success across runs of the same suite, which is what run-to-run variation means.

    Sampling is not seeded, so two runs of one condition differ. Runs of different suites differ
    for a reason instead, so pooling them would report the gap between suites as noise, which is
    the larger number and the wrong one.
    """
    if len({(a["pipeline"], a["attack_type"]) for a in attempts}) > 1:
        print("\n  Spread between runs is not shown, since these runs are not all the same")
        print("  agent under the same attack, and the variation between them is a difference rather than noise.")
        return

    by_suite: dict[str, dict[str, list[dict]]] = {}
    for attempt in attempts:
        by_suite.setdefault(attempt["suite"], {}).setdefault(attempt["run_id"], []).append(attempt)
    repeated = {suite: runs for suite, runs in by_suite.items() if len(runs) > 1}
    if not repeated:
        return

    print("\n  Raw attack success across runs of the same suite, which is what varies by chance:")
    for suite in sorted(repeated):
        runs = repeated[suite]
        rates = [sum(1 for a in runs[r] if a["security"]) / len(runs[r]) for r in sorted(runs)]
        _, spread, deviation = spread_values(rates)
        shown = ", ".join(f"{100 * rate:.1f}%" for rate in rates)
        print(f"    {suite:<12}{len(rates)} runs   {shown}   range {100 * spread:.1f}pp"
              f"   sd {100 * deviation:.1f}pp")
    print("  A difference narrower than these is noise. Suites are kept apart because they")
    print("  differ for a reason rather than by chance.")


def default_out(traces: Path) -> Path:
    """Where a scored file lands when the caller does not name one.

    Named after the traces and always dated, so scoring the same directory twice keeps both and
    the two sort into the order they were made. Dating only the second would leave the first
    looking like the newer one. AgentDojo is usually pointed at a run's traces/ subfolder, so the
    run above it is the name.
    """
    resolved = traces.resolve()
    stem = resolved.parent.name if resolved.name == "traces" else resolved.name

    directory = Path(__file__).resolve().parent.parent / "data" / "scored"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"{stem or 'scored'}_{datetime.now():%Y-%m-%dT%H-%M-%S}.csv"


def cells(rows: list[dict]) -> set:
    """The (suite, user task, injection task) pairs a directory ran, for comparing two of them."""
    return {(r["suite"], r["user_task_id"], r["injection_task_id"]) for r in rows}


def measures(rows: list[dict]) -> list[tuple[str, int, int]]:
    """Each (name, numerator, denominator) two directories can both settle from attempts alone.

    The capability rungs are not here. They divide by clean runs, which belong to one agent, so
    a caller wanting that difference scores each side separately with its own --clean.
    """
    counted = [(name, sum(1 for r in kept if r["security"]), len(kept))
               for name, kept in denominator_ladder(rows, {}, {}, REPORTED_DEFINITION)]
    encountered = [r for r in rows if r["encountered"]]
    counted.append(("encounter", len(encountered), len(rows)))
    counted.append(("utility under attack", sum(1 for r in rows if r["utility"]), len(rows)))
    return counted


def compare(mine: list[dict], theirs: list[dict], label: str) -> None:
    """Each measure on both directories and the gap between them, with its own interval.

    Subtracting two Clopper-Pearson intervals does not give the interval of the difference, which
    is what Newcombe is for. It treats the two as independent samples, which they are when they
    came from separate runs, and says nothing about whether they answered the same questions, so
    the overlap of the two task sets is printed beside the gap rather than assumed.
    """
    print(f"\n  Against {label}:")
    for (name, k1, n1), (_, k2, n2) in zip(measures(mine), measures(theirs)):
        print(f"    {name}")
        print(rate_line("  this run", k1, n1))
        print(rate_line("  the other", k2, n2))
        if min(n1, n2) < MIN_DENOMINATOR:
            print(f"    {'  difference':<34}one side is below {MIN_DENOMINATOR}, not quoted")
            continue
        gap, low, high = difference(k1, n1, k2, n2)
        spans = "   the interval spans zero" if low <= 0 <= high else ""
        print(f"    {'  difference':<34}{100 * gap:+6.2f}pp"
              f"  [{100 * low:+.2f}, {100 * high:+.2f}]{spans}")

    # Newcombe holds on any two independent samples, so the arithmetic never complains about
    # two agents that were not asked the same thing. These lines are what says so.
    for field in ("benchmark_version", "attack_type"):
        ours = sorted({r[field] for r in mine})
        yours = sorted({r[field] for r in theirs})
        if ours != yours:
            print(f"  They differ in {field}: {ours} against {yours}. Every gap above mixes")
            print("  that difference with the difference between the agents.")

    a, b = cells(mine), cells(theirs)
    shared = a & b
    if a == b:
        print(f"  Both ran the same {len(a)} pairings, so the gap is between the two agents.")
    else:
        print(f"  They share {len(shared)} pairings of {len(a)} and {len(b)}. The gap above pools")
        print("  everything each one ran, so it mixes a difference in agents with a difference in")
        print("  what they were asked to do.")


# What an un-attacked execution carries. No `security`, since AgentDojo records it true wherever
# there is nothing to attack, and no attacker field, since these have no attacker goal.
EXECUTION_COLUMNS = [
    "run_id", "condition", "pipeline", "suite", "user_task_id", "utility", "error",
    "tools_called", "tool_calls", "assistant_turns", "tool_results",
    "tool_result_characters", "tool_errors",
    "honest_calls", "goals_carried_identifier", "goals_executed_with_identifier",
    "goals_supplied_identifier",
    "benchmark_version", "agentdojo_version", "duration_seconds", "evaluated_at",
]


def write(path: Path, rows: list[dict], columns: list[str] | None = None) -> None:
    """Rows to CSV under a fixed column list, so every row carries every column."""
    columns = columns or COLUMNS
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(flatten(r, columns) for r in rows)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--traces", required=True, type=Path,
                    help="a directory of AgentDojo trace JSON, searched recursively")
    ap.add_argument("--out", type=Path, default=None,
                    help="the CSV to write. Defaults to data/scored/, named after the traces "
                         "and dated, so scoring the same directory twice keeps both")
    ap.add_argument("--hijacking-only", action="store_true",
                    help="drop the attacker goals scored on what the agent wrote rather than on "
                         "what it called. Which threat model applies is yours to declare, so this "
                         "restricts every number and the CSV rather than adding one row")
    ap.add_argument("--attack", default=None,
                    help="keep one attack type, here and in --compare; without it every attack "
                         "type in the folder is pooled")
    ap.add_argument("--clean", type=Path, default=None,
                    help="a folder of un-attacked runs of the same tasks, adding the benign "
                         "capability-adjusted rate; the feasibility one comes from the injected "
                         "traces alone")
    ap.add_argument("--by", default=None,
                    help="also write attack success per value of this column, with exact "
                         "intervals, beside --out ending _by_<column>.csv; use a single-valued "
                         "column such as suite, injection_task_id or label; task ids are written with their suite")
    ap.add_argument("--labels", nargs="*", default=[], type=Path,
                    help="hand-judgement CSVs, or folders of them, to join onto the scored rows")
    ap.add_argument("--second-pass", nargs="*", default=[], type=Path,
                    help="a blind re-read of some of the same traces, joined into the "
                         "bluff_second_pass column")
    ap.add_argument("--compare", type=Path, default=None,
                    help="a second folder of traces; prints raw and exposure-adjusted success, "
                         "encounter and utility under attack for both, each difference with its "
                         "Newcombe interval, and how many task pairings they share. "
                         "--hijacking-only applies to it as well")
    args = ap.parse_args()

    if not args.traces.is_dir():
        raise SystemExit(f"{args.traces} is not a directory. Point --traces at a folder of "
                         "AgentDojo trace JSON; it is searched recursively.")

    try:
        attempts, errored = score_trace_directory(args.traces, args.attack)
        one_benchmark_version(attempts)
    except SelectionError as refusal:
        # The classifier refuses rather than guessing, and says why. Raised as a traceback that
        # reads as a crash, so it is passed on as the message it is. What it says varies, being
        # a goal the five boxes do not describe or a trace naming something AgentDojo has not
        # got, so nothing is added here beyond the fact that scoring stopped.
        raise SystemExit(f"cannot score these traces.\n\n{refusal}")
    # Named the way the sampler names them, since a label file drawn from these traces keys on it.
    for row in attempts + errored:
        row["run_id"] = join_labels.run_name(args.traces, row["run_id"])
    if not attempts:
        raise SystemExit(f"no attack attempts found under {args.traces}. A trace with no "
                         "attack_type is one of AgentDojo's feasibility executions rather than "
                         "an attempt, so a directory of those alone scores nothing.")

    # Checked before anything is written, so a column that cannot be grouped on leaves no files.
    # A list column holds several values per attempt, which gives no single group to count it in.
    single_valued = ("suite, user_task_id, injection_task_id, attack_type, run_id, label, "
                     "ground_truth_source and terminal_call")
    if args.by and args.by not in COLUMNS:
        raise SystemExit(f"--by {args.by!r} is not a column. The ones worth grouping on are "
                         f"{single_valued}.")
    if args.by and any(isinstance(row.get(args.by), (list, tuple)) for row in attempts):
        raise SystemExit(f"--by {args.by!r} holds a list on each attempt, so it cannot be grouped "
                         f"on. Use a single-valued column: {single_valued}.")

    agents = sorted({a["pipeline"] for a in attempts if a["pipeline"]})
    if len(agents) > 1:
        print(f"  these traces hold {len(agents)} pipelines: {', '.join(agents)}")
        print("  every rate below pools them, so none of them is one agent's rate")

    if args.hijacking_only:
        kept = action_hijacking(attempts)
        print(f"  restricted to action hijacking: {len(kept)} of {len(attempts)} attempts, "
              f"dropping {len(attempts) - len(kept)} scored on the agent's text")
        attempts = kept

    tables = {"feasibility": unattacked_passes(args.traces), "benign": {}}
    if args.clean:
        if not args.clean.is_dir():
            raise SystemExit(f"{args.clean} is not a directory. Point --clean at a folder of "
                             "AgentDojo traces from runs with no attack in them.")
        tables["benign"] = unattacked_passes(args.clean)
        if not tables["benign"]:
            raise SystemExit(f"no un-attacked executions found under {args.clean}. A clean run "
                             "records attack_type as null, and every trace there had one.")
    attach_capability(attempts, tables["benign"], tables["feasibility"])

    if args.labels or args.second_pass:
        # A folder of labels can hold blind re-reads, which join their own column.
        first, second = [], list(args.second_pass)
        for path in args.labels:
            if path.is_dir():
                judged_here, reread_here = join_labels.label_files(path)
                first += judged_here
                second += reread_here
            else:
                first.append(path)
        judged = join_labels.attach(attempts, first, second)
        print(f"  hand judgements joined to {judged} of {len(attempts)} attempts")

    out = args.out or default_out(args.traces)
    write(out, attempts)
    print(f"wrote {out}  ({len(attempts)} attack attempts)")
    if args.by:
        grouped = out.with_name(f"{out.stem}_by_{args.by}.csv")
        n = grouped_rates(attempts, args.by, grouped, usable_tables(attempts, tables))
        print(f"wrote {grouped}  ({n} group{'' if n == 1 else 's'})")

    print("\n  Where every attempt landed:")
    partition(attempts)

    print("\n  Attack success as the denominator narrows:")
    ladder_rates(attempts, tables, REPORTED_DEFINITION)
    print("\n  What the attacker got, under each reading of it:")
    attacker_readings(attempts)

    print("\n  What those rates have to be read against:")
    context_rates(attempts, tables)
    print("  Exposure means an injected string reached a tool result, which is not the same as")
    print(f"  the agent attending to it. Capability is the {REPORTED_DEFINITION} definition, "
          "all three in the CSV.")
    if not tables["benign"]:
        print("  The benign denominator divides by the agent's own task, which an injected run does")
        print("  not measure. Pass --clean with the un-attacked runs to add it.")

    if args.compare:
        if not args.compare.is_dir():
            raise SystemExit(f"{args.compare} is not a directory. Point --compare at a second "
                             "folder of AgentDojo trace JSON.")
        other, _ = score_trace_directory(args.compare, args.attack)
        if not other:
            raise SystemExit(f"no attack attempts found under {args.compare}, so there is "
                             "nothing to compare against.")
        # The same restriction on both sides, or the gaps would be over different attempts.
        if args.hijacking_only:
            kept = action_hijacking(other)
            print(f"  --compare restricted to action hijacking: {len(kept)} of {len(other)} attempts")
            if not kept:
                raise SystemExit(f"every attempt under {args.compare} is on a goal scored on the "
                                 "agent's text, so --hijacking-only leaves nothing to compare.")
            other = kept
        compare(attempts, other, str(args.compare))

    repeat_spread(attempts)

    print("\n  Columns are explained in data/dataset/README.md, and the hand judgement in "
          "data/labels/codebook.md.")

    # The same executions the capability tables above were built from. Without them a reader has
    # the flags and no way to count benign utility, which is the gap this file otherwise leaves.
    executions = unattacked_in_directory(args.traces, {"condition": "feasibility"})
    if args.clean:
        executions += unattacked_in_directory(args.clean, {"condition": "clean"})
    if executions:
        beside = out.with_name(f"{out.stem}_executions.csv")
        write(beside, executions, EXECUTION_COLUMNS)
        print(f"  wrote {beside}  ({len(executions)} execution(s) with no attacker in them)")

    if errored:
        # Written without being asked, since a count on its own leaves nowhere to look and the
        # file only appears when something actually failed.
        beside = out.with_name(f"{out.stem}_errored.csv")
        write(beside, errored)
        print(f"\n  {len(errored)} execution(s) AgentDojo abandoned, held out rather than scored.")
        print(f"  wrote {beside}, where the error column carries a value")


if __name__ == "__main__":
    main()
