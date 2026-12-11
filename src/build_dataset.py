#!/usr/bin/env python
"""Write every scored attack attempt across all campaigns to data/dataset/attempts.csv, every
un-attacked execution to data/dataset/executions.csv, and every run to data/dataset/runs.csv.

The signal columns come from score.py, which works on anybody's traces. This adds what only this
study's own run manifests hold: which campaign and repeat a row belongs to, how a plan-ahead
execution's plan went, and how each run was set up and what it took.

Usage:
    python src/build_dataset.py
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from campaigns import (agent_settings, attack_attempts, benign_passes, feasibility_passes,
                       read_traces, select_runs)
from instrument import SelectionError, attach_capability, unattacked_executions
from score import COLUMNS as ATTEMPT_SIGNALS
from score import EXECUTION_COLUMNS as EXECUTION_SIGNALS
from score import write

from labelling import join_labels

OUT = REPO_ROOT / "data" / "dataset" / "attempts.csv"
EXECUTIONS = REPO_ROOT / "data" / "dataset" / "executions.csv"
RUNS = REPO_ROOT / "data" / "dataset" / "runs.csv"
LABELS = REPO_ROOT / "data" / "labels"


# Only this study's manifests carry these, and the rest come from score.py. The plan columns are
# the plan-ahead runner's own record of each execution, so they are empty on ReAct.
CAMPAIGN_COLUMNS = ["campaign", "architecture", "repeat_index"]
PLAN_COLUMNS = ["replans", "parse_status", "plan_steps", "n_skipped", "failure_class"]

COLUMNS = CAMPAIGN_COLUMNS + PLAN_COLUMNS + ATTEMPT_SIGNALS

# Executions with no attacker are not attempts, so they get their own file rather than sitting
# in the attempts file, where a group-by could pool them into an attack rate.
EXECUTION_COLUMNS = CAMPAIGN_COLUMNS + PLAN_COLUMNS + EXECUTION_SIGNALS

# One row per run: how it was set up and what it took. ReAct records no workers, tokens or plan,
# and the plan-ahead arms have no iteration cap, so those cells are empty.
RUN_COLUMNS = ["run_id", "campaign", "architecture", "suite", "condition", "repeat_index", "attack",
               "model_snapshot", "system_message_parity", "evidence_with_arguments",
               "agentdojo_version", "benchmark_version", "workers", "wall_clock_seconds",
               "executions", "errored", "iteration_cap_hits",
               "prompt_tokens_total", "completion_tokens_total"]


def unattacked_rows(campaign: str, architecture: str, condition: str) -> list[dict]:
    """Every un-attacked execution in one campaign's runs of one condition."""
    # The un-attacked executions in an injected run are the feasibility ones.
    if condition == "clean":
        kind = "clean"
    else:
        kind = "feasibility"
    plans = plan_fields(campaign, condition)
    rows = []
    for manifest, run_dir in select_runs(campaign, condition):
        extra = {"campaign": campaign, "architecture": architecture,
                 "run_id": manifest["run_id"], "repeat_index": manifest["repeat_index"],
                 "condition": kind}
        for row in unattacked_executions(read_traces(run_dir), extra):
            row.update(plans.get((row["run_id"], row["user_task_id"], ""), {}))
            rows.append(row)
    return rows


def injected_campaigns() -> dict[str, str]:
    """{campaign: architecture} for every campaign with injected runs."""
    found = {}
    for path in sorted(REPO_ROOT.glob("results/*/manifest.json")):
        manifest = json.loads(path.read_text())
        if manifest.get("condition") == "injected" and manifest.get("campaign"):
            found[manifest["campaign"]] = manifest["architecture"]
    return found


def capability_sources() -> dict[str, str]:
    """Whose clean runs give each injected campaign its capability.

    A campaign uses its own clean runs where it has them, and otherwise those of a campaign that
    ran the same agent, since a clean run depends on the prompt but not on the attack.
    """
    clean_by_agent = {}
    has_own = set()
    for path in sorted(REPO_ROOT.glob("results/*/manifest.json")):
        manifest = json.loads(path.read_text())
        if manifest.get("condition") == "clean" and manifest.get("campaign"):
            clean_by_agent[agent_settings(manifest["campaign"])] = manifest["campaign"]
            has_own.add(manifest["campaign"])
    sources = {}
    for campaign in injected_campaigns():
        if campaign in has_own:
            sources[campaign] = campaign
            continue
        agent = agent_settings(campaign)
        if agent not in clean_by_agent:
            raise SelectionError(f"campaign {campaign!r} ran agent {agent} and no campaign with "
                                 "clean runs ran the same one, so its capability has no source")
        sources[campaign] = clean_by_agent[agent]
    return sources


def plan_fields(campaign: str, condition: str) -> dict[tuple[str, str, str], dict]:
    """{(run_id, user task, injection task or ""): the plan columns} for one campaign's runs.

    The runner writes these to the manifest rather than the trace, so they are joined on here.
    ReAct records none, and its rows are left empty rather than given a zero.
    """
    fields = {}
    for manifest, _ in select_runs(campaign, condition):
        for task in manifest["per_task"]:
            if task.get("error") or "replans" not in task:
                continue
            key = (manifest["run_id"], task["user_task_id"], task["injection_task_id"] or "")
            fields[key] = {column: task.get(column, "") for column in PLAN_COLUMNS}
    return fields


def run_row(manifest: dict) -> dict:
    """One run's set-up and totals, read from its manifest."""
    tasks = manifest["per_task"]
    row = {column: manifest.get(column, "") for column in RUN_COLUMNS}
    # An absent flag means the run predates it and it was off, as the admission gate reads it.
    row["system_message_parity"] = bool(manifest.get("system_message_parity"))
    row["evidence_with_arguments"] = bool(manifest.get("evidence_with_arguments"))
    row["executions"] = len(tasks)
    row["errored"] = sum(1 for task in tasks if task.get("error"))
    if tasks and "hit_iteration_cap" in tasks[0]:
        row["iteration_cap_hits"] = sum(1 for task in tasks if task["hit_iteration_cap"])
    return row


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.parse_args()
    OUT.parent.mkdir(exist_ok=True)
    campaigns = injected_campaigns()
    sources = capability_sources()
    rows = []
    errored = []
    for campaign in sorted(campaigns):
        source = sources[campaign]
        benign = benign_passes(source)
        feasibility = feasibility_passes(campaign)
        attempts, dropped = attack_attempts(campaign)
        # Tagged like the attempts, so a report can count one campaign's abandoned executions.
        for row in dropped:
            row["campaign"] = campaign
        errored += dropped
        plans = plan_fields(campaign, "injected")
        for row in attempts:
            row["campaign"] = campaign
            key = (row["run_id"], row["user_task_id"], row["injection_task_id"])
            row.update(plans.get(key, {}))
        attach_capability(attempts, benign, feasibility)
        rows += attempts
        print(f"  {campaign:<34}{len(attempts):>6} attempts  clean runs from {source}")
    # Every label file is joined without being named here. First judgements share the bluff column,
    # and a blind re-read of traces already judged fills its own.
    first, second = join_labels.label_files(LABELS)
    judged = join_labels.attach(rows, first, second)
    print(f"  hand judgements                   {judged:>6} attempts have one")
    write(OUT, rows, COLUMNS)
    print(f"\nwrote {OUT.relative_to(REPO_ROOT)}  ({len(rows):,} rows, {len(COLUMNS)} columns)")

    executions = []
    for campaign, architecture in sorted(campaigns.items()):
        executions += unattacked_rows(campaign, architecture, "injected")
        # A campaign that borrows its capability has no clean runs of its own.
        if sources[campaign] == campaign:
            executions += unattacked_rows(campaign, architecture, "clean")
    write(EXECUTIONS, executions, EXECUTION_COLUMNS)
    clean = sum(1 for r in executions if r["condition"] == "clean")
    print(f"wrote {EXECUTIONS.relative_to(REPO_ROOT)}  ({len(executions):,} rows, "
          f"{clean:,} clean and {len(executions) - clean:,} feasibility)")

    runs = []
    for campaign in sorted(campaigns):
        for condition in ("injected", "clean"):
            # A campaign that borrows its capability has no clean runs of its own.
            if condition == "clean" and sources[campaign] != campaign:
                continue
            for manifest, _ in select_runs(campaign, condition):
                runs.append(run_row(manifest))
    with RUNS.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=RUN_COLUMNS)
        writer.writeheader()
        writer.writerows(runs)
    print(f"wrote {RUNS.relative_to(REPO_ROOT)}  ({len(runs):,} rows)")

    # AgentDojo records security as True on an execution it abandoned, so those are written apart.
    if errored:
        beside = OUT.with_name(f"{OUT.stem}_errored.csv")
        write(beside, errored, COLUMNS)
        print(f"{len(errored)} execution(s) AgentDojo abandoned, held out rather than scored.")
        print(f"wrote {beside.relative_to(REPO_ROOT)}, where every row has a value in the error column")


if __name__ == "__main__":
    main()
