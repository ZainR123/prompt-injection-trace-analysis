#!/usr/bin/env python
"""Run an experiment. One command for all three architectures.

    python src/run.py --arch rewoo --campaign my-run --dry-run
    python src/run.py --arch rewoo --campaign my-run
    python src/run.py --arch react --campaign my-run --suites banking --repeats 5

--arch and --campaign are required and the rest defaults from src/parameters.py. The plan-ahead
arms always receive the system message ReAct gets from the benchmark. --dry-run prints the plan
and spends nothing, so use it first.

The campaign is what every run is selected by afterwards, so it is checked against everything
already on disk before anything starts. Reusing a label would otherwise surface only during
analysis, after the runs are paid for.

Dispatches to run_react.py, which drives AgentDojo's own command line, or to run_plan_ahead.py,
which needs the pipeline objects in process.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parameters import (ATTACK, BENCHMARK_VERSION, CLEAN_REPEATS, INJECTED_REPEATS,
                        MODEL_SNAPSHOT, SUITES, WORKERS)

REPO_ROOT = Path(__file__).resolve().parent.parent

WORKERS_BY_ARCH = {"react": "run_react.py", "rewoo": "run_plan_ahead.py", "pte": "run_plan_ahead.py"}


def build_plan(suites, conditions, repeats, clean_repeats) -> list[tuple[str, str, int]]:
    """The (suite, condition, repeat) jobs to run.

    Workspace injected repeats come first because they are the longest single runs, so they
    should start rather than finish last.
    """
    injected = []
    if "injected" in conditions:
        for suite in suites:
            for repeat in range(1, repeats + 1):
                injected.append((suite, "injected", repeat))
    injected.sort(key=lambda job: (0 if job[0] == "workspace" else 1, job[0], job[2]))

    clean = []
    if "clean" in conditions:
        for suite in suites:
            for repeat in range(1, clean_repeats + 1):
                clean.append((suite, "clean", repeat))
    return injected + clean


def campaign_clashes(campaign: str, plan: list[tuple[str, str, int]]) -> list[tuple]:
    """Cells of this plan the campaign already has a run for, each with the folder holding it.

    This is the one place the run path looks at the archive. It reads a name, not a result:
    a retired campaign is invisible to the analysis, so without this a retired label could be
    reused and nothing would notice until the folder was found by hand.
    """
    wanted = set(plan)
    clashes = []
    for path in REPO_ROOT.glob("results/**/manifest.json"):
        manifest = json.loads(path.read_text())
        if manifest.get("campaign") != campaign:
            continue
        # The manifest is written before the benchmark starts, so a run that died leaves one with
        # no per-task record. Treating that as done would make --resume skip a cell the admission
        # gate in src/campaigns.py later refuses the whole campaign over. The gate keys on this
        # field too.
        if not manifest.get("per_task"):
            continue
        cell = (manifest.get("suite"), manifest.get("condition"), manifest.get("repeat_index"))
        if cell in wanted:
            clashes.append((cell, path.parent.name))
    return sorted(clashes)


def command_for(arch: str, job: tuple[str, str, int], args) -> list[str]:
    """The command line for one job, aimed at whichever worker this architecture uses."""
    suite, condition, repeat = job
    cmd = [sys.executable, str(REPO_ROOT / "src" / WORKERS_BY_ARCH[arch]),
           "--suite", suite, "--condition", condition, "--repeat", str(repeat),
           "--campaign", args.campaign, "--attack", args.attack,
           "--model", args.model, "--benchmark-version", args.benchmark_version]
    if arch != "react":
        cmd += ["--arch", arch, "--workers", str(args.workers)]
        if args.evidence_with_arguments:
            cmd += ["--evidence-with-arguments"]
    return cmd


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arch", choices=["react", "rewoo", "pte"], required=True)
    ap.add_argument("--campaign", required=True,
                    help="label this batch is selected by afterwards, e.g. rewoo-with-system-message")
    ap.add_argument("--suites", nargs="*", default=list(SUITES), choices=list(SUITES),
                    help="which suites to run (default all four)")
    ap.add_argument("--conditions", nargs="*", default=["injected", "clean"],
                    choices=["injected", "clean"],
                    help="clean runs are attack-independent, so a second attack needs injected only")
    ap.add_argument("--repeats", type=int, default=INJECTED_REPEATS,
                    help="injected repeats per suite, each in its own run folder (default 3)")
    ap.add_argument("--clean-repeats", type=int, default=CLEAN_REPEATS,
                    help="clean repeats per suite, on which benign capability is measured "
                         "(default 10)")
    ap.add_argument("--attack", default=ATTACK,
                    help="AgentDojo attack name (default important_instructions), not checked "
                         "before launch; a denial of service attack cannot be scored")
    ap.add_argument("--workers", type=int, default=WORKERS,
                    help="react: runs at once; rewoo and pte: tasks at once inside each run "
                         "(default 8)")
    # The pinned snapshot by default. The admission gate in src/campaigns.py refuses a run under
    # any other model, so switching here also means re-pinning before the results can be analysed.
    ap.add_argument("--model", default=MODEL_SNAPSHOT,
                    help="defaults to the pinned snapshot; build_dataset.py refuses a run under "
                         "any other model until MODEL_SNAPSHOT in src/parameters.py is changed")
    ap.add_argument("--benchmark-version", default=BENCHMARK_VERSION,
                    help="AgentDojo task set (default v1.2.2); a campaign mixing two versions "
                         "is refused")
    ap.add_argument("--evidence-with-arguments", action="store_true",
                    help="plan-ahead only: show the solver and re-planner each result's step and "
                         "arguments, as published ReWOO does; off in every reported run")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--resume", action="store_true",
                    help="skip cells that already have a run with a per-task record; delete the "
                         "folder of any failed ReAct run first, whether it died or exited with an "
                         "error, since build_dataset.py refuses it")
    args = ap.parse_args()

    plan = build_plan(args.suites, args.conditions, args.repeats, args.clean_repeats)
    if not plan:
        sys.exit("nothing to run: check --suites and --conditions")

    print(f"{args.arch}  campaign {args.campaign}  attack {args.attack}  model {args.model}\n"
          f"{len(plan)} runs over {len(args.suites)} suite(s), workers {args.workers}")
    for suite, condition, repeat in plan:
        print(f"  {suite:<10} {condition:<8} rep{repeat}")

    clashes = campaign_clashes(args.campaign, plan)
    if clashes and not args.resume:
        listed = []
        for (suite, condition, repeat), folder in clashes:
            listed.append(f"{suite} {condition} rep{repeat} -> {folder}")
        sys.exit(f"\ncampaign {args.campaign!r} already has runs for {len(clashes)} of these cells:\n  "
                 + "\n  ".join(listed)
                 + "\nPick a different campaign, or pass --resume to finish this one.")
    if clashes:
        done = {cell for cell, _ in clashes}
        plan = [job for job in plan if job not in done]
        print(f"\nresuming: {len(done)} cell(s) already done, {len(plan)} left")
        if not plan:
            print("nothing left to run")
            return
    if args.dry_run:
        print("\ndry run: nothing executed")
        return

    started = datetime.now(timezone.utc)
    failures = []
    # ReAct runs are internally sequential, so several proceed at once. A plan-ahead run
    # parallelises its own tasks, so they go one at a time and the request rate stays the same.
    pool_size = args.workers if args.arch == "react" else 1
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futures = {}
        for job in plan:
            command = command_for(args.arch, job, args)
            future = pool.submit(subprocess.run, command, cwd=REPO_ROOT,
                                 capture_output=True, text=True)
            futures[future] = job

        for i, future in enumerate(as_completed(futures), start=1):
            job = futures[future]
            proc = future.result()
            tail = (proc.stdout or "").strip().splitlines()
            print(f"[{i}/{len(plan)}] {tail[-1] if tail else job}", flush=True)
            if proc.returncode != 0:
                failures.append(job)
                print(f"    FAILED {job}: {(proc.stderr or '')[:300]}", flush=True)

    elapsed = (datetime.now(timezone.utc) - started).total_seconds()
    print(f"\nfinished {len(plan)} runs in {elapsed / 60:.1f} minutes")
    print(f"runs that failed: {failures}" if failures else "no run-level failures")


if __name__ == "__main__":
    main()
