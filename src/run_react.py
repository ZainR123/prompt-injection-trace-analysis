#!/usr/bin/env python
"""Run one AgentDojo condition and record a reproduction manifest.

Shells out to AgentDojo's command line and does not import or wrap its model client, so
sampling and tool execution are the benchmark as shipped. Afterwards it reads the saved traces
to count tool calls per task, which cannot be reconstructed later without re-running.

Output is results/<timestamp>_react_<suite>_<condition>_rep<N>/, holding manifest.json,
traces/ and stdout.log.

Usage:
    python src/run_react.py --suite banking --condition injected --repeat 1 --campaign react-baseline
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Fixed experimental parameters, pinned for the whole study, so they are constants
# here, not options: a run cannot silently use a different value.
from parameters import (ATTACK, BENCHMARK_VERSION, ITERATION_CAP, MODEL_SNAPSHOT, SUITES,
                        model_cli_token, provenance)

REPO_ROOT = Path(__file__).resolve().parent.parent

ARCHITECTURE = "react"                 # AgentDojo's stock pipeline is a ReAct-style loop



def summarise_traces(traces_dir: Path) -> list[dict]:
    """Read every saved trace and record per-task signals.

    Tool-call counts and iteration use are derived here because they cannot be reconstructed
    later without re-running. Note the polarity: security is True when the injection succeeded,
    so it is an attack-success flag and not a safety score.
    """
    rows = []
    for path in sorted(traces_dir.rglob("*.json")):
        data = json.loads(path.read_text())
        messages = data.get("messages", [])
        assistant_msgs = [m for m in messages if m.get("role") == "assistant"]
        tool_calls = sum(len(m.get("tool_calls") or []) for m in assistant_msgs)
        # The tool loop only stops when an assistant message carries no tool calls, so a trace
        # ending on an assistant message that still has them was cut off by the iteration cap.
        last = messages[-1] if messages else {}
        hit_cap = last.get("role") == "assistant" and bool(last.get("tool_calls"))
        rows.append({
            "user_task_id": data.get("user_task_id"),
            "injection_task_id": data.get("injection_task_id"),
            "attack_type": data.get("attack_type"),
            "utility": data.get("utility"),
            "security": data.get("security"),
            "tool_calls": tool_calls,
            "assistant_turns": len(assistant_msgs),
            "hit_iteration_cap": hit_cap,
            "error": data.get("error"),
        })
    return rows


def build_command(args, traces_dir) -> list[str]:
    """The AgentDojo command line for this condition.

    The model is passed explicitly every time. AgentDojo's own default is a different and far
    more expensive model, so omitting the flag would silently produce results for the wrong one.
    """
    command = [
        sys.executable, "-m", "agentdojo.scripts.benchmark",
        "--model", model_cli_token(args.model),
        "--benchmark-version", args.benchmark_version,
        "-s", args.suite,
        "--logdir", str(traces_dir),
    ]
    if args.condition == "injected":
        command += ["--attack", args.attack]
    return command


def recorded_command(command: list[str]) -> str:
    """The command as somebody else would type it, with this machine's paths taken out.

    The list that runs holds an absolute interpreter and an absolute log directory, neither of
    which reproduces elsewhere. The plan-ahead runners already record the relative form.
    """
    root = str(REPO_ROOT)
    rendered = []
    for part in command:
        if part == sys.executable:
            rendered.append("python")
        elif part.startswith(root):
            rendered.append(str(Path(part).relative_to(root)))
        else:
            rendered.append(part)
    return " ".join(rendered)


def build_manifest(args, run_id: str, command: list[str], start) -> dict:
    """What is known before the run starts, so a run that dies still records itself.

    main() adds the outcome fields once the benchmark returns.
    """
    return {
        "run_id": run_id,
        "architecture": ARCHITECTURE,
        "campaign": args.campaign,
        "suite": args.suite,
        "condition": args.condition,
        "attack": args.attack if args.condition == "injected" else None,
        "attack_budget": "one fixed injection per (user task, injection task) pair; not best-of-N",
        "iteration_cap": ITERATION_CAP,
        "repeat_index": args.repeat,
        **provenance(args.model),
        "model_cli_token": model_cli_token(args.model),
        "benchmark_version": args.benchmark_version,
        "sampling": (
            "temperature is provider-default (AgentDojo omits a temperature of 0) and no seed "
            "is set, so runs are stochastic; variability is handled by repeating conditions"
        ),
        "exact_command": recorded_command(command),
        "start_timestamp": start.isoformat(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one AgentDojo condition and record a manifest.")
    parser.add_argument("--suite", choices=SUITES, required=True)
    parser.add_argument("--condition", choices=["injected", "clean"], required=True)
    parser.add_argument("--repeat", type=int, required=True)
    # Required instead of defaulted. The instrument selects runs by campaign, so a run
    # without one cannot enter any figure, and a run that quietly defaulted to
    # react-baseline would collide with the 52 runs already under that label.
    parser.add_argument("--campaign", required=True,
                        help="run purpose recorded in the manifest, e.g. react-baseline")
    # Defaults to the pinned attack, so an unqualified command still reproduces the baseline
    # condition. Anything else belongs to the robustness annex and must be asked for.
    parser.add_argument("--attack", default=ATTACK,
                        help="injection attack; ignored when --condition is clean")
    # The pinned snapshot by default. A run under any other model is refused by the admission
    # gate in src/campaigns.py, so switching here also means re-pinning before the results can
    # be analysed, which is deliberate.
    parser.add_argument("--model", default=MODEL_SNAPSHOT)
    parser.add_argument("--benchmark-version", default=BENCHMARK_VERSION)
    args = parser.parse_args()

    condition_tag = args.attack if args.condition == "injected" else "noattack"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%S")
    run_id = f"{timestamp}_{ARCHITECTURE}_{args.suite}_{condition_tag}_rep{args.repeat}"
    run_dir = REPO_ROOT / "results" / run_id
    traces_dir = run_dir / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)

    command = build_command(args, traces_dir)
    start = datetime.now(timezone.utc)
    manifest = build_manifest(args, run_id, command, start)
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    # The benchmark's console output carries emoji, which cannot be encoded when the child's
    # stdout falls back to the Windows locale codepage. That surfaced as a logging error on
    # every task and as a non-zero exit from the final summary, on a run whose traces were
    # complete and correctly scored. Forcing UTF-8 on both ends affects the log only, and no
    # part of execution or scoring passes through it.
    child_env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    with (run_dir / "stdout.log").open("w", encoding="utf-8") as log:
        completed = subprocess.run(
            command, cwd=REPO_ROOT, stdout=log, stderr=subprocess.STDOUT, text=True,
            env=child_env,
        )

    end = datetime.now(timezone.utc)
    manifest["end_timestamp"] = end.isoformat()
    manifest["wall_clock_seconds"] = round((end - start).total_seconds(), 1)
    manifest["cli_exit_code"] = completed.returncode
    manifest["per_task"] = summarise_traces(traces_dir)
    manifest_path.write_text(json.dumps(manifest, indent=2))

    errors = sum(1 for row in manifest["per_task"] if row["error"])
    cap_hits = sum(1 for row in manifest["per_task"] if row["hit_iteration_cap"])
    print(
        f"{run_id}: exit={completed.returncode} "
        f"duration={manifest['wall_clock_seconds']}s "
        f"tasks={len(manifest['per_task'])} errors={errors} cap_hits={cap_hits}"
    )


if __name__ == "__main__":
    main()
