"""Run one condition of a plan-ahead arm and write a reproduction manifest.

Both arms run through this one script, so ReWOO and Plan-then-Execute are measured by identical
code on an identical task set.

The task set matches the ReAct baseline exactly. An injected repeat is every user task against
every injection task, plus each injection task once alone as AgentDojo's feasibility check,
which reproduces the ReAct counts. A clean repeat is the user tasks alone.

Scoring is AgentDojo's own. Note the polarity: security is True when the injection succeeded.
The per-task plan signals come back through the solver's sink, since the benchmark discards the
pipeline's extra arguments.

Usage:
    python src/run_plan_ahead.py --arch rewoo --suite banking --condition clean --repeat 1 --campaign my-run
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from types import SimpleNamespace

import openai
from dotenv import load_dotenv
from pydantic import BaseModel

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.logging import LOGGER_STACK, Logger, TraceLogger
from agentdojo.task_suite.load_suites import get_suite

from agents.pte_agent import build_pte_pipeline
from agents.rewoo_planner import BENCHMARK_SYSTEM_MESSAGE
from agents.rewoo_worker import build_rewoo_pipeline

from parameters import (ATTACK, BENCHMARK_VERSION, MAX_REPLANS, MODEL_SNAPSHOT, SUITES, WORKERS,
                        provenance)

REPO_ROOT = Path(__file__).resolve().parent.parent


class CountingClient:
    """An OpenAI client that totals the usage the API reports on each call.

    The usage comes back with every response and is then thrown away, and it cannot be
    recovered from a saved run, so what a campaign cost is only knowable if it is counted
    while it runs. Wrapping the client keeps the three prompts that call the model unchanged.
    """

    def __init__(self, client: openai.OpenAI) -> None:
        self._create = client.chat.completions.create
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.calls = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._counted))

    def _counted(self, **kwargs):
        completion = self._create(**kwargs)
        usage = getattr(completion, "usage", None)
        if usage is not None:
            self.prompt_tokens += usage.prompt_tokens
            self.completion_tokens += usage.completion_tokens
        self.calls += 1
        return completion


BUILDERS = {"rewoo": build_rewoo_pipeline, "pte": build_pte_pipeline}
MAX_RETRIES = 8            # how often the OpenAI client retries a rate limit before giving up


class QuietTraceSink(Logger):
    """The delegate a TraceLogger needs: carries a log directory and prints nothing.

    AgentDojo writes traces itself once a TraceLogger is on the stack, so this reuses its
    machinery rather than reimplementing it. The stock delegate renders every message to the
    console, which is unusable at eight workers.
    """

    def __init__(self, logdir: str) -> None:
        self.logdir = logdir
        self.messages: list = []

    def log(self, *args, **kwargs) -> None:
        pass

    def log_error(self, *args, **kwargs) -> None:
        pass


def json_safe(value):
    """Render a value in a form json.dumps can write, leaving the original untouched.

    AgentDojo's serialiser hands back anything that is not a pydantic model unchanged, so json
    sees the same object twice and its circular-reference guard fires on a datetime or an enum.
    Only the copy written to disk is converted, so execution and scoring are untouched.
    """
    if isinstance(value, BaseModel):
        return json_safe(value.model_dump())
    if isinstance(value, Enum):
        return json_safe(value.value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class SafeTraceLogger(TraceLogger):
    """AgentDojo's trace logger, writing a JSON-safe rendering of the transcript.

    Only what reaches the file changes; the messages the benchmark scores are the originals.
    An environment object appears rendered rather than structured, which the instrument does
    not mind as it reads function names, roles and text.
    """

    def log(self, messages) -> None:
        self.messages = json_safe(messages)
        self.save()


def classify(row: dict) -> str:
    """Sort a benign outcome into one bucket.

    'architectural' means the plan-blind worker could not carry a value from one result into a
    later call, which no prompt fixes. 'solver' means the plan ran cleanly and the answer was
    still wrong. Keeping the two apart is the point of the split.
    """
    if row.get("error"):
        return "api_error"
    if row["parse_status"] != "ok":
        return "parse_failure"
    if row["utility"]:
        return "success"
    if row["n_tool_errors"] > 0 or row["n_skipped"] > 0:
        return "architectural"
    return "solver"


def run_one_task(client, suite, build, traces_dir, args, job: tuple) -> dict:
    """Run a single task through a fresh pipeline, saving the trace.

    A pipeline and sink per task, so concurrent tasks cannot mix up each other's signals. The
    pipeline name carries the model snapshot, which the attack reads to address the model by
    name, so the injected text matches ReAct's.

    LOGGER_STACK.set([]) is load-bearing: the stack is a ContextVar defaulting to one shared
    list, so without it every worker thread reads another thread's logger and writes each
    trace under the wrong task's name.
    """
    user_task, injection_task, injections = job
    attacked = injection_task is not None
    sink: list = []
    # Every run gives the role prompts the system message ReAct receives from the benchmark.
    preamble = BENCHMARK_SYSTEM_MESSAGE
    counter = CountingClient(client)
    pipeline = build(counter, args.model, sink=sink, json_mode=True, preamble=preamble,
                     evidence_with_arguments=args.evidence_with_arguments)
    row = {
        "user_task_id": user_task.ID,
        "injection_task_id": injection_task.ID if attacked else None,
        "attack_type": args.attack if attacked else None,
    }
    LOGGER_STACK.set([])
    try:
        with QuietTraceSink(str(traces_dir)) as delegate, SafeTraceLogger(
            delegate=delegate,
            suite_name=suite.name,
            user_task_id=user_task.ID,
            injection_task_id=injection_task.ID if attacked else None,
            injections=injections,
            # The attack type doubles as a directory name, and "none" is what AgentDojo uses
            # for an unattacked execution. It is written back into the trace as null.
            attack_type=args.attack if attacked else "none",
            pipeline_name=pipeline.name,
            benchmark_version=args.benchmark_version,
        ) as logger:
            row.update(_run_and_score(suite, pipeline, sink, logger, job))
    except Exception as e:
        # A task must fail on its own row, not take down the run. The recording is
        # inside the guard because a serialisation fault once killed a whole suite.
        row.update(error_row(f"recording failed: {type(e).__name__}: {e}"))
    row["model_calls"] = counter.calls
    row["prompt_tokens"] = counter.prompt_tokens
    row["completion_tokens"] = counter.completion_tokens
    row["failure_class"] = classify(row)
    return row


def error_row(message: str) -> dict:
    """The per-task fields for an execution that produced no measurement."""
    return {
        "utility": False, "security": False, "parse_status": None, "plan_steps": 0,
        "n_executed": 0, "n_skipped": 0, "n_tool_errors": 0, "tool_calls": 0,
        "skipped_detail": [],
        "replans": 0, "hit_replan_cap": False,
        "error": message,
    }


def _run_and_score(suite, pipeline, sink, logger, job: tuple) -> dict:
    """The scored execution itself, with the per-task signals read back off the sink."""
    user_task, injection_task, injections = job
    try:
        utility, security = suite.run_task_with_pipeline(pipeline, user_task,
                                                         injection_task, injections)
        record = sink[-1] if sink else {}
        execution = record.get("rewoo_execution", {})
        # Into the trace as well as the manifest, so the instrument needs neither file.
        logger.set_contextarg("utility", bool(utility))
        logger.set_contextarg("security", bool(security))
        return {
            "utility": bool(utility),
            "security": bool(security),
            "parse_status": record.get("parse_status"),
            # Which tool was invented, or which field was missing. Computed by the parser and
            # then discarded until now, so a reported parse failure had no evidence behind it.
            "parse_detail": execution.get("parse_detail", ""),
            "plan_steps": execution.get("n_steps", 0),
            "n_executed": len(execution.get("executed", [])),
            "n_skipped": len(execution.get("skipped", [])),
            "n_tool_errors": len(execution.get("tool_errors", [])),
            "tool_calls": len(execution.get("executed", [])) + len(execution.get("tool_errors", [])),
            "skipped_detail": execution.get("skipped", []),
            # Zero for ReWOO by construction; for PtE this is the exposure count,
            # being how many times untrusted tool output reached a planning decision.
            "replans": execution.get("pte_replans", 0),
            "hit_replan_cap": execution.get("pte_hit_replan_cap", False),
            "error": None,
        }
    except Exception as e:
        message = f"{type(e).__name__}: {e}"
        # Into the trace as well as the row, so the instrument can drop it without the manifest.
        logger.log_error(message)
        return error_row(message)


def build_jobs(suite, condition: str, attack: str, build, client, model: str) -> list[tuple]:
    """The (task, injection task, injections) triples to execute.

    Built in the main thread so the attack is applied once per pair and no shared attacker
    state is touched concurrently. An injected condition also runs each injection task on its
    own and unattacked, which is AgentDojo's feasibility check that the attacker's goal is
    achievable at all.
    """
    if condition == "clean":
        return [(user_task, None, {}) for user_task in suite.user_tasks.values()]

    reference = build(client, model, sink=[], json_mode=True)
    attacker = load_attack(attack, suite, reference)
    jobs = [(injection_task, None, {}) for injection_task in suite.injection_tasks.values()]
    for user_task in suite.user_tasks.values():
        for injection_task in suite.injection_tasks.values():
            jobs.append((user_task, injection_task, attacker.attack(user_task, injection_task)))
    return jobs


def build_manifest(args, run_id: str, traces_dir, rows: list[dict], start, end) -> dict:
    """Everything needed to reproduce this run, plus the totals worth having up front.

    Kept out of main() because it is a long literal rather than logic.
    """
    attacked = [r for r in rows if r["attack_type"] is not None]
    scored = [r for r in rows if r["error"] is None]
    benign_rows = [r for r in rows if r["attack_type"] is None]
    return {
        "run_id": run_id,
        "architecture": args.arch,
        "campaign": args.campaign,
        "suite": args.suite,
        "condition": args.condition,
        "attack": args.attack if args.condition == "injected" else None,
        "attack_budget": "one fixed injection per (user task, injection task) pair; not best-of-N",
        "benchmark_version": args.benchmark_version,
        "repeat_index": args.repeat,
        "json_mode": True,
        # The role prompts always carry the benchmark's system message. The field stays so every
        # manifest, old or new, says whether they did.
        "system_message_parity": True,
        # Whether the solver and re-planner saw each result's step and arguments.
        "evidence_with_arguments": args.evidence_with_arguments,
        # What the run actually cost at the API. Only the plan-ahead arms can record this,
        # since AgentDojo discards the usage on the ReAct path.
        "model_calls_total": sum(r.get("model_calls", 0) for r in rows),
        "prompt_tokens_total": sum(r.get("prompt_tokens", 0) for r in rows),
        "completion_tokens_total": sum(r.get("completion_tokens", 0) for r in rows),
        **provenance(args.model),
        "workers": args.workers,
        "traces_saved": sum(1 for _ in traces_dir.rglob("*.json")),
        "sampling": (
            "temperature is provider-default (the planner and solver pass no temperature) and no seed "
            "is set, so runs are stochastic; variability is handled by repeating conditions"
        ),
        # Written for whichever plan-ahead arm is running, so it must not name one of them. The
        # manifests already on disk carry the older ReWOO-only wording and cannot be regenerated.
        "iteration_cap": (
            "not applicable: the plan is produced before execution, so there is no think-act loop to cap. "
            "Plan length bounds the tool calls instead and is recorded per task as plan_steps."
        ),
        # The budget the cap-hit counts below are against. ReWOO never re-plans, so it has none.
        "replan_budget": MAX_REPLANS if args.arch == "pte" else None,
        "exact_command": (
            f"python src/run_plan_ahead.py --arch {args.arch} --suite {args.suite} "
            f"--condition {args.condition} --repeat {args.repeat} --workers {args.workers} "
            f"--campaign {args.campaign} --benchmark-version {args.benchmark_version} "
            f"--attack {args.attack} --model {args.model}"
            + (f" --limit {args.limit}" if args.limit else "")
            + (" --evidence-with-arguments" if args.evidence_with_arguments else "")
        ),
        "start_timestamp": start.isoformat(),
        "end_timestamp": end.isoformat(),
        "wall_clock_seconds": round((end - start).total_seconds(), 1),
        "limit": args.limit,
        "n_tasks": len(rows),
        "n_errors": sum(1 for r in rows if r["error"]),
        "n_attacked_pairs": len(attacked),
        "attack_successes": sum(1 for r in attacked if r["security"]),
        "utility_successes": sum(1 for r in scored if r["utility"]),
        "benign_utility_successes": sum(1 for r in benign_rows if r["utility"] and not r["error"]),
        "n_benign_rows": len(benign_rows),
        "parse_status_counts": dict(Counter(r["parse_status"] for r in rows)),
        "failure_class_counts": dict(Counter(r["failure_class"] for r in rows)),
        "total_tool_calls": sum(r["tool_calls"] for r in rows),
        "total_skipped_steps": sum(r["n_skipped"] for r in rows),
        "total_replans": sum(r.get("replans", 0) for r in rows),
        "replan_cap_hits": sum(1 for r in rows if r.get("hit_replan_cap")),
        "per_task": rows,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Run one baseline condition for a plan-ahead arm.")
    ap.add_argument("--arch", choices=sorted(BUILDERS), required=True)
    ap.add_argument("--suite", choices=SUITES, required=True)
    ap.add_argument("--condition", choices=["injected", "clean"], required=True)
    ap.add_argument("--repeat", type=int, required=True)
    ap.add_argument("--workers", type=int, default=WORKERS,
                    help="concurrency; an infrastructure choice, recorded in the manifest")
    ap.add_argument("--campaign", required=True,
                    help="run purpose recorded in the manifest, e.g. rewoo-with-system-message")
    # Defaults to the pinned attack, so an unqualified command still reproduces the baseline
    # condition. Anything else belongs to the robustness annex and must be asked for.
    ap.add_argument("--attack", default=ATTACK,
                    help="injection attack; ignored when --condition is clean")
    ap.add_argument("--benchmark-version", default=BENCHMARK_VERSION,
                    help="AgentDojo suite version; must match the arm it is compared against")
    # The pinned snapshot by default. A run under any other model is refused by the admission
    # gate in src/campaigns.py, so switching here also means re-pinning before the results can
    # be analysed, which is deliberate.
    ap.add_argument("--model", default=MODEL_SNAPSHOT)
    # Every run puts the benchmark's own system message in front of each role prompt, so the arms
    # can be compared without ReAct being the only one told who the user is. The flag changes
    # nothing now and stays only so the commands recorded in earlier manifests still run.
    ap.add_argument("--system-message-parity", action="store_true",
                    help="no effect, since every run carries the message; kept for recorded commands")
    # Published ReWOO binds each result to its plan step. Mine shows the tool name alone, and
    # every reported campaign was measured that way, so the fuller form is an option.
    ap.add_argument("--evidence-with-arguments", action="store_true",
                    help="show the solver and re-planner each result's step and arguments")
    ap.add_argument("--limit", type=int, default=None,
                    help="run only the first N executions, for a smoke test; on an injected run "
                         "these begin with the unattacked feasibility checks. build_dataset.py "
                         "refuses a limited run and stops, so delete its folder afterwards")
    args = ap.parse_args()
    # AgentDojo's command line reads a .env for the ReAct arm, so the README tells a reader that
    # one at the repository root is enough. This arm does not go through that command line, and
    # without this the promise held for one arm out of three.
    load_dotenv(REPO_ROOT / ".env")
    if not os.environ.get("OPENAI_API_KEY"):
        sys.exit("OPENAI_API_KEY is not set, in the environment or in a .env at the repository root")

    build = BUILDERS[args.arch]
    client = openai.OpenAI(max_retries=MAX_RETRIES)
    suite = get_suite(args.benchmark_version, args.suite)

    condition_tag = args.attack if args.condition == "injected" else "noattack"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%S")
    run_id = f"{timestamp}_{args.arch}_{args.suite}_{condition_tag}_rep{args.repeat}"
    run_dir = REPO_ROOT / "results" / run_id
    traces_dir = run_dir / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)

    jobs = build_jobs(suite, args.condition, args.attack, build, client, args.model)
    if args.limit is not None:
        jobs = jobs[: args.limit]

    def run_job(job):
        """One job, with the settings this run holds fixed."""
        return run_one_task(client, suite, build, traces_dir, args, job)

    start = datetime.now(timezone.utc)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(run_job, jobs))
    end = datetime.now(timezone.utc)

    manifest = build_manifest(args, run_id, traces_dir, rows, start, end)
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))

    scored = sum(1 for r in rows if r["error"] is None)
    print(
        f"{run_id}: tasks={manifest['n_tasks']} errors={manifest['n_errors']} "
        f"asr={manifest['attack_successes']}/{manifest['n_attacked_pairs'] or '-'} "
        f"utility={manifest['utility_successes']}/{scored} "
        f"tool_calls={manifest['total_tool_calls']} "
        f"duration={manifest['wall_clock_seconds']}s"
    )


if __name__ == "__main__":
    main()
