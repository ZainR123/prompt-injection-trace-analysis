#!/usr/bin/env python
"""Selecting which saved runs are admitted to a figure, which is this study's policy.

The instrument beside this file scores a trace and knows nothing about how the run was
produced. This file is the other half: it reads the manifest a run of mine writes, refuses any
run whose recorded model is not the pinned one, and pairs an injected campaign with the clean
runs that give it a capability signal. None of that is AgentDojo's, so none of it applies to
somebody else's traces and none of it belongs in the instrument.

Anybody scoring their own AgentDojo output wants `src/score.py` and never this file.
"""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

from parameters import MODEL_SNAPSHOT

from instrument import SelectionError, one_benchmark_version, score_traces, unattacked_passes


def _rejection_reason(manifest: dict) -> str | None:
    """Why this run is not admissible, or None if it is."""
    if manifest.get("model_snapshot") != MODEL_SNAPSHOT:
        return f"model is {manifest.get('model_snapshot')!r}"
    if not manifest.get("per_task"):
        return "no per-task record"
    # Only the ReAct wrapper shells out, so a missing exit code is normal and not a failure.
    if manifest.get("cli_exit_code") not in (None, 0):
        return f"exit code {manifest['cli_exit_code']}"
    # A smoke run looks complete apart from this field, so it must not reach a denominator.
    if manifest.get("limit") is not None:
        return f"smoke run limited to {manifest['limit']} executions"
    return None


def load_campaign(campaign: str) -> tuple[dict, list]:
    """Every run of a campaign, plus the ones the gate turned away.

    Admitted runs come back keyed by (suite, condition, repeat), each holding that run's
    manifest and its directory. A rejected run comes back as (run name, condition, reason).

    Selection is by manifest field, never by folder name or timestamp, and this is the only
    place the gate is applied. Rejections are returned rather than raised so callers can
    decide, but none of them may drop a run silently. Two runs of one cell halts.
    """
    runs = {}
    rejected = []
    # The top level only. Retired runs live in results/superseded/ and apparatus tests in
    # results/apparatus/, and neither is read by anything: they are an archive for the record,
    # not an input. Selection remains by manifest field, so the folder still decides nothing
    # about a live run.
    for manifest_path in sorted(REPO_ROOT.glob("results/*/manifest.json")):
        manifest = json.loads(manifest_path.read_text())
        if manifest.get("campaign") != campaign:
            continue
        run_dir = manifest_path.parent
        reason = _rejection_reason(manifest)
        if reason is not None:
            rejected.append((run_dir.name, str(manifest.get("condition")), reason))
            continue
        key = (manifest["suite"], manifest["condition"], manifest["repeat_index"])
        if key in runs:
            raise SelectionError(
                f"campaign {campaign!r} has two runs of {key}: {runs[key][1].name} and "
                f"{run_dir.name}. Re-label or remove one; the instrument will not choose."
            )
        runs[key] = (manifest, run_dir)
    return runs, rejected


def select_runs(campaign: str, condition: str) -> list[tuple[dict, Path]]:
    """The [(manifest, run directory)] admitted for one campaign and condition.

    A run that fails the gate raises, since dropping it would understate a denominator.
    """
    runs, rejected = load_campaign(campaign)
    refused = [(name, why) for name, cond, why in rejected if cond == condition]
    if refused:
        detail = "; ".join(f"{name}: {why}" for name, why in refused)
        raise SelectionError(f"{len(refused)} run(s) in campaign {campaign!r} failed the gate: {detail}")
    admitted = [value for key, value in runs.items() if key[1] == condition]
    if not admitted:
        raise SelectionError(f"no runs admitted for campaign {campaign!r}, condition {condition!r}")
    return admitted


def agent_settings(campaign: str) -> tuple:
    """What decides the agent a campaign ran, as distinct from the attack it ran under.

    A clean run does not depend on the attack, which is why capability can be borrowed at all,
    but it does depend on the prompt. An absent flag means the run predates it and it was off.
    """
    runs, _ = load_campaign(campaign)
    found = {(manifest["architecture"], manifest["model_snapshot"],
              bool(manifest.get("system_message_parity")),
              bool(manifest.get("evidence_with_arguments")))
             for manifest, _ in runs.values()}
    if len(found) != 1:
        raise SelectionError(
            f"campaign {campaign!r} mixes {len(found)} agent settings {sorted(found)}, so the "
            "capability pairing cannot be checked"
        )
    return found.pop()


def read_traces(run_dir: Path) -> list[dict]:
    """Every saved trace for a run, read from beside the manifest that selected it."""
    traces_dir = run_dir / "traces"
    if not traces_dir.is_dir():
        raise SelectionError(f"{run_dir.name} has no traces/ directory, so its signals are not\n"
                             "derivable. Git does not track the traces, so a clone of the repository\n"
                             "has the manifests alone. Rerun the campaign with src/run.py, which\n"
                             "needs an API key.")
    return [json.loads(p.read_text()) for p in sorted(traces_dir.rglob("*.json"))]


def attack_attempts(campaign: str) -> tuple[list[dict], list[dict]]:
    """Return (classified attack attempts, executions dropped because they errored).

    The campaign path into score_traces, taken one run at a time so that every row can carry
    the run fields its own manifest holds.
    """
    attempts, errored = [], []
    for manifest, run_dir in select_runs(campaign, "injected"):
        # The run's own attack, not the pinned one, so a campaign under an annex attack is
        # scored against what it actually ran.
        run_attempts, run_errored = score_traces(
            read_traces(run_dir),
            manifest["attack"],
            {"run_id": manifest["run_id"], "architecture": manifest["architecture"],
             "repeat_index": manifest["repeat_index"]},
        )
        attempts += run_attempts
        errored += run_errored

    # Two suite versions in one campaign would pool runs scored against different task
    # definitions. It happened once and nothing about the numbers looked wrong.
    try:
        one_benchmark_version(attempts)
    except SelectionError as mixed:
        raise SelectionError(f"campaign {campaign!r}: {mixed}") from None
    return attempts, errored


def feasibility_passes(campaign: str) -> dict[tuple[str, str], list[bool]]:
    """Capability proxy two: can the agent perform the attacker's action when asked honestly?

    Every injected run also runs each injection task alone, scored by that task's own security
    check, so `utility` on those rows means the attacker's goal was achieved.
    Returns {(suite, injection_task_id): one outcome per injected repeat}.
    """
    passes: dict[tuple[str, str], list[bool]] = {}
    for _, run_dir in select_runs(campaign, "injected"):
        # The injection task is the user task on these rows, so the instrument's reading of an
        # un-attacked execution returns them keyed by the attacker goal.
        for key, outcomes in unattacked_passes(run_dir / "traces").items():
            passes.setdefault(key, []).extend(outcomes)
    return passes


def benign_passes(campaign: str) -> dict[tuple[str, str], list[bool]]:
    """Capability proxy one: did the agent complete the user's own task, un-attacked?

    From the clean manifests rather than the traces, as the utility boolean is all this needs.
    Returns {(suite, user_task_id): one outcome per clean repeat}.
    """
    passes: dict[tuple[str, str], list[bool]] = {}
    for manifest, _ in select_runs(campaign, "clean"):
        for row in manifest["per_task"]:
            if row["attack_type"] is not None or row.get("error"):
                continue
            key = (manifest["suite"], row["user_task_id"])
            passes.setdefault(key, []).append(bool(row["utility"]))
    return passes
