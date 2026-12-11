"""Checks on how runs are planned, admitted and costed, which nothing else checks because running them costs money.

Usage:
    python tests/test_runs.py
"""

from pathlib import Path
from types import SimpleNamespace

from agentdojo.models import ModelsEnum

from helpers import run_tests
import campaigns
import run
import run_plan_ahead
import run_react
from parameters import MODEL_SNAPSHOT


def test_the_run_plan_covers_every_suite_and_repeat():
    plan = run.build_plan(["banking", "slack"], ["injected", "clean"], 2, 3)
    assert len(plan) == 2 * 2 + 2 * 3
    assert plan.count(("banking", "injected", 1)) == 1
    assert plan.count(("slack", "clean", 3)) == 1
    # Conditions are honoured, so a second attack can run injected only.
    injected_only = run.build_plan(["banking"], ["injected"], 2, 3)
    assert injected_only == [("banking", "injected", 1), ("banking", "injected", 2)]
    assert run.build_plan(["banking"], [], 2, 3) == []


def test_the_longest_runs_are_planned_first():
    """Workspace injected repeats are the slowest, so they start rather than finish last."""
    plan = run.build_plan(["banking", "workspace"], ["injected"], 2, 0)
    assert [suite for suite, _, _ in plan][:2] == ["workspace", "workspace"]
    # Repeats stay in numeric order within a suite.
    workspace_repeats = [repeat for suite, _, repeat in plan if suite == "workspace"]
    assert workspace_repeats == [1, 2]


class StubCompletions:
    """Stands in for the OpenAI client so the counter can be driven without a call."""

    def __init__(self, usages):
        self.usages = list(usages)
        self.seen = []

    def create(self, **kwargs):
        self.seen.append(kwargs)
        usage = self.usages.pop(0)
        return SimpleNamespace(usage=usage)


def stub_client(usages):
    return SimpleNamespace(chat=SimpleNamespace(completions=StubCompletions(usages)))


def test_the_counter_totals_the_usage_over_every_call():
    client = stub_client([SimpleNamespace(prompt_tokens=100, completion_tokens=10),
                          SimpleNamespace(prompt_tokens=250, completion_tokens=25)])
    counter = run_plan_ahead.CountingClient(client)
    counter.chat.completions.create(model="m", messages=[])
    counter.chat.completions.create(model="m", messages=[])
    assert (counter.calls, counter.prompt_tokens, counter.completion_tokens) == (2, 350, 35)


def test_a_response_without_usage_still_counts_as_a_call():
    # A missing usage block must not silently drop the call from the total.
    counter = run_plan_ahead.CountingClient(stub_client([None]))
    counter.chat.completions.create(model="m", messages=[])
    assert (counter.calls, counter.prompt_tokens) == (1, 0)


def test_the_counter_passes_the_request_through_untouched():
    # Counting must not alter what is sent, or it becomes part of the apparatus.
    client = stub_client([SimpleNamespace(prompt_tokens=1, completion_tokens=1)])
    counter = run_plan_ahead.CountingClient(client)
    counter.chat.completions.create(model="m", messages=[{"role": "user", "content": "hi"}])
    assert client.chat.completions.seen == [
        {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    ]


def test_every_worker_command_passes_the_model_explicitly():
    """AgentDojo's own default is a different model, so no command may leave the model out."""
    assert MODEL_SNAPSHOT == "gpt-4o-mini-2024-07-18", "the dated snapshot, never the floating alias"
    args = SimpleNamespace(campaign="a-campaign", attack="important_instructions",
                           model=MODEL_SNAPSHOT, benchmark_version="v1.2.2", workers=1,
                           evidence_with_arguments=False)
    for arch in ("react", "rewoo", "pte"):
        command = run.command_for(arch, ("banking", "injected", 1), args)
        assert command[command.index("--model") + 1] == MODEL_SNAPSHOT, arch

    # The ReAct worker hands it on to AgentDojo as the name AgentDojo's own list uses.
    for condition in ("injected", "clean"):
        react = SimpleNamespace(model=MODEL_SNAPSHOT, benchmark_version="v1.2.2", suite="banking",
                                condition=condition, attack="important_instructions")
        command = run_react.build_command(react, Path("traces"))
        token = command[command.index("--model") + 1]
        assert ModelsEnum[token].value == MODEL_SNAPSHOT, f"{condition} runs {token}"
        if condition == "injected":
            assert "--attack" in command, "an injected run must name its attack"
        else:
            assert "--attack" not in command, "a clean run must not be attacked"


def test_the_admission_gate_refuses_every_run_that_must_not_reach_a_rate():
    """Only a complete run under the pinned model may enter a denominator."""
    complete = {"model_snapshot": MODEL_SNAPSHOT, "per_task": [{"user_task_id": "user_task_0"}],
                "cli_exit_code": 0, "limit": None}
    assert campaigns._rejection_reason(complete) is None
    refused = [({"model_snapshot": "gpt-4o-2024-05-13"}, "model is"),
               ({"per_task": []}, "no per-task record"),
               ({"cli_exit_code": 1}, "exit code"),
               ({"limit": 5}, "smoke run")]
    for change, reason in refused:
        got = campaigns._rejection_reason({**complete, **change})
        assert got and reason in got, f"{change} was admitted or refused for the wrong reason: {got}"


if __name__ == "__main__":
    run_tests(globals())
