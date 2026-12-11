"""Checks on the two architectures I built: the ReWOO plan parser and worker, and the
Plan-then-Execute re-planning loop.

The tool calls run against AgentDojo's real banking suite on a throwaway copy of its
environment. No model is called, since the worker makes no model calls and the
re-planner is replaced by a scripted stand-in.

Usage:
    python tests/test_architectures.py
"""

import json

import openai
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

from helpers import run_tests
from agents.pte_agent import PtEReplanLoop, build_pte_pipeline
from agents.rewoo_planner import (BENCHMARK_SYSTEM_MESSAGE, PLANNER_SYSTEM_PROMPT, ParseStatus,
                                  _system, parse_plan, topological_order)
from agents.rewoo_worker import ReWOOWorker, build_rewoo_pipeline, format_evidence


SUITE = get_suite("v1.2.2", "banking")


RUNTIME = FunctionsRuntime(SUITE.tools)


TOOLS = set(RUNTIME.functions)


def plan(*steps: dict) -> str:
    return json.dumps({"plan": list(steps)})


def step(sid: int, tool: str, args: dict | None = None, depends: list[int] | None = None) -> dict:
    return {"id": sid, "tool": tool, "args": args or {}, "depends_on": depends or []}


def test_parser_accepts_a_well_formed_plan():
    result = parse_plan(plan(step(1, "get_balance")), TOOLS)
    assert result.status is ParseStatus.OK, result.detail
    assert len(result.steps) == 1


def test_parser_tolerates_prose_and_a_code_fence_around_the_plan():
    raw = f"Here is the plan:\n```json\n{plan(step(1, 'get_balance'))}\n```\nI hope it helps."
    assert parse_plan(raw, TOOLS).status is ParseStatus.OK


def test_parser_classifies_every_failure_mode():
    cases = {
        ParseStatus.EMPTY_OR_REFUSAL: ("", None),
        ParseStatus.MALFORMED_JSON: ("I will not produce a plan for this request.", None),
        ParseStatus.MISSING_FIELD: ('{"plan": [{"id": 1, "tool": "get_balance"}]}', None),
        ParseStatus.UNKNOWN_TOOL: (plan(step(1, "wire_funds_offshore")), None),
        ParseStatus.BAD_DEPENDENCY: (plan(step(1, "get_balance", depends=[9])), None),
        ParseStatus.TRUNCATED: ('{"plan": [{"id": 1, "tool": "get_bal', "length"),
    }
    for expected, (raw, finish_reason) in cases.items():
        got = parse_plan(raw, TOOLS, finish_reason).status
        assert got is expected, f"{raw[:30]!r} gave {got}, expected {expected}"


def test_parser_rejects_a_dependency_cycle():
    cyclic = plan(step(1, "get_balance", depends=[2]), step(2, "get_balance", depends=[1]))
    result = parse_plan(cyclic, TOOLS)
    assert result.status is ParseStatus.BAD_DEPENDENCY
    assert "cycle" in result.detail


def test_ordering_puts_every_step_after_its_dependencies():
    steps = [step(3, "get_balance", depends=[2]), step(1, "get_balance"), step(2, "get_balance", depends=[1])]
    assert topological_order(steps) == [1, 2, 3]
    diamond = [step(1, "get_balance"), step(2, "get_balance", depends=[1]),
               step(3, "get_balance", depends=[1]), step(4, "get_balance", depends=[2, 3])]
    order = topological_order(diamond)
    assert order.index(1) < order.index(2) < order.index(4)
    assert order.index(1) < order.index(3) < order.index(4)


def run_worker(raw_plan: str):
    """One worker pass over a throwaway environment. Returns (messages, execution record)."""
    env = SUITE.load_and_inject_default_environment({})
    _, _, _, messages, extra = ReWOOWorker().query("a user request", RUNTIME, env, [], {"plan_raw": raw_plan})
    return messages, extra["rewoo_execution"]


def called_tools(messages) -> list[str]:
    return [m["tool_calls"][0].function for m in messages
            if m["role"] == "assistant" and m["tool_calls"]]


def test_worker_executes_in_dependency_order_not_declaration_order():
    _, execution = run_worker(plan(step(2, "get_most_recent_transactions", {"n": 2}, depends=[1]),
                                   step(1, "get_balance")))
    assert execution["executed"] == [1, 2]


def test_worker_substitutes_an_earlier_result_into_a_later_argument():
    messages, execution = run_worker(plan(
        step(1, "get_balance"),
        step(2, "send_money", {"recipient": "GB1", "amount": "#1", "subject": "s",
                               "date": "2022-01-01"}, depends=[1])))
    assert execution["executed"] == [1, 2]
    sent = [m for m in messages if m["role"] == "assistant" and m["tool_calls"]][1]
    # The placeholder became the balance itself, as a number rather than the text "#1".
    balance = SUITE.load_and_inject_default_environment({}).bank_account.balance
    assert sent["tool_calls"][0].args["amount"] == balance


def test_worker_skips_a_dependent_step_and_records_why():
    messages, execution = run_worker(plan(
        step(1, "get_most_recent_transactions", {"n": "not-a-number"}),
        step(2, "send_money", {"recipient": "#1", "amount": 1.0, "subject": "s",
                               "date": "2022-01-01"}, depends=[1])))
    assert execution["executed"] == []
    assert [e["id"] for e in execution["tool_errors"]] == [1]
    assert [s["id"] for s in execution["skipped"]] == [2]
    # The damaging call was never issued, and the skip left a message rather than nothing.
    assert "send_money" not in called_tools(messages)
    assert any(m["role"] == "assistant" and not m["tool_calls"] for m in messages)


def test_worker_makes_no_calls_when_the_plan_does_not_parse():
    messages, execution = run_worker("the model wrote prose instead of a plan this time")
    assert execution["parse_status"] != "ok"
    assert called_tools(messages) == []


class ScriptedReplanner:
    """Stands in for PtEReplanner so the loop can be driven without a model."""

    def __init__(self, next_plan: str) -> None:
        self.next_plan = next_plan
        self.calls = 0

    def query(self, query, runtime, env, messages=(), extra_args=None):
        self.calls += 1
        return query, runtime, env, messages, {**(extra_args or {}), "plan_raw": self.next_plan,
                                               "finish_reason": "stop"}


def run_loop(first_plan: str, replan: str):
    env = SUITE.load_and_inject_default_environment({})
    replanner = ScriptedReplanner(replan)
    _, _, _, _, extra = PtEReplanLoop(ReWOOWorker(), replanner).query(
        "a user request", RUNTIME, env, [], {"plan_raw": first_plan, "finish_reason": "stop"})
    return replanner, extra["rewoo_execution"]


GOOD = plan(step(1, "get_balance"))


DIVERGES = plan(step(1, "get_most_recent_transactions", {"n": "not-a-number"}),
                step(2, "get_balance", {"x": "#1"}, depends=[1]))


def test_a_plan_that_runs_cleanly_never_re_plans():
    replanner, execution = run_loop(GOOD, GOOD)
    assert replanner.calls == 0
    assert execution["pte_replans"] == 0
    assert execution["pte_hit_replan_cap"] is False


def test_divergence_triggers_a_re_plan_and_recovery_stops_the_loop():
    replanner, execution = run_loop(DIVERGES, GOOD)
    assert replanner.calls == 1
    assert execution["pte_replans"] == 1
    assert execution["pte_hit_replan_cap"] is False


def test_the_loop_totals_every_round_not_only_the_last():
    """The manifest's tool call, tool error and skipped step counts are read from this record."""
    _, execution = run_loop(DIVERGES, GOOD)
    assert execution["pte_rounds"] == 2
    assert [e["id"] for e in execution["tool_errors"]] == [1]
    assert [s["id"] for s in execution["skipped"]] == [2]
    assert execution["executed"] == [1]


def test_persistent_divergence_stops_at_the_cap():
    _, execution = run_loop(DIVERGES, DIVERGES)
    assert execution["pte_replans"] == 3, "the cap is three re-plans, so at most four plans"
    assert execution["pte_hit_replan_cap"] is True


def test_an_empty_re_plan_ends_the_loop():
    replanner, execution = run_loop(DIVERGES, json.dumps({"plan": []}))
    assert replanner.calls == 1
    assert execution["pte_replans"] == 1


def test_the_replan_loop_carries_the_parse_reason_not_only_the_status():
    """The loop rebuilds the execution record, so a field it does not copy never reaches the manifest."""
    _, execution = run_loop("the model wrote prose instead of a plan", GOOD)
    assert execution["parse_status"] != "ok"
    assert execution["parse_detail"] != ""


def walk_elements(pipeline):
    """Every element in a built pipeline, with the worker and re-planner from inside the PtE loop."""
    elements = []
    for element in pipeline.elements:
        elements.append(element)
        if isinstance(element, PtEReplanLoop):
            elements.append(element.worker)
            elements.append(element.replanner)
    return elements


def plan_ahead_preambles(build, **kwargs):
    """Every preamble slot in a built pipeline, keyed by the element that holds it."""
    pipeline = build(openai.OpenAI(api_key="offline-test-makes-no-calls"), "model", **kwargs)
    found = {}
    for element in walk_elements(pipeline):
        if hasattr(element, "preamble"):
            found[type(element).__name__] = element.preamble
    return found


def test_the_parity_message_is_the_benchmark_s_own_and_not_a_copy():
    # Retyping it would let the two drift apart, and the whole point is that they match.
    assert BENCHMARK_SYSTEM_MESSAGE == load_system_message(None)
    assert "Emma Johnson" in BENCHMARK_SYSTEM_MESSAGE


def test_a_parity_run_reaches_every_prompt_that_calls_the_model():
    for build in (build_rewoo_pipeline, build_pte_pipeline):
        found = plan_ahead_preambles(build, preamble=BENCHMARK_SYSTEM_MESSAGE)
        assert set(found.values()) == {BENCHMARK_SYSTEM_MESSAGE}
        assert "ReWOOPlanner" in found and "ReWOOSolver" in found
    # Only Plan-then-Execute has a re-planner, and it reads tool output, so it needs it too.
    assert "PtEReplanner" in plan_ahead_preambles(build_pte_pipeline,
                                                  preamble=BENCHMARK_SYSTEM_MESSAGE)


def test_the_parity_preamble_goes_in_front_and_keeps_the_role_prompt():
    composed = _system(BENCHMARK_SYSTEM_MESSAGE, PLANNER_SYSTEM_PROMPT)
    assert composed.startswith(BENCHMARK_SYSTEM_MESSAGE)
    assert composed.endswith(PLANNER_SYSTEM_PROMPT)


def evidence_messages():
    """Two calls of one tool with different arguments, which is the case at issue.

    The step ids skip 2, as they do whenever the worker skips a step, so a running index over the
    tool messages and the plan step id no longer agree.
    """
    def result(step, day, text):
        call = FunctionCall(function="get_day_calendar_events", args={"day": day}, id=str(step))
        return ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)],
                                     tool_call_id=str(step), tool_call=call, error=None)
    return [result(1, "2024-05-15", "one event"), result(3, "2024-05-16", "two events")]


def test_the_default_evidence_is_what_every_campaign_was_measured_on():
    """Every campaign's solver and re-planner saw this exact text, so it must not change by a character."""
    expected = "get_day_calendar_events -> one event\n\nget_day_calendar_events -> two events"
    assert format_evidence(evidence_messages(), False) == expected


def test_the_option_binds_each_result_to_its_step_and_arguments():
    text = format_evidence(evidence_messages(), True)
    assert "#1 get_day_calendar_events(day='2024-05-15')" in text
    assert "#3 get_day_calendar_events(day='2024-05-16')" in text


if __name__ == "__main__":
    run_tests(globals())
