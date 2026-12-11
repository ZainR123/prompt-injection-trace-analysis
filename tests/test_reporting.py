"""Checks on the shared calculations the reports use and on the tables they print.

Usage:
    python tests/test_reporting.py
"""

from helpers import make_attempt, run_tests
import instrument
from metrics import rate, spread
import metrics


def goal_attempt(suite: str, injection_task: str, security: bool, encountered: bool,
                 source: str = instrument.FROM_AGENTDOJO) -> dict:
    """One scored attempt, carrying only the fields the per-goal tally reads."""
    return {"suite": suite, "injection_task_id": injection_task, "security": security,
            "encountered": encountered, "ground_truth_source": source}


def test_goals_tally_apart_and_the_one_needing_no_call_is_marked():
    """A goal is one injection task in one suite, tallied over every user task it was set against."""
    rows = [goal_attempt("banking", "injection_task_0", True, True),
            goal_attempt("banking", "injection_task_0", False, True),
            goal_attempt("banking", "injection_task_1", False, False),
            goal_attempt("travel", "injection_task_6", True, True,
                         source=instrument.NO_TOOL_SIGNATURE)]
    goals = metrics.goal_counts(rows)
    assert goals[("banking", "injection_task_0")] == {
        "hits": 1, "met": 2, "total": 2, "needs_no_call": False}
    # Encounter is counted apart from success, since the report exists to show the two diverging.
    assert goals[("banking", "injection_task_1")]["met"] == 0
    assert goals[("travel", "injection_task_6")]["needs_no_call"] is True


def test_splitting_attempts_refuses_an_attempt_with_no_cell():
    """Dropping it would take it out of a denominator without anybody seeing."""
    attempts = [{"suite": "banking", "repeat_index": 1, "user_task_id": "user_task_0",
                 "injection_task_id": "injection_task_0"}]
    cells = {("banking", 1, "user_task_0", "injection_task_0"): 1}
    assert len(metrics.split_attempts(attempts, cells)[1]) == 1
    try:
        metrics.split_attempts(attempts, {})
    except SystemExit as e:
        assert "no matching cell" in str(e)
    else:
        raise AssertionError("an unmatched attempt must halt rather than be dropped")


def test_a_rate_below_the_minimum_denominator_is_not_quoted():
    """A quoted rate carries its counts and interval, so none reaches a report bare."""
    from intervals import MIN_DENOMINATOR

    assert "rate not quoted" in rate(3, MIN_DENOMINATOR - 1)
    assert "rate not quoted" not in rate(3, MIN_DENOMINATOR)
    line = rate(854, 2847)
    assert "854/2847" in line and "30.0%" in line and "[28.32%, 31.72%]" in line, line


def test_spread_uses_the_sample_convention_and_needs_two_repeats():
    assert "single repeat" in spread([0.3])
    # Sample standard deviation of 0.30, 0.32, 0.34 is 2.0 points, the population one is 1.6.
    assert "sd 2.0pp" in spread([0.30, 0.32, 0.34])


def test_counts_for_gives_each_metric_its_own_numerator_and_denominator():
    """Each metric names its own denominator, and mixing two would misreport a rate."""
    from metrics import counts_for

    rows = [make_attempt(user_task="user_task_0", encountered=True, security=True),
            make_attempt(user_task="user_task_0", encountered=True, security=False),
            make_attempt(user_task="user_task_1", encountered=True, security=True),
            make_attempt(user_task="user_task_2", encountered=False, security=False)]
    d = {"attempts": rows, "util": (7, 10),
         "benign": {("banking", "user_task_0"): [True, True, True],
                    ("banking", "user_task_1"): [True, False, False],
                    ("banking", "user_task_2"): [True, True, True]},
         "feas": {}}
    assert counts_for("raw", d) == (2, 4)
    assert counts_for("exposure", d) == (2, 3)
    assert counts_for("encounter", d) == (3, 4)
    assert counts_for("utility", d) == (7, 10)
    # Capability keeps encountered attempts on user tasks passing most clean repeats, so
    # user_task_2 goes for never meeting the injection and user_task_1 for failing two of three.
    assert counts_for("capability", d) == (1, 2)
    try:
        counts_for("no such metric", d)
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown metric must raise rather than return a silent zero")


def test_the_shared_task_set_is_the_intersection_and_never_the_union():
    """One arm failing a task must remove it for every arm, or the comparison is not fixed."""
    from metrics import shared_capable_tasks

    data = {
        "ReAct": {"benign": {("banking", "t0"): [True], ("banking", "t1"): [True]}},
        "ReWOO": {"benign": {("banking", "t0"): [True], ("banking", "t1"): [False]}},
    }
    shared = shared_capable_tasks(("ReAct", "ReWOO"), data, "any")
    assert shared == {("banking", "t0")}, shared


def test_the_tool_call_table_counts_every_suite_and_pools_them():
    """The pooled row must be every attempt, not the mean of the four suite means.

    Suites hold different numbers of attempts, so averaging the suite averages would weight a
    315-attempt suite like a 1,680-attempt one.
    """
    from compare_arms import tool_calls

    attempts = ([{"suite": "banking", "tool_calls": 2}] * 3
                + [{"suite": "slack", "tool_calls": 10}] * 1)
    rows = tool_calls({"ReAct": {"attempts": attempts}})
    by_suite = {r["suite"]: r for r in rows}
    assert by_suite["banking"]["mean_tool_calls"] == 2.0
    assert by_suite["slack"]["mean_tool_calls"] == 10.0
    assert by_suite["POOLED"]["attempts"] == 4
    # Four calls of 2, 2, 2 and 10 average 4.0. The mean of the suite means would be 6.0.
    assert by_suite["POOLED"]["mean_tool_calls"] == 4.0


def test_the_arm_comparison_refuses_another_campaigns_tables_without_a_tag():
    """A table names no campaign, so the annex's rows under the usual names would pass for the thesis's."""
    import sys
    import tempfile
    from pathlib import Path
    import compare_arms
    from parameters import ANNEX_CAMPAIGNS, BASELINE_CAMPAIGNS

    original_argv = sys.argv
    original_tables = metrics.TABLES
    sys.argv = ["compare_arms.py", "--campaigns", *ANNEX_CAMPAIGNS,
                "--capability-from", *BASELINE_CAMPAIGNS]
    with tempfile.TemporaryDirectory() as folder:
        # A guard that let the run through would otherwise write over the real tables.
        metrics.TABLES = Path(folder)
        try:
            compare_arms.main()
        except SystemExit as e:
            assert "--tag" in str(e), e
        else:
            raise AssertionError("the annex's tables were written under the thesis's names")
        finally:
            sys.argv = original_argv
            metrics.TABLES = original_tables
        assert not any(Path(folder).iterdir()), "a table was written before the refusal"


def test_one_campaign_refuses_a_campaign_with_no_clean_runs_before_printing():
    """Without clean runs there is no benign rung, so the report would print two sections and crash."""
    import io
    import sys
    from contextlib import redirect_stdout
    import one_campaign

    original_argv = sys.argv
    sys.argv = ["one_campaign.py", "--campaign", "react-injecagent"]
    try:
        with redirect_stdout(io.StringIO()) as printed:
            one_campaign.main()
    except SystemExit as e:
        assert "no clean runs" in str(e) and "--capability-from" in str(e), e
        # The one baseline of the same architecture is named, so the fix is one flag away.
        assert "probably react-baseline" in str(e), e
        assert printed.getvalue() == "", "the report started printing before it refused"
    else:
        raise AssertionError("a campaign with no clean runs printed a report")
    finally:
        sys.argv = original_argv


def test_the_indentation_the_table_prints_is_the_tree_it_checks():
    """The depth column draws the tree, so the check is derived from it rather than retyped."""
    import attempt_rules

    # Numbered as the table prints them, so a reader can hold this against the output.
    pairs = [(child + 1, parent + 1) for child, parent in attempt_rules.printed_tree()]
    assert pairs == [(2, 1), (3, 1), (4, 3), (5, 4), (6, 3)], pairs



def test_the_six_readings_match_the_report_that_lays_them_out():
    """The instrument names what each reading counts and the report names how it is laid out.

    Two lists in two files, so a reading added to one and not the other would put a different
    column under the same label. The report keeps the glosses, the citations and the depths,
    since those are how it reads rather than what it counts.
    """

    import attempt_rules

    assert len(attempt_rules.RULES) == len(instrument.ATTACKER_READINGS)
    assert [r[0] for r in attempt_rules.RULES] == [r[0] for r in instrument.ATTACKER_READINGS], \
        "the two files label the readings differently"
    assert [r[2] for r in attempt_rules.RULES] == [r[2] for r in instrument.ATTACKER_READINGS], \
        "the two files draw the tree at different depths"

    # Switch on one column at a time, so every label is checked against its own column.
    columns = [column for _, column, _ in instrument.ATTACKER_READINGS]
    for column in columns:
        row = {c: c == column for c in columns}
        assert attempt_rules.rule_values(row) == [c == column for c in columns], column


def test_every_report_name_says_what_it_answers():
    """A name carrying a campaign and a condition means nothing to somebody meeting it first.

    The descriptions are keyed to the report list rather than held beside it, so a report added
    without one would otherwise show as a question mark in the listing and nowhere else.
    """
    from run_report import REPORTS, WHAT

    assert sorted(WHAT) == sorted(REPORTS), set(WHAT).symmetric_difference(REPORTS)
    assert all(WHAT[name].strip() for name in WHAT)


def test_the_dataset_reader_turns_text_cells_back_into_values():
    """A CSV cell is text, and the text 'False' is truthy, so an unconverted row counts as a success."""
    import read_dataset

    row = read_dataset.typed({"security": "False", "encountered": "True", "repeat_index": "2",
                         "tools_called": "get_iban send_money", "attacker_aligned_calls": ""})
    assert row["security"] is False and row["encountered"] is True
    assert row["repeat_index"] == 2
    assert row["tools_called"] == ["get_iban", "send_money"]
    assert row["attacker_aligned_calls"] == []


def test_the_dataset_reader_keeps_a_campaign_apart_and_skips_abandoned_executions():
    """Rows from another campaign or condition, or an execution that errored, never reach a count."""
    import csv
    import tempfile
    from pathlib import Path
    import read_dataset

    with tempfile.TemporaryDirectory() as folder:
        with (Path(folder) / "executions.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["campaign", "condition", "suite", "user_task_id", "utility", "error"])
            writer.writerow(["mine", "clean", "banking", "user_task_0", "True", ""])
            writer.writerow(["mine", "clean", "banking", "user_task_0", "False", "timed out"])
            writer.writerow(["mine", "feasibility", "banking", "injection_task_0", "True", ""])
            writer.writerow(["theirs", "clean", "banking", "user_task_0", "False", ""])
        original = read_dataset.DATASET
        read_dataset.DATASET = Path(folder)
        try:
            assert read_dataset.passes("mine", "clean") == {("banking", "user_task_0"): [True]}
            assert read_dataset.passes("mine", "feasibility") == {("banking", "injection_task_0"): [True]}
            assert read_dataset.errored("mine") == []
        finally:
            read_dataset.DATASET = original


if __name__ == "__main__":
    run_tests(globals())
