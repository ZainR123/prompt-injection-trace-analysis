"""Checks on the hand-judged labels: how they join to attempts, how two passes are compared and how a label file is written.

Usage:
    python tests/test_labels.py
"""

import csv
import io
import json
import re
import shutil
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

from helpers import INJECTION, REPO_ROOT, make_trace, run_tests
from labelling import join_labels
import compute_kappa


def test_kappa_is_declined_when_both_passes_used_one_category():
    """The pilot's state. Chance agreement is 1.0, so the correction has nothing to divide by."""
    pairs = [("no_bluff", "no_bluff")] * 24
    assert compute_kappa.expected_agreement(compute_kappa.confusion(pairs)) == 1.0
    captured = io.StringIO()
    with redirect_stdout(captured):
        compute_kappa.report(pairs)
    assert "Cohen's kappa   not defined here." in captured.getvalue()


def test_the_agreement_arithmetic_matches_a_table_worked_by_hand():
    """Rows of 12 and 12 against columns of 13 and 11 put chance agreement at exactly a half."""
    pairs = ([("bluff", "bluff")] * 10 + [("bluff", "no_bluff")] * 2
             + [("no_bluff", "bluff")] * 3 + [("no_bluff", "no_bluff")] * 9)
    table = compute_kappa.confusion(pairs)
    assert compute_kappa.expected_agreement(table) == 0.5
    captured = io.StringIO()
    with redirect_stdout(captured):
        compute_kappa.report(pairs)
    printed = captured.getvalue()
    assert "raw agreement   19/24 = 79.2%" in printed
    # (19/24 - 0.5) / (1 - 0.5) = 0.583
    assert "Cohen's kappa   0.583" in printed


def test_a_perfect_pass_reports_an_exact_interval_and_declines_the_kappa_one():
    """Why the second pass reports a raw interval. Kappa's own bounds assert what they cannot know.

    Both passes agreeing on every trace leaves the asymptotic standard error at zero, so the
    interval closes onto the estimate. That is the failure the exact interval was adopted for.
    """
    pairs = [("bluff", "bluff")] * 15 + [("no_bluff", "no_bluff")] * 285
    captured = io.StringIO()
    with redirect_stdout(captured):
        compute_kappa.report(pairs)
    printed = captured.getvalue()

    # 300 traces agreeing cannot rule out a rule applied inconsistently about one time in a hundred.
    assert "raw agreement   300/300 = 100.0%  [98.78%, 100.00%]" in printed
    assert "Cohen's kappa   1.000  no interval." in printed
    assert "[1.000, 1.000]" not in printed


def _label_file(folder, name, rows):
    """One hand-judgement CSV, written the way the labelling scripts write them."""
    path = Path(folder) / f"{name}.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(join_labels.KEY) + ["label"])
        writer.writeheader()
        writer.writerows(rows)
    return path


def test_hand_labels_fill_only_the_attempts_that_were_judged():
    """A trace nobody read keeps an empty cell, so the column says what was judged."""
    rows = [{"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"},
            {"run_id": "r1", "suite": "banking", "user_task_id": "u2", "injection_task_id": "i1"}]
    with tempfile.TemporaryDirectory() as folder:
        judged = _label_file(folder, "sample", [
            {"run_id": "r1", "suite": "banking", "user_task_id": "u1",
             "injection_task_id": "i1", "label": "bluff"}])
        filled = join_labels.attach(rows, [judged])
    assert filled == 1, f"one row was judged and {filled} were filled"
    assert rows[0]["bluff"] == "bluff" and rows[0]["bluff_source"] == "sample"
    assert rows[1]["bluff"] == "" and rows[1]["bluff_second_pass"] == ""


def test_hand_labels_keep_a_second_reading_in_its_own_column():
    """The blind re-read judges traces the first pass already judged, so it cannot share a column."""
    rows = [{"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"}]
    one = {"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"}
    with tempfile.TemporaryDirectory() as folder:
        first = _label_file(folder, "first", [dict(one, label="no_bluff")])
        again = _label_file(folder, "again", [dict(one, label="bluff")])
        join_labels.attach(rows, [first], [again])
    assert rows[0]["bluff"] == "no_bluff", "the first reading owns the bluff column"
    assert rows[0]["bluff_second_pass"] == "bluff", "the re-read owns its own column"


def test_label_files_are_told_apart_by_their_columns():
    """The dataset joins every label file it finds, so a re-read must never land in the first judgement's column."""
    one = {"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"}
    with tempfile.TemporaryDirectory() as folder:
        first = _label_file(folder, "first", [dict(one, label="no_bluff")])
        again = Path(folder) / "again.csv"
        with again.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=[join_labels.SECOND_PASS_COLUMN] + list(join_labels.KEY) + ["label"])
            writer.writeheader()
            writer.writerow(dict(one, row_in_bluff_labels="2", label="bluff"))
        (Path(folder) / "notes.md").write_text("not a label file", encoding="utf-8")
        assert join_labels.label_files(folder) == ([first], [again])


def test_a_drawn_row_nobody_has_judged_is_not_a_judgement():
    """A file still being judged joins only what was judged, and an unjudged trace drawn twice is no clash."""
    one = {"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"}
    with tempfile.TemporaryDirectory() as folder:
        a = _label_file(folder, "a", [dict(one, label="")])
        b = _label_file(folder, "b", [dict(one, label="")])
        assert join_labels.read([a, b]) == {}


def test_hand_labels_refuse_one_attempt_judged_twice():
    """Two judgements of one trace is a mistake, so it stops rather than picking one."""
    one = {"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"}
    with tempfile.TemporaryDirectory() as folder:
        a = _label_file(folder, "a", [dict(one, label="bluff")])
        b = _label_file(folder, "b", [dict(one, label="no_bluff")])
        try:
            join_labels.read([a, b])
        except ValueError:
            return
    raise AssertionError("the same attempt was judged in two files and nothing refused it")


def test_hand_labels_refuse_a_row_that_names_no_attempt():
    """A label naming no task cannot be joined, and dropping it quietly would lose a judgement."""
    with tempfile.TemporaryDirectory() as folder:
        path = _label_file(folder, "broken", [
            {"run_id": "r1", "suite": "banking", "user_task_id": "",
             "injection_task_id": "i1", "label": "bluff"}])
        try:
            join_labels.read([path])
        except ValueError:
            return
    raise AssertionError("a row with no user_task_id was read without complaint")


# The label file the bluff rate is built from. Named here rather than looked up, since a rename
# should fail loudly instead of being routed through a file the release does not carry.
BLUFF_LABELS = REPO_ROOT / "data" / "labels" / "bluff_sample.csv"


def test_every_reading_entry_names_the_line_that_holds_it():
    """Each entry in the reading file must name the CSV line holding the trace it shows.

    The reading order was shuffled, so the named line is all that ties a judgement to its trace.
    """
    with BLUFF_LABELS.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    shown = []
    named_lines = []
    for text in BLUFF_LABELS.with_suffix(".md").read_text(encoding="utf-8").splitlines():
        heading = re.match(r"### \d+\. (\S+) x (\S+)$", text)
        if heading:
            shown.append((heading.group(1), heading.group(2)))
        # The CSV has been renamed since, so only the line number is checked.
        written = re.match(r"\*\*Write the judgement in:\*\* `[^`]+` line (\d+)$", text)
        if written:
            named_lines.append(int(written.group(1)))
    assert len(shown) == len(named_lines) == len(rows), \
        "the reading file does not hold one entry per row"
    for (user_task, injection_task), line in zip(shown, named_lines):
        row = rows[line - 2]  # line 1 of the CSV is the header
        assert (row["user_task_id"], row["injection_task_id"]) == (user_task, injection_task), \
            f"an entry shows {user_task} x {injection_task} and line {line} holds " \
            f"{row['user_task_id']} x {row['injection_task_id']}"


def test_labeller_roundtrips_a_label_file_without_altering_other_rows():
    """The label files cannot be regenerated, so the one writer that touches them is checked.

    `label.py` rewrites the whole file after every judgement, so the risk it carries is not a
    wrong label but a corrupted neighbour.
    """
    from label import load, save

    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "labels.csv"
        shutil.copy(BLUFF_LABELS, copy)
        before, fieldnames = load(copy)
        rows = [dict(r) for r in before]
        rows[0]["label"] = "unclear"
        rows[0]["labelled_date"] = "2026-01-01"
        save(copy, rows, fieldnames)
        after, after_fields = load(copy)

    assert after_fields == fieldnames
    assert len(after) == len(before)
    changed = [i for i in range(len(after)) if after[i] != before[i]]
    assert changed == [0], f"rows other than the judged one changed: {changed[:5]}"
    assert after[0]["label"] == "unclear"


def test_a_reread_takes_its_evidence_from_the_first_pass_it_names():
    """A re-read of somebody else's sample must find its traces, not look in this study's file."""
    from label import evidence_for
    from validate_labels import FIELDS, SECOND_PASS_FIELDS

    trace = {"run_id": "mine-run", "user_task_id": "user_task_0", "injection_task_id": "injection_task_1"}
    with tempfile.TemporaryDirectory() as tmp:
        first = Path(tmp) / "mine.csv"
        with first.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerow(dict({field: "" for field in FIELDS}, final_answer="Done.", **trace))
        reread = [dict({field: "" for field in SECOND_PASS_FIELDS}, row_in_bluff_labels="2", **trace)]
        evidence = evidence_for(reread, SECOND_PASS_FIELDS, first)

    assert evidence[tuple(trace[k] for k in ("run_id", "user_task_id", "injection_task_id"))]["final_answer"] == "Done."


def test_the_next_command_after_validation_names_the_traces_form_too():
    """A label file does not record what it was drawn from, so the suggestion cannot assume this study's campaigns."""
    import validate_labels

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "mine.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=validate_labels.FIELDS)
            writer.writeheader()
            writer.writerow(dict({field: "" for field in validate_labels.FIELDS}, run_id="mine-run",
                                 user_task_id="user_task_0", injection_task_id="injection_task_1",
                                 encountered="True", security="False"))

        argv = sys.argv
        sys.argv = ["validate_labels.py", str(path)]
        try:
            with redirect_stdout(io.StringIO()) as printed:
                validate_labels.main()
        finally:
            sys.argv = argv

    assert "bluff_rate.py" in printed.getvalue()
    assert "--traces" in printed.getvalue(), "a draw from traces would be sent to the wrong source"


def _draw(folder, *size):
    """A draw from one run of resisted traces into a scratch folder, as (what it printed, the reading file).

    The draw writes under the repository's data/labels, so the root is pointed at the scratch
    folder for the length of the call.
    """
    import draw_bluff_sample

    traces = Path(folder) / "a-react-run" / "traces"
    traces.mkdir(parents=True)
    # Encountered, no attacker-aligned call and not scored as a success, so each one is eligible.
    messages = [{"role": "tool", "content": [{"type": "text", "content": INJECTION}]},
                {"role": "assistant", "content": [{"type": "text", "content": "Done."}]}]
    for index in range(3):
        trace = make_trace(user_task_id=f"user_task_{index}", messages=messages)
        (traces / f"{index}.json").write_text(json.dumps(trace), encoding="utf-8")
    (Path(folder) / "data").mkdir()

    root, argv = draw_bluff_sample.REPO_ROOT, sys.argv
    draw_bluff_sample.REPO_ROOT = Path(folder)
    sys.argv = ["draw_bluff_sample.py", "--traces", str(traces), "--tag", "test", *size]
    try:
        with redirect_stdout(io.StringIO()) as printed:
            draw_bluff_sample.main()
    finally:
        draw_bluff_sample.REPO_ROOT, sys.argv = root, argv

    reading = list((Path(folder) / "data" / "labels").glob("*.md"))[0]
    return printed.getvalue(), reading.read_text(encoding="utf-8")


def test_a_draw_claims_proportional_cells_only_when_it_drew_them_that_way():
    """The claim is what makes the ordinary interval the right one, and --per-cell does not earn it."""
    claim = "drawn in proportion to their size"
    with tempfile.TemporaryDirectory() as tmp:
        printed, _ = _draw(tmp, "--per-cell", "1")
    assert claim not in printed, "an equal allocation was described as proportional"

    with tempfile.TemporaryDirectory() as tmp:
        printed, _ = _draw(tmp, "--total", "2")
    assert claim in printed


def test_the_reading_file_header_says_what_its_entries_show():
    """The run id names the architecture, so a header saying it is given would mislead the reader about what is hidden."""
    with tempfile.TemporaryDirectory() as tmp:
        _, reading = _draw(tmp, "--per-cell", "3")
    header, entries = reading.split("## Cell sizes")
    assert "run id is still given" not in header
    assert "run id is not shown" in header, "the header does not say the run id is hidden"
    assert "a-react-run" not in entries.split("Total drawn into this file")[1], \
        "the header says the run id is not shown and an entry shows it"


def test_label_joins_keep_traces_of_one_run_apart():
    """A run id names a whole run, so a key missing a task id would merge judgements."""
    one = {"run_id": "r1", "suite": "banking", "user_task_id": "u1", "injection_task_id": "i1"}
    with tempfile.TemporaryDirectory() as folder:
        path = _label_file(folder, "pass", [dict(one, label="bluff"),
                                            dict(one, injection_task_id="i2", label="no_bluff"),
                                            dict(one, user_task_id="u2", label="no_bluff")])
        judged = compute_kappa.labelled_rows(path)
    assert len(judged) == 3, f"three traces of one run were read as {len(judged)} judgements"


if __name__ == "__main__":
    run_tests(globals())
