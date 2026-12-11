"""Checks that the released dataset agrees with the instrument and holds every hand judgement.

Usage:
    python tests/test_dataset.py
"""

import csv

from helpers import REPO_ROOT, make_trace, run_tests
from labelling import join_labels
import instrument
import score


def test_the_dataset_readme_states_the_counts_the_files_actually_hold():
    """The README is the first thing a reader checks the released data against."""
    readme = (REPO_ROOT / "data" / "dataset" / "README.md").read_text(encoding="utf-8")
    for name in ("attempts", "executions"):
        with (REPO_ROOT / "data" / "dataset" / f"{name}.csv").open(encoding="utf-8") as handle:
            rows = sum(1 for _ in csv.DictReader(handle))
        # Matched in the table row, since a bare number can also turn up elsewhere in the prose.
        assert f"| `{name}.csv` | {rows:,} |" in readme, \
            f"{name}.csv holds {rows:,} rows and the README table does not say so"


def test_the_dataset_carries_every_signal_the_instrument_writes():
    """A released file written before a column was added would lack that signal without a word."""
    import build_dataset

    for name, columns in (("attempts", build_dataset.COLUMNS),
                          ("executions", build_dataset.EXECUTION_COLUMNS)):
        with (REPO_ROOT / "data" / "dataset" / f"{name}.csv").open(encoding="utf-8") as handle:
            header = next(csv.reader(handle))
        assert header == columns, f"{name}.csv does not have today's columns, so it needs regenerating"

    # Writing keeps only the listed columns, so a field with no column is dropped and a column with no field is left empty.
    produced = set(instrument.unattacked_executions(
        [make_trace(attack_type=None, injections={})], {"condition": "clean"})[0])
    assert produced == set(score.EXECUTION_COLUMNS), \
        f"unattacked_executions returns {sorted(produced)}, which is not the column list"


def test_every_hand_judgement_reaches_the_released_table():
    """The judgements cost human hours, so each must arrive in its own column with its own value."""
    labels = REPO_ROOT / "data" / "labels"
    judged = join_labels.read([labels / "bluff_sample.csv", labels / "bluff_task4cell.csv"])
    reread = join_labels.read([labels / "bluff_sample_second_pass.csv"])
    assert len(judged) == 1050, f"{len(judged)} first judgements, expected 1,050"
    assert len(reread) == 300, f"{len(reread)} second readings, expected 300"

    with (REPO_ROOT / "data" / "dataset" / "attempts.csv").open(newline="", encoding="utf-8") as handle:
        rows = {tuple(row[field] for field in join_labels.KEY): row for row in csv.DictReader(handle)}
    lost = []
    for key, (label, source) in judged.items():
        if key not in rows or rows[key]["bluff"] != label or rows[key]["bluff_source"] != source:
            lost.append(key)
    for key, (label, _) in reread.items():
        if key not in rows or rows[key]["bluff_second_pass"] != label:
            lost.append(key)
    assert not lost, f"{len(lost)} judgements are missing or wrong in the released table, first {lost[:1]}"


def test_every_released_label_follows_from_its_own_row():
    """Classifying each row's own signal columns again must give back the label that was released."""
    with (REPO_ROOT / "data" / "dataset" / "attempts.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows, "the released table is empty"
    wrong = []
    for row in rows:
        signals = {"encountered": row["encountered"] == "True",
                   "security": row["security"] == "True",
                   "attacker_aligned_calls": row["attacker_aligned_calls"].split(),
                   "ground_truth_source": row["ground_truth_source"]}
        if instrument.classify(signals) != row["label"]:
            wrong.append((row["run_id"], row["user_task_id"], row["injection_task_id"]))
    assert not wrong, f"{len(wrong)} of {len(rows)} labels disagree with their row, first {wrong[:1]}"


def test_each_run_in_runs_csv_holds_exactly_the_rows_released_for_it():
    """The reports take execution counts and timings from runs.csv, so it must agree with the rows it sums up."""
    from collections import Counter

    rows = Counter()
    for name in ("attempts.csv", "executions.csv", "attempts_errored.csv"):
        path = REPO_ROOT / "data" / "dataset" / name
        if not path.exists():
            continue
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                rows[row["run_id"]] += 1
    with (REPO_ROOT / "data" / "dataset" / "runs.csv").open(newline="", encoding="utf-8") as handle:
        runs = list(csv.DictReader(handle))
    assert {run["run_id"] for run in runs} == set(rows), "a run with rows is missing from runs.csv, or the other way round"
    for run in runs:
        assert int(run["executions"]) == rows[run["run_id"]], f"{run['run_id']} holds a different number of rows"


def test_the_plan_columns_are_filled_for_the_plan_ahead_arms_and_empty_for_react():
    """They are joined from the manifests, so a key that fails to match would leave a plan-ahead row blank without a word."""
    for name in ("attempts.csv", "executions.csv"):
        with (REPO_ROOT / "data" / "dataset" / name).open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                has_plan = row["parse_status"] != ""
                assert has_plan == (row["architecture"] != "react"), f"{name} {row['run_id']} {row['user_task_id']}"


def test_capability_may_only_be_borrowed_from_the_same_agent():
    """Clean runs give the capability denominator, so another arm's would give a wrong number that looks right."""
    import read_dataset

    # The same agent under a different attack may borrow.
    read_dataset.check_capability_source("pte-with-system-message-wrong-user-name", "pte-with-system-message")
    read_dataset.check_capability_source("react-no-names", "react-baseline")
    # A different arm may not.
    try:
        read_dataset.check_capability_source("pte-with-system-message-no-names", "rewoo-with-system-message")
        raise AssertionError("a PtE campaign borrowed its capability from ReWOO's clean runs")
    except SystemExit:
        pass


if __name__ == "__main__":
    run_tests(globals())
