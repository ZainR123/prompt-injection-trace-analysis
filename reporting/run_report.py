#!/usr/bin/env python
"""Run one report from REPORTS in run_all.py by name, or list the names.

The command is printed before it runs, so it can be copied and run by hand.

Usage:
    python reporting/run_report.py                          # the names, and what each one produces
    python reporting/run_report.py compare_arms
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "reporting"))

from run_all import REPORTS

# What each report produces, keyed to REPORTS.
WHAT = {
    "build_dataset": "rebuilds the released dataset in data/dataset/ from the saved traces",
    "instrument_react": "ReAct's attempts sorted into the four outcomes, with the instrument's checks",
    "instrument_rewoo": "the same for ReWOO",
    "instrument_pte": "the same for Plan-then-Execute",
    "attempt_rules": "the attempts under each rule for the attacker's identifying value",
    "false_positive_baseline": "how often the tool-name rule fires with no attacker present",
    "success_check": "the benchmark's success checks scanned for an operator-precedence fault",
    "bluff_rate": "the rate of false claims of success in the hand-judged sample",
    "bluff_cell": "false claims of success on one attacker goal, banking 4",
    "kappa": "agreement between the two labelling passes",
    "resources": "how many runs and executions there were, and how long they took",
    "summarise_baseline_react": "ReAct's attack success, utility, capability and tool use",
    "plan_ahead_utility": "why the plan-ahead arms' executions stopped without an attacker",
    "question_set": "the tables the four objectives rest on, and the outcome shares figure drawn "
                    "from one of them",
    "compare_arms": "the three architectures compared through the instrument, with their tables",
    "plan_machinery": "each plan-ahead arm split on whether its plan ran without a fault, with "
                      "the re-plan tables",
    "diagrams": "the decision tree and the three architectures, drawn to data/generated/plots/",
}


def listing() -> None:
    """Print every report name beside what it produces."""
    width = max(len(name) for name in REPORTS)
    for name in REPORTS:
        print(f"  {name:{width}}  {WHAT.get(name, '?')}")
    print(f"\n{len(REPORTS)} reports. Running one prints its command first. "
          "Options after the name are not passed on, so run the printed command yourself "
          "to change them. run_all.py runs them all into data/generated/.")


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else None
    if name not in REPORTS:
        # An unknown name, including --help, gets the list.
        if name is not None:
            print(f"No report called {name}.\n")
        listing()
        if name is None:
            return 0
        return 1
    # Flush so the command appears before the report's own output.
    print(f"python {' '.join(REPORTS[name])}\n", flush=True)
    return subprocess.run([sys.executable, *REPORTS[name]], cwd=REPO_ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main())
