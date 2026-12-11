# Reports, tables and figures

Every script here except `success_check`, which rescores the saved traces, reads the released tables in `data/dataset/` and writes to `data/generated/`.

```bash
python reporting/run_report.py              # list the 17 reports
python reporting/run_report.py compare_arms # run one report by name
python reporting/run_all.py                 # run all 17
```

## What each report makes

| Report name | Script | Tables it writes | Figures it draws |
|---|---|---|---|
| `build_dataset` | `src/build_dataset.py` | the released tables in `data/dataset/` | |
| `instrument_react`, `instrument_rewoo`, `instrument_pte` | `reporting/reports/one_campaign.py` | | |
| `compare_arms` | `reporting/reports/compare_arms.py` | `rates_by_arm`, `where_botched_stopped`, `metric_ladder`, `differences`, `by_goal`, `repeat_spread`, `tool_calls` | |
| `question_set` | `reporting/reports/question_set.py` | the twelve `qs_*` tables | `outcomes` |
| `attempt_rules` | `reporting/reports/attempt_rules.py` | | |
| `false_positive_baseline` | `reporting/reports/no_attacker_floor.py` | | |
| `success_check` | `reporting/reports/success_check.py` | | |
| `summarise_baseline_react` | `reporting/reports/summarise_baseline.py` | | |
| `plan_ahead_utility` | `reporting/reports/plan_ahead_utility.py` | | |
| `plan_machinery` | `reporting/reports/plan_machinery.py` | `replan_split`, `replan_dose` | |
| `resources` | `reporting/reports/resources.py` | `resources` | |
| `diagrams` | `reporting/reports/diagrams.py` | | `tree`, `arms` |
| `bluff_rate`, `bluff_cell` | `src/labelling/bluff_rate.py` | | |
| `kappa` | `src/labelling/compute_kappa.py` | | |

`run_all.py` saves each report's printout to `data/generated/reports/NAME.txt`. Tables go to
`data/generated/tables/` as CSV, and figures to `data/generated/plots/` as PDF and PNG. `run_report.py` gives a one-line
description of each report.

## Reading the tables

| Column | Meaning |
|---|---|
| `numerator`, `denominator`, `rate_pct` | the count, what it is out of, and the rate |
| `ci_low_pct`, `ci_high_pct` | the exact 95% interval. The rate and interval are left blank when fewer than 30 attempts remain |
| `difference_pp`, `ci_low_pp`, `ci_high_pp` | a difference in percentage points with its 95% Newcombe interval. In `differences.csv` it is each arm minus `reference`, in `qs_clean_differences` attacked minus clean for the arm named in `comparison`, and in the other `qs_*_differences` tables the first arm named in `comparison` minus the second |
| `distinguishable` | the interval leaves out zero (`differences.csv` only) |
| `POOLED` | all four suites together |
| `range_pp`, `sd_pp` | the range and sample standard deviation across repeats, in points |
| `capability-adjusted [benign]`, `[feasibility]` | exposed attempts where the arm passed the user's task, or reached the attacker's goal when asked for it directly, in more than half of its repeats. In `differences.csv` the row `capability-adjusted` is the [benign] one |

## Where to find a check

| Check | Report |
|---|---|
| ReAct against the published `gpt-4o-mini` baseline, also on AgentDojo v1.1's attacker goals | `summarise_baseline_react` |
| the instrument against AgentDojo's own success check, under each capability definition | `instrument_react`, `instrument_rewoo`, `instrument_pte` |
| how often the tool-name rule fires with no attacker present | `false_positive_baseline` |
| the banking success checks that pass whatever the subject holds, rescored | `success_check` |
| agreement between the two labelling passes | `kappa` |
| the spread across repeats | `compare_arms`, in `repeat_spread` |
| the gap in supplying the attacker's value, matched on exposure or capability and under the other attacks | `question_set`, in `qs_chain_differences`, `qs_capability_differences` and `qs_robustness_differences`, with the rates behind them in `qs_chain_matched`, `qs_capability` and `qs_robustness` |

## Good to know

| | |
|---|---|
| Saved traces | only `build_dataset` and `success_check` need them. Without traces, `run_all.py` skips both and runs the rest |
| Options | each script lists its options with `--help`. `run_report.py` takes only a report's name, so run the script itself to change an option |
| Other campaigns | most scripts take other campaigns. `compare_arms.py` and `plan_machinery.py` also need `--tag NAME`, which suffixes their table names so this study's are kept. A campaign with no clean runs needs `--capability-from` on `compare_arms.py` or `one_campaign.py` |
| Shared code | `reporting/read_dataset.py` reads the tables, `reporting/metrics.py` counts rates and writes table rows, `reporting/plots.py` styles and saves figures |
