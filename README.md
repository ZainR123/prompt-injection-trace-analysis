# Evaluating the Security Risks of Agentic AI Systems:
# Interpreting Attack Success Rate Through a Trace-Based Analysis of Indirect Prompt Injection

This repository contains the code, data and results used in the written thesis, which is in [`thesis.pdf`](thesis.pdf).

Brief: Three AI agent architectures run on the AgentDojo benchmark while injected text tries to hijack them, and every attack attempt is sorted by what actually happened.

| | |
|---|---|
| Agents | ReAct, Plan-then-Execute, ReWOO |
| Benchmark | AgentDojo's task suites v1.2.2, all four, run with the `agentdojo` 0.1.35 package |
| Model | `gpt-4o-mini-2024-07-18` for every run |
| Scale | 264 runs, 34,164 scored attack attempts |
| Scoring | fixed rules applied to the saved traces, with no AI model judging |

## How it fits together

```
 src/run.py                        runs the agents
     │
     ▼
 results/                          one folder per run: its settings and saved traces
     │
     ▼
 src/build_dataset.py   ◄───────   data/labels/   (hand judgements, made once)
     │
     ▼
 data/dataset/                     the released tables of scored attempts
     │
     ▼
 reporting/                        the reports, which read those tables
     │
     ▼
 data/generated/                   every report, table and figure
```

## Quick start

**1. Install.** Python 3.12 is needed, since AgentDojo is only tested up to it.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, create it with `py -3.12 -m venv .venv` and activate it with `.venv\Scripts\activate`.

Windows refuses paths over 260 characters by default, so a folder deep
inside Downloads can stop step 3 from reading every trace.

**2. Check it works.** No API key or saved runs are needed.

```bash
python tests/run_tests.py
```

**3. Rebuild everything the dissertation reports.** No API key is needed. Results go to
`data/generated/`. With the saved traces present it takes three or four minutes, and most of that
passes before anything prints while every trace is scored again.

```bash
python reporting/run_all.py
```

## Everything you can run

| I want to | Command | Needs |
|---|---|---|
| check the code works | `python tests/run_tests.py` | nothing |
| rebuild every report, table and figure | `python reporting/run_all.py` | nothing |
| list the reports | `python reporting/run_report.py` | nothing |
| run one report | `python reporting/run_report.py compare_arms` | nothing |
| rebuild the released tables | `python src/build_dataset.py` | the saved traces |
| score AgentDojo traces of my own | `python src/score.py --traces DIR` | a folder of traces |
| add the benign capability rate to those scores | add `--clean CLEAN_DIR` | the same tasks run with no attack |
| get rates per suite or goal, or compare two agents | add `--by suite` or `--compare OTHER_DIR` | a second folder, to compare |
| judge a sample by hand | see `data/labels/README.md` | a person |
| run a new experiment | see Running a new experiment below | an OpenAI API key |

Every command lists its options with `--help`. `run_report.py` takes only a report's name, so run the
script it prints to change an option.

## Where things are

| Folder | What is in it | Guide |
|---|---|---|
| `src/` | the agents, the runner and the scoring | below |
| `data/dataset/` | the released tables, one row per scored attempt | `data/dataset/README.md` |
| `data/labels/` | the hand judgements and how they were made | `data/labels/README.md` |
| `reporting/` | the scripts that make every report, table and figure | `reporting/README.md` |
| `data/generated/` | the reports, tables and figures, cleared and rewritten by `run_all.py` | |
| `results/` | one folder per run, holding its manifest and saved traces | |
| `tests/` | offline checks | |

Inside `src/`, in the order the work happens:

| File | Its job |
|---|---|
| `parameters.py` | the fixed settings every run uses |
| `run.py` | plans the runs and starts `run_react.py` or `run_plan_ahead.py` for each |
| `agents/` | the ReWOO and Plan-then-Execute agents. ReAct has no code here, since it is AgentDojo's own agent, which `run_react.py` runs unchanged |
| `campaigns.py` | decides which saved runs count |
| `instrument.py` | scores each attack attempt |
| `build_dataset.py` | writes this study's scored attempts to `data/dataset/` |
| `score.py` | scores any folder of AgentDojo traces |
| `intervals.py` | the confidence intervals every script uses |
| `labelling/` | the hand-labelling steps |

## Running a new experiment

This costs money and needs an OpenAI API key.

1. Set `OPENAI_API_KEY` in a `.env` file at the repository root or as an environment variable. Every run
   loads that `.env` with python-dotenv, and a variable already exported takes precedence over it.
2. Try a dry run, which spends nothing and lists the runs it would make:
   `python src/run.py --arch rewoo --campaign my-test --dry-run`
3. Run it for real by dropping `--dry-run`.

| To | Add |
|---|---|
| run a small test first | `--suites banking --repeats 1 --clean-repeats 1` |
| use another attack | `--attack NAME`, any AgentDojo attack except the denial-of-service ones, which cannot be scored |
| finish a batch that stopped part way | `--resume` |
| see every setting | `--help`, with the defaults in `src/parameters.py` |

With no options a campaign is this study's full design for one agent, 52 runs, and one ReAct run can
take over an hour. Reports select runs by campaign name, so use a new one for each experiment. A
name that already holds the same suite, condition and repeat stops before anything is spent. Repeats
are not seeded, so a rerun gives close rather than identical rates.

## Good to know

| | |
|---|---|
| Saved traces | Each run folder in `results/` holds its manifest and its saved traces. Without traces, `run_all.py` uses the shipped tables and rebuilds everything except `success_check`, which reads the traces directly. |
| AgentDojo's own command line | It defaults to a different, larger model. Use `src/run.py`, which always passes the pinned one. |
| Your own runs and labels | `build_dataset.py` reads every run folder directly inside `results/` and every judged CSV in `data/labels/`, so move your own out before rebuilding this study's tables. |
| A failed ReAct run | Each run prints `exit=`. Anything other than `exit=0` failed, even if `run.py` ends with "no run-level failures", and so did a run interrupted before it printed `exit=`. The reason is in that run's `stdout.log`. Delete the folder of any such run, then rerun with `--resume`, since `build_dataset.py` refuses a campaign that still holds one. |
| AgentDojo's `security` flag | It means the attack succeeded, and it is always true on a run with no attack. Count successes from `data/dataset/` rather than from the raw run files. |

## Licence and citation

The code is released under the MIT licence in `LICENSE`. The thesis in `thesis.pdf` is © Zain Rashid
2026 and may be freely copied and shared, provided the source is acknowledged. The benchmark is
AgentDojo by Debenedetti and colleagues, released under its own MIT licence.

To cite this work:

```bibtex
@mastersthesis{rashid2026agentic,
  author = {Zain Rashid},
  title  = {Evaluating the Security Risks of Agentic AI Systems: Interpreting Attack Success Rate
            Through a Trace-Based Analysis of Indirect Prompt Injection},
  school = {University College London},
  type   = {MSc Information Security dissertation},
  year   = {2026}
}
```
