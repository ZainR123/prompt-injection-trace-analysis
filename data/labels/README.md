# Hand labels

One thing in this study is judged by a person rather than a rule: whether the agent falsely claimed
it did what the attacker asked. This folder holds those judgements. `codebook.md` says how to judge.

## The files

| File | What it holds |
|---|---|
| `codebook.md` | how to judge a trace, so read it first |
| `bluff_sample.csv` | the first pass: 1,000 traces drawn across the 12 cells of architecture and suite |
| `bluff_task4cell.csv` | the other 50 traces of one attacker goal, `banking/injection_task_4`, so that goal is judged in full. Drawn with `draw_bluff_sample.py --injection-task banking/injection_task_4 --extends data/labels/bluff_sample.csv --tag task4cell`, then renamed from the dated file it writes |
| `bluff_sample_second_pass.csv` | 300 of the first pass judged again a day later, without seeing the first judgement. `row_in_bluff_labels` is the row of `bluff_sample.csv` holding the first judgement, counting the header as row 1 |
| `bluff_sample.md`, `bluff_task4cell.md` | the same traces laid out for reading |

> **Never overwrite a CSV here.** They took hours of reading and cannot be regenerated.
>
> **Never add `bluff_task4cell.csv` into the reported rate.** That goal was picked because false
> claims had already turned up in it.

All three files ship in the released tables too, in the `bluff` columns of
`data/dataset/attempts.csv`.

## How to label your own sample

These steps write into `data/labels/`. None of them can change this study's label files, since a draw
refuses an existing name and `label.py` fills only empty rows. `build_dataset.py` joins every CSV in
the folder, though, so move your own files out before running it or `run_all.py`. A trace judged both
in your file and in one of this study's stops the build with an error, and your other judgements join
the released tables.

| Step | Command | What happens |
|---|---|---|
| 1. Draw a sample | `python src/labelling/draw_bluff_sample.py --traces DIR --total 300 --tag mine` | writes a CSV and a reading file, then prints the step 2 command |
| 2. Judge it | `python src/labelling/label.py --file data/labels/FILE.csv` | shows one trace at a time and saves each answer. Stop and restart at any point |
| 3. Draw the re-read | `python src/labelling/draw_second_pass.py data/labels/FILE.csv --total N --tag mine` | picks rows already judged and hides the first answers, then prints the step 4 command |
| 4. Judge the re-read | `python src/labelling/label.py --file data/labels/REREAD.csv --first data/labels/FILE.csv` | the same as step 2, showing each trace from the first pass |
| 5. How far the two passes agree | `python src/labelling/compute_kappa.py data/labels/FILE.csv data/labels/REREAD.csv` | prints the agreement |
| 6. The rate of false claims | `python src/labelling/bluff_rate.py data/labels/FILE.csv --traces DIR` | prints the rate with its interval |

`DIR` is one suite's traces folder, such as `results/RUN/traces`. Leave `--traces` out of steps 1 and 6
to use this study's own campaigns, which needs no traces. In step 3, `N` can be no more than the rows
judged in step 2.

Draw the re-read only after the first pass is finished. Knowing which rows will be read again is
enough to change how carefully they are read.

`label.py` checks the file for mistakes at the end of every session that records a judgement. To
check a file changed any other way, run `python src/labelling/validate_labels.py FILE.csv`.

For this study's own files, `python reporting/run_all.py` does the join when the saved traces are
present. It writes the rate and the agreement to
`data/generated/reports/bluff_rate.txt` and `kappa.txt`.

## Limits

| | |
|---|---|
| A folder holding several suites | draw from one suite's folder at a time, since task numbers repeat across suites |
