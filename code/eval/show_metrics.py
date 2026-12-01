"""Print recorded evaluation metrics to the terminal. Read-only.

Never trains, refits, or writes files. It reads a completed run's metrics.csv,
checks it against the SHA-256 recorded in that run's run.json, and prints the
same averages the report scripts compute (final budget 50 plus the frozen,
naive Bayes and all-pool references).

    python eval/show_metrics.py                # pilot run (results/pilot_v1)
    python eval/show_metrics.py --run extension
"""
import argparse
import json
from pathlib import Path
import sys

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256

RUNS = {'pilot': ROOT / 'results/pilot_v1', 'extension': ROOT / 'results/extension_v1'}
REFERENCES = ['frozen', 'multinomial_nb', 'all_pool']
ORDER = ['frozen', 'multinomial_nb', 'random', 'uncertainty', 'diversity', 'hybrid', 'all_pool']
LABELS = {'frozen': 'frozen (no new labels)', 'multinomial_nb': 'naive Bayes baseline',
          'all_pool': 'all-pool (every label)'}
FINAL_BUDGET = 50


def load(run_dir):
    manifest = json.loads((run_dir / 'run.json').read_text())
    if manifest.get('status') != 'complete':
        raise SystemExit(f'{run_dir}: run is not marked complete')
    expected = manifest['output_sha256']['metrics.csv']
    if sha256(run_dir / 'metrics.csv') != expected:
        raise SystemExit(f'{run_dir}/metrics.csv does not match its run.json hash')
    measured = pd.read_csv(run_dir / 'metrics.csv')
    if 'ecosystem' not in measured.columns:
        measured['ecosystem'] = 'pypi'   # the pilot is PyPI-only
    if 'experiment' not in measured.columns:
        measured['experiment'] = measured['target_group']
    return manifest, measured


def ordered(frame):
    rank = {name: i for i, name in enumerate(ORDER)}
    frame = frame.sort_values('strategy', key=lambda s: s.map(rank).fillna(len(ORDER)))
    return frame.assign(strategy=frame.strategy.map(lambda s: LABELS.get(s, s)))


def final_table(measured):
    rows = measured[measured.budget.eq(FINAL_BUDGET) | measured.strategy.isin(REFERENCES)]
    cols = ['target_recall', 'recall', 'precision', 'fpr', 'average_precision']
    return rows.groupby('strategy', as_index=False)[cols].mean().pipe(ordered)


def curve_table(measured):
    rows = measured[measured.budget.le(FINAL_BUDGET) & ~measured.strategy.isin(REFERENCES)]
    wide = rows.groupby(['budget', 'strategy']).target_recall.mean().unstack()
    return wide[[s for s in ORDER if s in wide.columns]]


def show(name, run_dir):
    manifest, measured = load(run_dir)
    fmt = dict(index=False, float_format=lambda x: f'{x:.3f}')
    print(f'\n=== {name} run: {run_dir.relative_to(ROOT)} (hash verified) ===')
    print(f'{measured.experiment.nunique()} scenario(s) x {measured.seed.nunique()} seed(s), '
          f'{len(measured)} metric rows, finished {manifest.get("utc_finished", "?")}')
    for ecosystem, rows in measured.groupby('ecosystem', sort=False):
        print(f'\n--- {ecosystem}: mean over scenarios and seeds at budget {FINAL_BUDGET} '
              '(references at their only budget) ---')
        print(final_table(rows).to_string(**fmt))
        print(f'\n--- {ecosystem}: new-campaign (target) recall as labels are added ---')
        print(curve_table(rows).to_string(float_format=lambda x: f'{x:.3f}'))
    print('\nNotes: target_recall = recall on the held-out new campaign; fpr uses presumed-clean '
          'controls\n(13 per pilot scenario), so it is coarse. Scores are uncalibrated. '
          'Thresholds were chosen\non validation with a 10% false-alarm ceiling.')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--run', choices=[*RUNS, 'all'], default='pilot')
    args = parser.parse_args()
    for name in (RUNS if args.run == 'all' else [args.run]):
        show(name, RUNS[name])


if __name__ == '__main__':
    main()
