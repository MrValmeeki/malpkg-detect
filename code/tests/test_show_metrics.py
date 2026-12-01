"""The terminal metrics printer must match the recorded report and write nothing."""
from pathlib import Path
import subprocess
import sys
import unittest

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'eval'))
import show_metrics


class ShowMetricsTests(unittest.TestCase):
    def test_extension_final_table_matches_recorded_report(self):
        _, measured = show_metrics.load(show_metrics.RUNS['extension'])
        report = pd.read_csv(ROOT / 'results/extension_report_v1/final_comparison.csv')
        for ecosystem, rows in measured.groupby('ecosystem'):
            table = show_metrics.final_table(rows)
            expected = report[report.ecosystem.eq(ecosystem)]
            self.assertEqual(len(table), len(expected))
            for _, row in expected.iterrows():
                shown = table[table.strategy.eq(show_metrics.LABELS.get(row.strategy, row.strategy))].iloc[0]
                for column in ['target_recall', 'recall', 'fpr', 'average_precision']:
                    self.assertAlmostEqual(shown[column], row[column], places=12)

    def test_pilot_curve_matches_recorded_macro_metrics(self):
        _, measured = show_metrics.load(show_metrics.RUNS['pilot'])
        curve = show_metrics.curve_table(measured)
        macro = pd.read_csv(ROOT / 'results/pilot_report_v1/macro_metrics.csv')
        for _, row in macro[macro.strategy.isin(curve.columns)].iterrows():
            self.assertAlmostEqual(curve.loc[row.budget, row.strategy], row.target_recall, places=12)

    def test_cli_prints_and_creates_no_files(self):
        before = {p for p in (ROOT / 'results').rglob('*')}
        process = subprocess.run([sys.executable, '-B', str(ROOT / 'eval/show_metrics.py'), '--run', 'all'],
                                 capture_output=True, text=True, timeout=120)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn('pilot run', process.stdout)
        self.assertIn('extension run', process.stdout)
        self.assertIn('hash verified', process.stdout)
        self.assertEqual(before, {p for p in (ROOT / 'results').rglob('*')})


if __name__ == '__main__':
    unittest.main()
