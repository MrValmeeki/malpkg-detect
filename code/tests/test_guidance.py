"""Plain-language guidance must follow the score bands and never alter the verdict."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cli'))
from report_summary import guidance, format_guidance, add_summary, format_summary

IDENTITY = dict(package_name='demo', package_version='1.0', identity_note='test')


class GuidanceTests(unittest.TestCase):
    def test_low_pypi_score_is_low_concern_and_explains_score(self):
        advice = guidance('no_flag_in_observed_python', 0.0305, 0.341, 'pypi')
        self.assertEqual((advice['level'], advice['tone']), ('Low concern', 'success'))
        self.assertIn('not a 3.05% chance of malware', ' '.join(advice['details']))
        self.assertIn('not a safety guarantee', ' '.join(advice['details']))

    def test_pypi_score_near_threshold_warns(self):
        advice = guidance('no_flag_in_observed_python', 0.20, 0.341, 'pypi')
        self.assertEqual((advice['level'], advice['tone']), ('Close to the threshold', 'warn'))
        self.assertEqual(guidance('no_flag_in_observed_python', 0.1704, 0.341, 'pypi')['level'], 'Low concern')

    def test_npm_low_score_is_limited_confidence_and_mentions_install_hooks(self):
        advice = guidance('no_flag_in_observed_npm', 0.01, 0.313, 'npm', ['lifecycle_postinstall', 'process_api'])
        self.assertEqual(advice['level'], 'Not flagged, limited confidence')
        self.assertIn('--ignore-scripts', advice['actions'][0])
        self.assertNotIn('--ignore-scripts', ' '.join(guidance('no_flag_in_observed_npm', 0.01, 0.313, 'npm')['actions']))

    def test_flag_and_abstain(self):
        self.assertEqual(guidance('flag_for_review', 0.5, 0.341, 'pypi')['tone'], 'danger')
        abstain = guidance('abstain', None, 0.341, 'pypi')
        self.assertEqual(abstain['level'], 'Not scanned')
        self.assertIn('unscanned', abstain['actions'][0])

    def test_summary_includes_guidance_without_changing_decision(self):
        output = dict(decision='no_flag_in_observed_python', model_score=0.0305, threshold=0.341,
                      reason='x', static_cues={})
        result = add_summary(dict(output), 'demo.tar.gz', 'pypi', identity=IDENTITY)
        self.assertEqual((result['decision'], result['model_score']), ('no_flag_in_observed_python', 0.0305))
        text = format_summary(result)
        self.assertIn('What this means: Low concern', text)
        self.assertLess(text.index('What to do:'), text.index('Observed reasons'))
        self.assertTrue(all(line for line in format_guidance(result['summary']['guidance'])))


if __name__ == '__main__':
    unittest.main()
