"""A saved non-cyber strategy must have enough roadmap rows to be exported.

Staging: an AI-domain strategy was saved with 5 roadmap rows (save-time floor
4) and both exports were refused with
``rel3_export_model_drift:roadmap_visible_row_count:5`` because the export
contract needs 10. Cyber Security is completed to 10 at export time; other
domains are not.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_roadmap_floor_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402


def _roadmap(n):
    rows = '\n'.join(
        f'| {i} | Activity number {i} for the governance programme | '
        f'Head of Governance | Month {i} | Approved deliverable {i} |'
        for i in range(1, n + 1))
    return ('## 5. Implementation Roadmap\n\n'
            '| # | Activity | Owner | Timeline | Deliverable |\n'
            '|---|---|---|---|---|\n' + rows + '\n')


class RoadmapFloorTests(unittest.TestCase):
    def setUp(self):
        self._orig = app_mod.ai_repair_strategy_section
        self.calls = []

    def tearDown(self):
        app_mod.ai_repair_strategy_section = self._orig

    def _stub(self, rows_returned):
        def _fake(**kw):
            self.calls.append(kw)
            return _roadmap(rows_returned)
        app_mod.ai_repair_strategy_section = _fake

    def test_export_minimum_matches_the_export_validator(self):
        src = (ROOT / 'release_engine_v3' / 'validators.py').read_text(encoding='utf-8')
        self.assertIn(f"< {app_mod._EXPORT_MIN_ROADMAP_ROWS}:", src)
        self.assertIn('roadmap_visible_row_count', src)

    def test_counter_sees_the_fixture_rows(self):
        self.assertEqual(app_mod._count_substantive_roadmap_rows(_roadmap(5)), 5)

    def test_non_cyber_roadmap_below_export_minimum_is_repaired(self):
        for domain in ('Artificial Intelligence', 'Data Management',
                       'Digital Transformation', 'Enterprise Risk Management'):
            with self.subTest(domain=domain):
                self.calls.clear()
                self._stub(10)
                sections = {'roadmap': _roadmap(5)}
                n = app_mod.synthesize_roadmap_depth(
                    sections, 'en', domain=domain, fw_short='SDAIA',
                    generation_mode='drafting')
                self.assertEqual(n, 10)
                self.assertEqual(len(self.calls), 1)
                self.assertEqual(self.calls[0]['min_rows'], 10)
                self.assertEqual(
                    app_mod._count_substantive_roadmap_rows(sections['roadmap']), 10)

    def test_non_cyber_repair_with_too_few_rows_is_rejected(self):
        self._stub(6)
        sections = {'roadmap': _roadmap(5)}
        with self.assertRaises(app_mod.RepairError):
            app_mod.synthesize_roadmap_depth(
                sections, 'en', domain='Artificial Intelligence',
                fw_short='SDAIA', generation_mode='drafting')
        self.assertEqual(
            app_mod._count_substantive_roadmap_rows(sections['roadmap']), 5)

    def test_non_cyber_roadmap_with_ten_rows_needs_no_repair(self):
        self._stub(10)
        sections = {'roadmap': _roadmap(10)}
        self.assertEqual(app_mod.synthesize_roadmap_depth(
            sections, 'ar', domain='Artificial Intelligence', fw_short='SDAIA',
            generation_mode='drafting'), 0)
        self.assertEqual(self.calls, [])

    def test_cyber_keeps_its_existing_floor(self):
        self._stub(10)
        sections = {'roadmap': _roadmap(5)}
        self.assertEqual(app_mod.synthesize_roadmap_depth(
            sections, 'en', domain='Cyber Security', fw_short='NCA ECC',
            generation_mode='drafting'), 0)
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
