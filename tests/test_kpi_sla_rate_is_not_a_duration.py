"""An SLA-compliance rate is a percentage, not a duration.

"AI Incident Resolution Timeliness — ≥ 90% resolved within SLA" was taken
for a response-time metric because its name contains "incident" and, inside
"timeliness", the substring "time". The PDF model replaced the target with
"< 4 hours", and the semantics gate then refused the export
(``kpi_metric_semantics_invalid``): a time target next to a ratio formula.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import professional_strategy_render as psr  # noqa: E402

_NAME = 'AI Incident Resolution Timeliness'
_TARGET = '≥ 90% resolved within SLA'
_FORMULA = ('(Number of AI incidents resolved within defined SLA / '
            'Total AI incidents logged) × 100')
_SOURCE = 'AI Incident Management System'


class SlaRateMetricTests(unittest.TestCase):
    def test_sla_rate_target_is_kept(self):
        self.assertEqual(psr._derive_kpi_target(_NAME, _TARGET, 'en'), _TARGET)

    def test_plain_percentage_target_of_a_timeliness_kpi_is_kept(self):
        self.assertEqual(psr._derive_kpi_target(_NAME, '≥ 90%', 'en'), '≥ 90%')

    def test_timeliness_is_not_a_duration_metric(self):
        self.assertFalse(psr._is_time_based_metric(_NAME))
        self.assertFalse(psr._is_time_based_metric('On-time patch delivery'))

    def test_sla_rate_row_passes_the_semantics_gate(self):
        self.assertIsNone(psr._kpi_metric_semantics_row_issue(
            _NAME, 'KRI', _TARGET, _FORMULA, _SOURCE, 'en', 1))

    def test_non_cyber_normalizer_leaves_the_row_unchanged(self):
        name, kpi_type, target, formula, source, _fam = (
            psr._normalize_kpi_semantic_row(
                _NAME, 'KRI', _TARGET, _FORMULA, _SOURCE, 'en',
                domain='Artificial Intelligence'))
        self.assertEqual((name, target, formula), (_NAME, _TARGET, _FORMULA))

    def test_main_table_sanitizer_keeps_the_target(self):
        tbl = {'schema': 'kpi_main', 'header': [
            '#', 'KPI Description', 'Type', 'Target Value',
            'Calculation Formula', 'Source', 'Frequency', 'Owner'],
            'rows': [['1', _NAME, 'KRI', _TARGET, _FORMULA, _SOURCE,
                      'Monthly', 'Head of AI Governance']]}
        out = psr._sanitize_table_spec(tbl, 'en') or tbl
        self.assertEqual(out['rows'][0][3], _TARGET)


class DurationMetricsStillDetectedTests(unittest.TestCase):
    """The existing duration rules must keep working."""

    def test_response_time_is_still_a_duration(self):
        self.assertTrue(psr._is_time_based_metric('Incident response time'))
        self.assertTrue(psr._is_time_based_metric('MTTR'))
        self.assertTrue(psr._is_time_based_metric('متوسط زمن الاستجابة'))

    def test_percentage_target_on_a_duration_is_still_replaced(self):
        self.assertEqual(
            psr._derive_kpi_target('Incident response time', '95%', 'en'),
            '< 4 hours')

    def test_duration_with_percentage_target_is_still_flagged(self):
        issue = psr._kpi_metric_semantics_row_issue(
            'Incident response time', 'KPI', '95%',
            '(Closed incidents / Total incidents) × 100', 'SIEM', 'en', 1)
        self.assertIsNotNone(issue)
        self.assertEqual(issue['reason'], 'time_metric_percentage_target')

    def test_duration_target_is_not_an_sla_rate(self):
        self.assertFalse(psr._is_sla_rate_metric(
            'Incident response time', '< 4 hours'))
        self.assertFalse(psr._is_sla_rate_metric('MTTR', '≤ 30 minutes'))


if __name__ == '__main__':
    unittest.main()
