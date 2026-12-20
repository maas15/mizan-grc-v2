"""Long KPI formulas / data sources must not block the PDF export.

The KPI main table is locked to a real table in the PDF (no card fallback).
Its layout profile declares the formula and source columns as wrapping
(``wrap_columns``), but the vertical-stack check ignored that setting: a
formula of ~100 characters raised a warning that nothing could resolve and
the export was refused with
``pdf_table_vertical_stack_unresolved:kpi_main:0:Calculation Formula``.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import professional_strategy_render as psr  # noqa: E402

_HEADER = ['#', 'KPI Description', 'Type', 'Target Value',
           'Calculation Formula', 'Source', 'Frequency', 'Owner']
_FORMULA = ('(Number of AI initiatives compliant with SDAIA governance '
            'policies / Total active AI initiatives) × 100')
_SOURCE = 'AI Governance Committee register, compliance audit logs'


def _model(row):
    return {'blocks': {'kpi_kri_framework': {
        'title': 'KPI / KRI Framework',
        'tables': [{'schema': 'kpi_main', 'header': list(_HEADER),
                    'rows': [row]}]}}}


def _row(**over):
    row = ['1', 'AI Governance Policy Compliance Rate', 'KPI', '≥ 95%',
           _FORMULA, _SOURCE, 'Quarterly', 'Head of AI Governance']
    for idx, val in over.items():
        row[int(idx[1:])] = val
    return row


class KpiWrapColumnsTests(unittest.TestCase):
    def test_profile_declares_formula_and_source_as_wrapping(self):
        prof = psr.get_pdf_table_layout_profile('kpi_main', len(_HEADER))
        self.assertEqual(tuple(prof.get('wrap_columns') or ()), (4, 5))

    def test_long_formula_and_source_raise_no_warning(self):
        self.assertGreater(len(_FORMULA), 96)
        warnings = psr.collect_vertical_stack_warnings(_model(_row()))
        self.assertEqual(
            [(w['schema'], w['column_name']) for w in warnings], [])

    def test_other_columns_are_still_checked(self):
        long_owner = 'Head of AI Governance and Chief Compliance Officer ' * 3
        warnings = psr.collect_vertical_stack_warnings(
            _model(_row(c7=long_owner)))
        self.assertEqual(
            [(w['schema'], w['column_name']) for w in warnings],
            [('kpi_main', 'Owner')])

    def test_tables_without_wrap_columns_are_unchanged(self):
        model = {'blocks': {'roadmap': {'title': 'Roadmap', 'tables': [{
            'schema': 'roadmap',
            'header': ['Phase', 'Period', 'Initiative', 'Owner',
                       'Expected Deliverable', 'Linked Framework'],
            'rows': [['Phase 1', 'Month 1', 'x' * 400, 'Owner',
                      'Deliverable', 'SDAIA']]}]}}}
        warnings = psr.collect_vertical_stack_warnings(model)
        self.assertTrue(
            any(w['column_name'] == 'Initiative' for w in warnings))


if __name__ == '__main__':
    unittest.main()
