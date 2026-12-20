"""The KPI rebuilder must not cut the 9-column KPI table down to the legacy
6-column header.

The AI-first KPI repair returns ``# | Metric | Type KPI/KRI | Target Value |
Calculation Formula | Data Source | Owner | Frequency | Timeframe``.
``rebuild_canonical_kpi_section`` used to re-emit those rows under the legacy
``# | KPI Description | Target Value | Calculation Formula | Justification |
Timeframe`` header, keeping only five cells per row. The saved strategy then
had "KPI" under Target Value, the target under Calculation Formula and the
data source under Timeframe; Owner and Frequency were lost; and the export
engine found no KPI table (PDF export refused with
``kpi_tables_not_rendered``).
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_kpi_rebuild_schema_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault(
    'DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')
os.environ.setdefault('REL2_SKIP_EXPORT_EVIDENCE', '1')

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as app_module  # noqa: E402
from release_engine.kpi_model import (  # noqa: E402
    _parse_kpi_rows,
    repair_kpi_canonical_families,
)

_GUIDES_EN = (
    '### KPI Assessment Guidelines\n\n'
    '#### KPI #1 Assessment Guide: AI Model Inventory Compliance Rate\n\n'
    '| Step | Action | Tool / System | Owner | Output |\n'
    '|---|---|---|---|---|\n'
    '| 1 | Extract the deployed model list | AI Model Registry | '
    'Head of AI Governance | Deployed model list |\n'
    '| 2 | Compare with the registered entries | AI Model Registry | '
    'AI Compliance Lead | Gap report |\n\n'
    '**Formula:** (Registered models / Deployed models) x 100\n\n'
    '#### KPI #2 Assessment Guide: Bias Detection Rate\n\n'
    '| Step | Action | Tool / System | Owner | Output |\n'
    '|---|---|---|---|---|\n'
    '| 1 | Run the bias evaluation cycle | Bias Testing Platform | '
    'AI Ethics Officer | Bias test results |\n'
    '| 2 | Classify the flagged outputs | Bias Testing Platform | '
    'AI Compliance Lead | Findings register |\n\n'
    '**Formula:** (Flagged outputs / Evaluated outputs) x 100\n\n'
    '#### KPI #3 Assessment Guide: Model Explainability Coverage\n\n'
    '| Step | Action | Tool / System | Owner | Output |\n'
    '|---|---|---|---|---|\n'
    '| 1 | List models without explainability records | AI Ethics Office '
    'Repository | AI Compliance Lead | Gap list |\n'
    '| 2 | Review the produced records | AI Ethics Office Repository | '
    'AI Ethics Officer | Approved records |\n\n'
    '**Formula:** (Documented models / Active models) x 100\n'
)

_WIDE_EN = (
    '## 6. Key Performance Indicators\n\n'
    '| # | Metric | Type KPI/KRI | Target Value | Calculation Formula '
    '| Data Source | Owner | Frequency | Timeframe |\n'
    '|---|---|---|---|---|---|---|---|---|\n'
    '| 1 | AI Model Inventory Compliance Rate | KPI | ≥ 95% | '
    '(Registered models / Deployed models) x 100 | AI Model Registry | '
    'Head of AI Governance | Monthly | 12 months |\n'
    '| 2 | Bias Detection Rate | KRI | ≤ 5% | '
    '(Flagged outputs / Evaluated outputs) x 100 | Bias Testing Platform | '
    'AI Ethics Officer | Quarterly | 18 months |\n'
    '| 3 | Model Explainability Coverage | KPI | ≥ 90% | '
    '(Documented models / Active models) x 100 | AI Ethics Office '
    'Repository | AI Compliance Lead | Quarterly | 12 months |\n'
    '| 4 | AI Ethics Review Completion Rate | KPI | 100% | '
    '(Reviewed initiatives / Submitted initiatives) x 100 | AI Ethics '
    'Board Records | AI Ethics Officer | Quarterly | 12 months |\n\n'
    + _GUIDES_EN
)

_LEGACY_EN = (
    '## 6. Key Performance Indicators\n\n'
    '| # | KPI Description | Target Value | Calculation Formula '
    '| Justification | Timeframe |\n'
    '|---|---|---|---|---|---|\n'
    '| 1 | AI Model Inventory Compliance Rate | ≥ 95% | '
    '(Registered models / Deployed models) x 100 | Closes gap 2 | '
    '12 months |\n'
    '| 2 | Bias Detection Rate | ≤ 5% | '
    '(Flagged outputs / Evaluated outputs) x 100 | Closes gap 3 | '
    '18 months |\n'
    '| 3 | Model Explainability Coverage | ≥ 90% | '
    '(Documented models / Active models) x 100 | Closes gap 4 | '
    '12 months |\n'
    '| 4 | AI Ethics Review Completion Rate | 100% | '
    '(Reviewed initiatives / Submitted initiatives) x 100 | Closes gap 5 | '
    '12 months |\n\n'
    + _GUIDES_EN
)

_WIDE_AR = (
    '## 6. مؤشرات الأداء الرئيسية\n\n'
    '| # | المؤشر | النوع KPI/KRI | القيمة المستهدفة | صيغة الاحتساب '
    '| مصدر البيانات | المالك | التكرار | الإطار الزمني |\n'
    '|---|---|---|---|---|---|---|---|---|\n'
    '| 1 | نسبة تسجيل النماذج | KPI | ≥ 95% | (المسجّل ÷ المنشور) × 100 | '
    'سجل النماذج | رئيس حوكمة الذكاء الاصطناعي | شهري | 12 شهراً |\n'
    '| 2 | معدل اكتشاف التحيز | KRI | ≤ 5% | (المخرجات المتحيزة ÷ '
    'المخرجات المقيّمة) × 100 | منصة اختبار التحيز | مسؤول أخلاقيات '
    'الذكاء الاصطناعي | ربع سنوي | 18 شهراً |\n'
    '| 3 | تغطية قابلية التفسير | KPI | ≥ 90% | (الموثّق ÷ النشط) × 100 | '
    'مستودع الأخلاقيات | مسؤول الامتثال | ربع سنوي | 12 شهراً |\n'
    '| 4 | نسبة إكمال المراجعة الأخلاقية | KPI | 100% | (المُراجَع ÷ '
    'المقدَّم) × 100 | سجلات مجلس الأخلاقيات | مسؤول أخلاقيات الذكاء '
    'الاصطناعي | ربع سنوي | 12 شهراً |\n'
)


def _main_table(text):
    """Return (header_cells, [row_cells]) of the first pipe table."""
    header, rows = None, []
    for line in text.split('\n'):
        s = line.strip()
        if not (s.startswith('|') and s.endswith('|')):
            if header is not None:
                break
            continue
        cells = [c.strip() for c in s.split('|')[1:-1]]
        if header is None:
            header = cells
        elif not set(''.join(cells)) <= set('-: '):
            rows.append(cells)
    return header, rows


class KpiRebuildKeepsCanonicalSchemaTests(unittest.TestCase):
    def _rebuild(self, kpis, lang='en'):
        sections = {'kpis': kpis}
        app_module.rebuild_canonical_kpi_section(
            sections, lang, 'Artificial Intelligence', 'SDAIA')
        return sections['kpis']

    def test_wide_english_table_keeps_header_and_all_cells(self):
        header, rows = _main_table(self._rebuild(_WIDE_EN))
        self.assertEqual(header, [
            '#', 'Metric', 'Type KPI/KRI', 'Target Value',
            'Calculation Formula', 'Data Source', 'Owner', 'Frequency',
            'Timeframe'])
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0], [
            '1', 'AI Model Inventory Compliance Rate', 'KPI', '≥ 95%',
            '(Registered models / Deployed models) x 100',
            'AI Model Registry', 'Head of AI Governance', 'Monthly',
            '12 months'])
        for cells in rows:
            self.assertEqual(len(cells), len(header), cells)

    def test_wide_table_is_not_relabelled_with_legacy_header(self):
        out = self._rebuild(_WIDE_EN)
        self.assertNotIn('Justification', out)
        self.assertNotIn('KPI Description', out)

    def test_export_engine_finds_the_rebuilt_kpi_rows(self):
        # The release engine recognises the KPI table by its header; with
        # the legacy header it found no rows and the PDF was refused.
        _lines, rows = _parse_kpi_rows(self._rebuild(_WIDE_EN))
        self.assertEqual(len(rows), 4)

    def test_export_engine_finds_the_rebuilt_arabic_kpi_rows(self):
        # Arabic tables were discoverable before this change (legacy
        # header "وصف المؤشر"); they must stay discoverable.
        rebuilt = self._rebuild(_WIDE_AR, lang='ar')
        _lines, rows = _parse_kpi_rows(rebuilt)
        self.assertEqual(len(rows), 4)
        out, diag = repair_kpi_canonical_families(
            {'kpis': rebuilt}, lang='ar', backend={'domain': 'ai'})
        self.assertNotEqual(diag.get('action_taken'), 'no_kpi_rows')
        # Owner and frequency of each KPI survive the export stage.
        self.assertIn('مسؤول أخلاقيات الذكاء الاصطناعي', out['kpis'])
        self.assertIn('ربع سنوي', out['kpis'])

    def test_rebuild_is_idempotent_for_wide_arabic_table(self):
        once = self._rebuild(_WIDE_AR, lang='ar')
        self.assertEqual(self._rebuild(once, lang='ar'), once)

    def test_wide_arabic_table_keeps_header_and_all_cells(self):
        header, rows = _main_table(self._rebuild(_WIDE_AR, lang='ar'))
        # The name column keeps the label the release engine looks for
        # ("وصف المؤشر"), as the legacy header always did.
        self.assertEqual(header, [
            '#', 'وصف المؤشر', 'النوع KPI/KRI', 'القيمة المستهدفة',
            'صيغة الاحتساب', 'مصدر البيانات', 'المالك', 'التكرار',
            'الإطار الزمني'])
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[1][6], 'مسؤول أخلاقيات الذكاء الاصطناعي')
        self.assertEqual(rows[1][7], 'ربع سنوي')

    def test_guides_are_kept_once_per_kpi(self):
        out = self._rebuild(_WIDE_EN)
        self.assertEqual(out.count('### KPI Assessment Guidelines'), 1)
        self.assertEqual(out.count('Assessment Guide:'), 4)

    def test_rebuild_is_idempotent_for_wide_table(self):
        once = self._rebuild(_WIDE_EN)
        self.assertEqual(self._rebuild(once), once)

    def test_legacy_table_is_unchanged_in_shape(self):
        header, rows = _main_table(self._rebuild(_LEGACY_EN))
        self.assertEqual(header, [
            '#', 'KPI Description', 'Target Value', 'Calculation Formula',
            'Justification', 'Timeframe'])
        self.assertEqual(rows[0], [
            '1', 'AI Model Inventory Compliance Rate', '≥ 95%',
            '(Registered models / Deployed models) x 100', 'Closes gap 2',
            '12 months'])

    def test_filler_rows_follow_the_wide_schema(self):
        # Fewer rows than the minimum: the rebuilder tops the table up.
        # The added rows must have the same width as the kept header.
        short = '\n'.join(
            ln for ln in _WIDE_EN.split('\n')
            if not ln.startswith(('| 3 |', '| 4 |')))
        header, rows = _main_table(self._rebuild(short))
        self.assertEqual(len(header), 9)
        self.assertGreaterEqual(len(rows), 4)
        for cells in rows:
            self.assertEqual(len(cells), 9, cells)
        self.assertEqual(rows[0][5], 'AI Model Registry')

    def test_legacy_rows_under_a_wide_header_keep_their_meaning(self):
        mixed = _WIDE_EN.replace(
            '| 3 | Model Explainability Coverage | KPI | ≥ 90% | '
            '(Documented models / Active models) x 100 | AI Ethics Office '
            'Repository | AI Compliance Lead | Quarterly | 12 months |\n',
            '| 3 | Model Explainability Coverage | ≥ 90% | '
            '(Documented models / Active models) x 100 | Closes gap 4 | '
            '12 months |\n')
        header, rows = _main_table(self._rebuild(mixed))
        self.assertEqual(len(header), 9)
        self.assertEqual(rows[2][1], 'Model Explainability Coverage')
        self.assertEqual(rows[2][3], '≥ 90%')
        self.assertEqual(
            rows[2][4], '(Documented models / Active models) x 100')
        self.assertEqual(rows[2][8], '12 months')


if __name__ == '__main__':
    unittest.main()
