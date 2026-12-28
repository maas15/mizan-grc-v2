"""The PDF table check runs without the layout model, once per file; the
renamed indicator has the same data source on screen and in the files."""
import os
import sys
from io import BytesIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from release_engine_v3 import display_parity as dp  # noqa: E402
from release_engine_v3 import pdf_tables  # noqa: E402
from release_engine_v3 import rel32_kpi_main_schema_evidence as ev  # noqa: E402


class _New:
    def find_tables(self, clip=None, use_layout=True):
        return ('new', use_layout)


class _Wrapped:
    def find_tables(self, *args, **kwargs):
        return ('wrapped', kwargs)


class _Old:
    def find_tables(self, clip=None):
        return 'old'


class _OldWrapped:
    def find_tables(self, *args, **kwargs):
        if kwargs:
            raise TypeError('unexpected keyword')
        return 'old'


def test_tables_are_found_without_the_layout_model():
    assert pdf_tables.find_page_tables(_New()) == ('new', False)
    assert pdf_tables.find_page_tables(_Wrapped()) == (
        'wrapped', {'use_layout': False})
    assert pdf_tables.find_page_tables(_Old()) == 'old'
    assert pdf_tables.find_page_tables(_OldWrapped()) == 'old'


def _pdf():
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.platypus import SimpleDocTemplate, Table
    rows = [list(ev.REL32_KPI_MAIN_EXPECTED_SCHEMA_EN)] + [
        [str(i), f'Metric {i}', 'KPI', '90%', 'a / b', 'SIEM', 'Monthly',
         'SOC Manager'] for i in range(1, 6)]
    buf = BytesIO()
    SimpleDocTemplate(buf, pagesize=landscape(A4)).build(
        [Table(rows, style=[('GRID', (0, 0), (-1, -1), 0.5, colors.black)])])
    return buf.getvalue()


def test_rows_are_read_once_per_file(monkeypatch):
    raw, reads = _pdf(), []
    real = ev._read_kpi_rows_from_pdf_tables
    monkeypatch.setattr(ev, '_LAST_PDF_ROWS', {})
    monkeypatch.setattr(ev, '_read_kpi_rows_from_pdf_tables',
                        lambda b: reads.append(1) or real(b))
    first = ev._kpi_rows_from_pdf_tables(raw)
    assert [r[1] for r in first] == [f'Metric {i}' for i in range(1, 6)]
    first[0][1] = 'changed by a caller'
    assert ev._kpi_rows_from_pdf_tables(raw)[0][1] == 'Metric 1'
    assert len(reads) == 1
    assert ev._kpi_rows_from_pdf_tables(b'not a pdf') == []
    assert len(reads) == 2


def test_renamed_indicator_takes_the_source_of_the_exported_file():
    text = '\n'.join([
        '## 6. مؤشرات الأداء', '',
        '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | '
        'مصدر | التكرار | المالك |', '|---|---|---|---|---|---|---|---|',
        '| 1 | معدل نجاح تمارين التوعية ومقاومة التصيد | KPI | ≥ 85% | '
        'المشاركون الناجحون / إجمالي المشاركين × 100 | منصة التوعية | '
        'ربع سنوي | مدير التوعية |', ''])
    out = dp.kpi_rows_as_exported(text, 'ar', 'Cyber Security')
    assert 'معدل فشل اختبارات التصيد الاحتيالي' in out
    assert '| منصة محاكاة التصيد |' in out and 'منصة التوعية' not in out
