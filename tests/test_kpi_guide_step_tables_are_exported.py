"""KPI assessment-guide step tables reach the exported document.

They were dropped whenever the KPI section had a main table, so each guide
showed only its heading and formula. They are now exported in their own
appendix, with the guide's own five columns.
"""
import professional_strategy_render as psr

_EN = """## 6. KPIs

| # | KPI Description | Type | Target Value | Calculation Formula | Source | Frequency | Owner |
|---|---|---|---|---|---|---|---|
| 1 | AI Governance Policy Compliance Rate | KPI | >= 95% | (Compliant initiatives / Total initiatives) x 100 | AI register | Quarterly | AI Ethics Officer |

### KPI Assessment Guidelines

#### KPI #1 Assessment Guide: AI Governance Policy Compliance Rate

| Step | Action | Tool / System | Owner | Output |
|---|---|---|---|---|
| 1 | Extract the source records for the reporting period | AI Model Registry | AI Ethics Officer | Source extract |
| 2 | Recalculate the indicator and report it to the AI Ethics Board | Dashboard | Head of AI Governance | Quarterly report |

**Formula:** (Compliant initiatives / Total initiatives) x 100
"""

_AR = """## 6. مؤشرات الأداء

| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |
|---|---|---|---|---|---|---|---|
| 1 | نسبة الالتزام بسياسات الحوكمة | KPI | 95% | (المبادرات الملتزمة / إجمالي المبادرات) × 100 | سجل الحوكمة | ربع سنوي | مسؤول الأخلاقيات |

### أدلة تقييم مؤشرات الأداء

#### دليل تقييم المؤشر رقم 1: نسبة الالتزام بسياسات الحوكمة

| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |
|---|---|---|---|---|
| 1 | استخراج السجلات المصدرية | سجل النماذج | مسؤول الأخلاقيات | مستخرج السجلات |
| 2 | مطابقة السجل المعتمد | سجل النماذج | مدير المخاطر | قائمة مطابقة |
"""


def _enrich(kpis, lang):
    model = {'lang': lang, 'domain': 'ai', 'blocks': {}}
    return psr.enrich_professional_blocks(
        model, {'kpis': kpis}, {'domain': 'ai'}, lang)['blocks']


def test_extractor_returns_step_tables_in_guide_columns():
    out = psr.extract_kpi_assessment_guides(_EN, 'en')
    tbl = out['step_tables'][0]
    assert tbl['schema'] == 'kpi_guide'
    assert tbl['header'] == [
        'Step', 'Action', 'Tool / System', 'Owner', 'Output']
    assert tbl['rows'][0] == [
        '1', 'Extract the source records for the reporting period',
        'AI Model Registry', 'AI Ethics Officer', 'Source extract']
    assert tbl['title'].startswith('KPI #1 Assessment Guide')


def test_cells_follow_the_source_header_when_a_column_is_missing():
    text = _EN.replace(
        '| Step | Action | Tool / System | Owner | Output |\n|---|---|---|---|---|',
        '| Step | Action | Owner | Output |\n|---|---|---|---|').replace(
        ' | AI Model Registry', '').replace(' | Dashboard', '')
    row = psr.extract_kpi_assessment_guides(text, 'en')['step_tables'][0]['rows'][0]
    assert row[2] == '—'
    assert row[3] == 'AI Ethics Officer'
    assert row[4] == 'Source extract'


def test_english_model_carries_the_guides_in_an_appendix():
    blocks = _enrich(_EN, 'en')
    appx = blocks['appendices']
    assert appx['kpi_guide_title'] == psr.KPI_GUIDE_APPENDIX_TITLE_EN
    assert len(appx['kpi_guide_tables']) == 1
    assert len(appx['kpi_guide_tables'][0]['rows']) == 2
    # the KPI section itself still holds only the main / formula tables
    schemas = [t.get('schema') for t in blocks['kpi_kri_framework']['tables']]
    assert 'kpi_guide' not in schemas and 'gap_action' not in schemas


def test_arabic_model_carries_the_guides_in_an_appendix():
    blocks = _enrich(_AR, 'ar')
    appx = blocks['appendices']
    assert appx['kpi_guide_title'] == psr.KPI_GUIDE_APPENDIX_TITLE_AR
    tbl = appx['kpi_guide_tables'][0]
    assert tbl['header'] == list(psr.SCHEMA_KPI_GUIDE_AR)
    assert tbl['rows'][1][1] == 'مطابقة السجل المعتمد'
    assert tbl['rows'][1][3] == 'مدير المخاطر'


def test_no_appendix_when_the_strategy_has_no_guides():
    text = _EN.split('### KPI Assessment Guidelines')[0]
    blocks = _enrich(text, 'en')
    assert not (blocks.get('appendices') or {}).get('kpi_guide_tables')


def test_long_step_cells_wrap_instead_of_blocking_the_pdf():
    prof = psr.get_pdf_table_layout_profile('kpi_guide', 5)
    assert set(prof['wrap_columns']) >= {1, 4}
    assert abs(sum(prof['col_weights']) - 1.0) < 1e-6
