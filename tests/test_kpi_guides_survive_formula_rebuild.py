"""KPI assessment guides that follow the formula table are kept.

In the compiled Arabic layout the KPI section is: main table, then
"### صيغة الاحتساب", then "### أدلة تقييم مؤشرات الأداء" with one "####"
guide per KPI. Rebuilding the formula table used to discard everything up
to the next "## " heading, so the guides never reached the Arabic PDF.
"""
import professional_strategy_render as psr
from release_engine import kpi_model as km

_AR = """## مؤشرات الأداء الرئيسية

| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |
|---|---|---|---|---|---|---|---|
| 1 | نسبة تغطية حوكمة البيانات | KPI | 95% | مجالات مغطاة ÷ إجمالي المجالات × 100 | منصة الحوكمة | ربع سنوي | CDO |
| 2 | نسبة اكتمال البيانات الحرجة | KPI | 95% | حقول مكتملة ÷ حقول مطلوبة × 100 | أداة الجودة | شهري | مدير الجودة |

### صيغة الاحتساب

| # | المؤشر | صيغة الاحتساب | مصدر البيانات |
|---|---|---|---|
| 1 | نسبة تغطية حوكمة البيانات | مجالات مغطاة ÷ إجمالي المجالات × 100 | منصة الحوكمة |
| 2 | نسبة اكتمال البيانات الحرجة | حقول مكتملة ÷ حقول مطلوبة × 100 | أداة الجودة |

### أدلة تقييم مؤشرات الأداء

#### دليل تقييم المؤشر رقم 1: نسبة تغطية حوكمة البيانات

| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |
|---|---|---|---|---|
| 1 | مراجعة مؤشرات الحوكمة والسياسات | منصة الحوكمة | CDO | سجلات الحوكمة |
| 2 | تطبيق صيغة الاحتساب | منصة الحوكمة | CDO | قيمة المؤشر |

#### دليل تقييم المؤشر رقم 2: نسبة اكتمال البيانات الحرجة

| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |
|---|---|---|---|---|
| 1 | جمع البيانات من المصدر المحدد | أداة الجودة | مدير الجودة | سجلات القياس |
"""


def test_split_keeps_guides_in_the_tail():
    main, tail = km._split_kpi_main_and_tail(_AR)
    assert tail.startswith('### أدلة تقييم مؤشرات الأداء')
    assert 'دليل تقييم المؤشر رقم 2' in tail


def test_formula_rebuild_keeps_every_guide():
    out = km._sync_kpi_formula_appendix(_AR, lang='ar')
    assert out.count('#### دليل تقييم المؤشر رقم') == 2
    assert 'مراجعة مؤشرات الحوكمة والسياسات' in out
    assert 'جمع البيانات من المصدر المحدد' in out


def test_family_repair_keeps_guides_and_still_passes():
    out, diag = km.repair_kpi_canonical_families(
        {'kpis': _AR}, lang='ar', backend={'domain': 'data'})
    assert out['kpis'].count('#### دليل تقييم المؤشر رقم') == 2
    # guide step rows are not counted as formula rows
    assert diag['main_formula_row_count_match'] is True
    assert diag['kpi_canonical_repair_passed'] is True


def test_guides_reach_the_appendix_after_the_repair():
    out, _ = km.repair_kpi_canonical_families(
        {'kpis': _AR}, lang='ar', backend={'domain': 'data'})
    guides = psr.extract_kpi_assessment_guides(out['kpis'], 'ar')
    assert len(guides['step_tables']) == 2
    assert guides['step_tables'][0]['rows'][0][1] == (
        'مراجعة مؤشرات الحوكمة والسياسات')


def test_section_without_guides_is_unchanged_in_shape():
    text = _AR.split('### أدلة تقييم مؤشرات الأداء')[0]
    main, tail = km._split_kpi_main_and_tail(text)
    assert tail == ''
    out = km._sync_kpi_formula_appendix(text, lang='ar')
    assert out.count('| 1 | نسبة تغطية حوكمة البيانات |') == 2


def test_formula_columns_are_single_line_and_widest():
    main = psr.get_pdf_table_layout_profile('kpi_main', 8)
    assert main['single_line_columns'] == (4,)
    assert max(main['col_weights']) == main['col_weights'][4]
    assert abs(sum(main['col_weights']) - 1.0) < 1e-6
    formula = psr.get_pdf_table_layout_profile('kpi_formula', 4)
    assert formula['single_line_columns'] == (2,)
    assert max(formula['col_weights']) == formula['col_weights'][2]
    assert abs(sum(formula['col_weights']) - 1.0) < 1e-6


def test_appendix_title_does_not_repeat_the_kpi_subheading():
    # the visible-quality check allows this phrase once in the document
    assert 'أدلة تقييم مؤشرات الأداء' not in psr.KPI_GUIDE_APPENDIX_TITLE_AR
