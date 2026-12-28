"""Every assessment guide measures the indicator it is titled after."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from release_engine_v3 import display_parity as dp  # noqa: E402
from release_engine_v3 import export_presentation as ep  # noqa: E402

LEAK = ['4', 'عدد حوادث تسرب البيانات الحرجة', 'KRI', '0 حوادث حرجة',
        'عدد حوادث تسرب البيانات الحرجة خلال الفترة', 'منصة التشفير / DLP',
        'ربع سنوي', 'مدير الامتثال']
FAIL = ['7', 'معدل فشل اختبارات التصيد الاحتيالي', 'KRI', 'أقل من 5%',
        '(الراسبون ÷ المختبَرون) × 100', 'منصة محاكاة التصيد', 'ربع سنوي',
        'مدير التوعية']


def _guide(num, name, method, formula, tool, evidence, interpret):
    return {'title': f'دليل تقييم المؤشر رقم {num}: {name}', 'rows': [
        ['1', method, tool, 'م', evidence],
        ['2', f'تطبيق صيغة الاحتساب: {formula}', tool, 'م', 'قيمة المؤشر'],
        ['3', interpret, '—', 'م', 'تقرير التقييم']]}


G4 = _guide('4', LEAK[1], 'تقييم الامتثال للأطر المرجعية',
            'البيانات المشفرة / الإجمالي × 100', LEAK[5],
            'مصفوفة الامتثال', 'تحقيق الهدف يحقق الحد التنظيمي')
G7 = _guide('7', FAIL[1], 'تحليل نتائج التوعية',
            'المشاركون الناجحون / إجمالي المشاركين × 100', 'منصة التوعية',
            'تقارير LMS', '≥ 85% يدل على وعي فعّال')


def _document():
    out = ['## 5. خارطة الطريق', '', 'نص', '', '## 6. مؤشرات الأداء', '',
           '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | '
           'مصدر | التكرار | المالك |', '|---|---|---|---|---|---|---|---|',
           dp._row(LEAK), dp._row(FAIL), '',
           '### أدلة تقييم مؤشرات الأداء', '',
           '| المؤشر | طريقة التقييم | الحد المستهدف | دليل القبول | '
           'تفسير النتيجة |', '|---|---|---|---|---|',
           f'| {LEAK[1]} | تقييم الامتثال | {LEAK[3]} | مصفوفة | تحقيق الهدف |',
           f'| {FAIL[1]} | تحليل | {FAIL[3]} | تقارير | ≥ 85% يدل على وعي |',
           '']
    for g in (G4, G7):
        out += ['#### ' + g['title'],
                '| الخطوة | الإجراء | الأداة/النظام | المسؤول | المخرج |',
                '|---|---|---|---|---|', *map(dp._row, g['rows']), '']
    return '\n'.join(out + ['## 7. تقييم الثقة', '', 'نص', ''])


def test_on_screen_guides_state_the_formula_and_target_of_the_table():
    out = dp.kpi_guides_as_table(_document())
    g4, g7 = out.split('#### ')[1:]
    assert LEAK[4] in g4 and 'المشفرة' not in g4 and 'الامتثال للأطر' not in g4
    assert 'تسجيل 0 حوادث حرجة يحقق الحد المستهدف' in g4
    assert FAIL[4] in g7 and 'الناجحون' not in g7 and '85%' not in g7
    assert 'أقل من 5% يدل على وعي فعّال' in g7
    assert 'منصة التوعية' not in g7 and FAIL[5] in g7
    summary = out.split('### أدلة')[1].split('####')[0]
    assert '85%' not in summary and 'تقييم الامتثال' not in summary
    # the rest of the document is not touched, and nothing changes twice
    assert out.startswith(_document().split('### أدلة')[0])
    assert out.endswith('## 7. تقييم الثقة\n\nنص\n')
    assert dp.kpi_guides_as_table(out) == out


def test_exported_leak_guide_counts_incidents():
    block = {'tables': [{'schema': 'kpi_main', 'rows': [LEAK, FAIL]}]}
    out = ep.polish_export_blocks(
        {'kpi_kri_framework': block,
         'appendices': {'kpi_guide_tables': [G4, G7]}}, ['NCA ECC'], 'ar')
    g4, g7 = out['appendices']['kpi_guide_tables']
    assert [r[1] for r in g4['rows']] == [
        ep.LEAK_GUIDE_AR['method'], 'تطبيق صيغة الاحتساب: ' + LEAK[4],
        'تسجيل 0 حوادث حرجة يحقق الحد المستهدف']
    assert g4['rows'][0][4] == ep.LEAK_GUIDE_AR['evidence']
    assert g7['rows'][0][2] == g7['rows'][1][2] == FAIL[5]


def test_a_leak_ratio_and_texts_without_a_table_keep_their_guides():
    ratio = list(LEAK)
    ratio[4] = 'الحوادث المغلقة / الإجمالي × 100'
    assert ep.align_guide_steps([G4], [ratio])[0]['rows'][0] == G4['rows'][0]
    assert ep.align_guide_steps([G4], []) == [G4]
    assert dp.kpi_guides_as_table('نص بلا جدول') == 'نص بلا جدول'
