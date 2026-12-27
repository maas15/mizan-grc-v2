"""Guides, traceability, roadmap, KPIs and wording follow the document's own
gaps and the user's input, on screen and in the exported file."""
import re

from release_engine.arabic_language_gate import _apply_glue_split
from release_engine.traceability_substance_model import (
    TRACE_CANONICAL_REGISTRY as REG, _bad_mapping,
)
from release_engine_v3 import org_facts
from release_engine_v3.display_parity import display_as_exported
from release_engine_v3.document_gap_links import (
    match_gap_guides, trace_tables,
)
from release_engine_v3.generated_gaps import (
    arabic_role, merge_generated_gaps, repeats_catalogue,
)
from release_engine_v3.rel34_visible_output_quality import (
    CYBER_GAP_ACTION_CATALOG as GUIDES,
)

OWN = ['بوابة المدفوعات بلا حماية من الاحتيال', 'قصور تغطية SIEM للأنظمة الحرجة']
NAMES = OWN + [REG['dlp']['expected_gap'], REG['ecc_vulnerability']['expected_gap'],
               REG['data_classification']['expected_gap']]


def test_each_guide_has_the_steps_of_its_own_gap():
    own = [{'title': f'دليل تطبيق الفجوة {i}: {n}', 'rows': [['1', n]]}
           for i, n in enumerate(OWN, 1)]
    generic = [{'title': e['title'], 'rel34_gap_key': e['key'],
                'rows': [['1', e['steps'][0][0]]]} for e in GUIDES]
    out = match_gap_guides(own + generic, NAMES)
    assert [t['title'] for t in out] == [
        f'دليل تطبيق الفجوة {i}: {n}' for i, n in enumerate(NAMES, 1)]
    assert 'التسريب' in out[2]['rows'][0][1]
    assert 'مسح' in out[3]['rows'][0][1]
    assert 'التصنيف' in out[4]['rows'][0][1]


def test_guides_of_other_domains_are_left_alone():
    t = [{'title': 'دليل آخر', 'rows': [['1', 'x']]}]
    assert match_gap_guides(t, ['ضعف جودة سجلات العملاء']) == t


def test_traceability_names_the_gaps_of_the_document():
    split = [
        {'schema': 'trace_fw_gap', 'title': 'NCA ECC — الفجوات',
         'rows': [['NCA ECC', REG[f]['capability'], REG[f]['expected_gap']]
                  for f in ('ecc_soc', 'dlp')]},
        {'schema': 'trace_fw_init', 'title': 'NCA ECC — المبادرات',
         'rows': [['NCA ECC', REG['dlp']['initiative'], 'م', 'خ']]}]
    gaps = {'tables': [{'header': ['#', 'الفجوة', 'الوصف', 'الأولوية', 'الحالة'],
                        'rows': [[str(i), n, '', 'عالية', 'مفتوحة']
                                 for i, n in enumerate(NAMES[:3], 1)]}]}
    road = {'tables': [{'header': ['المرحلة', 'الفترة', 'المبادرة', 'المسؤول',
                                   'المخرج', 'الإطار'],
                        'rows': [['1', '1', f'إغلاق فجوة: {OWN[0]}', 'م',
                                  'حماية مفعلة', 'NCA ECC'],
                                 ['2', '2', 'متطلب SAMA CSF: تقييم مخاطر '
                                  'الأطراف الثالثة ومراقبتها', 'م', 'سجل',
                                  'SAMA CSF']]}]}
    blob = str(trace_tables(split, gaps, road))
    assert all(n in blob for n in NAMES[:3])
    assert REG['ecc_soc']['expected_gap'] not in blob
    assert f'إغلاق فجوة: {OWN[0]}' in blob and 'SAMA CSF — المبادرات' in blob


def test_export_gate_accepts_own_gap_and_refuses_another_subject():
    assert not _bad_mapping('ecc_soc', OWN[1])
    assert _bad_mapping('data_classification', 'ضعف إدارة الحسابات المميزة')
    assert _bad_mapping('ecc_incident_response', REG['ecc_soc']['expected_gap'])


def test_roadmap_repeats_no_catalogue_initiative_but_keeps_challenges():
    said = 'حسابات مدراء مشتركة بين الفروع. عزل شبكة الصراف الآلي'
    assert repeats_catalogue('غياب فريق CSIRT وخطة الاستجابة للحوادث', said)
    assert repeats_catalogue(OWN[1], said)
    assert not repeats_catalogue('حسابات مدراء مشتركة بين الفروع', said)
    assert not repeats_catalogue('حسابات PAM مشتركة بين مدراء الفروع', said)
    assert not repeats_catalogue(OWN[0], said)


def test_in_place_technology_gets_coverage_steps():
    from release_engine_v3.rel32_registries import resolve_gap_family_registry
    order, reg = resolve_gap_family_registry('cyber')
    text = ('| # | الفجوة | الوصف | الأولوية |\n|---|---|---|---|\n'
            f'| 1 | {OWN[0]} | وصف | عالية |\n')
    rows = merge_generated_gaps(text, reg, order, domain='cyber',
                                technologies=['المصادقة متعددة العوامل'])
    iam = next(r for r in rows if r['family'] == 'ecc_iam')
    assert 'لا تغطيه' in iam['steps'][0]['action']
    assert all(len(r['steps']) == 3 for r in rows if not r['specific'])


def test_wording():
    assert arabic_role('Cybersecurity Governance Lead بالتنسيق مع الشبكات') == (
        'مدير حوكمة الأمن السيبراني بالتنسيق مع الشبكات')
    assert _apply_glue_split('الأجهزة المعزولة للمعاملات') == (
        'الأجهزة المعزولة للمعاملات')
    assert _apply_glue_split('للتعاملمعهم') != 'للتعاملمعهم'
    long = 'تحدٍ أول طويل. ' * 80
    assert org_facts.whole_sentences(long).endswith('تحدٍ أول طويل')
    assert org_facts.whole_sentences('شبكة واحدة للزوار والأقسام السريرية.') == (
        'شبكة واحدة للزوار والأقسام السريرية')


KPIS = '''## 6. مؤشرات الأداء الرئيسية

| # | وصف المؤشر | القيمة المستهدفة | صيغة الاحتساب | مصدر البيانات/الأداة | تواتر القياس |
|---||---||---||---||---||---|
| 1 | نسبة تغطية تصنيف البيانات الحساسة | ≥ 95% | عدد البيانات المُشفّرة / الإجمالي × 100 | منصة التشفير | شهري |
| 2 | نسبة أجهزة الصراف المعزولة شبكياً | 100% خلال 12 شهراً | عدد الأجهزة المعزولة / إجمالي الأجهزة × 100 | إدارة الشبكات | شهري |
| 3 | معدل إكمال التدريب | < 5% | عدد من فشلوا في اختبار التصيد / الإجمالي × 100 | المنصة | شهري |

## 7. تقييم الثقة

نص
'''


def test_screen_shows_a_complete_kpi_table():
    out = display_as_exported(KPIS, lang='ar', domain='cyber',
                              selected=['NCA ECC'])
    assert '---||---' not in out and '| النوع |' in out and '| المالك |' in out
    assert 'نسبة أجهزة الصراف المعزولة شبكياً | KPI | 100%' in out
    assert 'إدارة الشبكات | شهري' in out
    assert 'المُشفّرة' not in out and 'معدل إكمال التدريب' not in out
    assert not re.search(r'(?m)^\|[-|]+\|\n\n\|', out)
    assert out.rstrip().endswith('نص')
    again = display_as_exported(out, lang='ar', domain='cyber',
                                selected=['NCA ECC'])
    assert again == out


def test_no_doubled_separator_is_written():
    src = open('app.py', encoding='utf-8').read()
    assert "'|'.join(['---|']" not in src


def test_requirement_row_cites_its_own_framework():
    from release_engine_v3.framework_requirements import own_framework_rows
    name = 'متطلب SAMA CSF: تقييم مخاطر الأطراف الثالثة ومراقبتها'
    rows = own_framework_rows({'rows': [
        ['1', '1', name, 'م', 'خ', 'NCA ECC'],
        ['1', '1', 'تشغيل SOC', 'م', 'خ', 'NCA ECC']]})['rows']
    assert [r[-1] for r in rows] == ['SAMA CSF', 'NCA ECC']
