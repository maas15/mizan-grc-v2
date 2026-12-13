"""Pin CCC coverage supplement identity without model or network calls."""
import json
import re

import unittest

from release_engine_v3.pr146_coverage_delta import (
    coverage_delta_prompt, merge_coverage_delta, plan_coverage_delta,
)
from tests.fixtures.pr146_provider_strategy import provider_sections

INDICATOR = 'نسبة تطبيق MFA على الحسابات المميزة للمستأجر السحابي غيم-73'
FORMULA = 'عدد حسابات المستأجر ذات MFA مختبر / إجمالي حسابات المستأجر المميزة × 100'
STEPS = """
| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |
|---|---|---|---|---|
| 1 | مطابقة الجرد | سجل المستأجر | محلل الهوية | قائمة الحسابات |
| 2 | اختبار MFA لكل حساب مميز | سجل المصادقة | محلل الهوية | نتيجة موثقة |
| 3 | وسم القياس غير متاح عند غياب الحسابات | جدول القياس | مدير الهوية | حالة القياس |
| 4 | اعتماد النتيجة | سجل القياس | مدير الهوية | نتيجة معتمدة |
""".strip()
HEADER = ('| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |\n'
          '|---|---|---|---|---|---|---|---|')


def case(label='', *, guide_id=None, guide_formula=FORMULA):
    original = provider_sections()['kpis'].rstrip()
    rows = re.findall(r'^\| (\d+) \| ([^|]+?) \| [^|]+ \| [^|]+ \| ([^|]+?) \|', original, re.M)
    assert len(rows) == 12
    guides = [f'#### دليل تقييم المؤشر رقم {i}: {name}\n\n{STEPS}\n\n**الصيغة:** {formula}'
              for i, name, formula in rows]
    source = original + '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(guides) + '\n'
    plan = plan_coverage_delta(source, 'kpi_main')
    assert plan and plan.next_id == '13'
    idx = plan.next_id
    reply = (f'{HEADER}\n| {idx} | {INDICATOR} | KPI | ≥ 95% | {FORMULA} | '
             'جرد حسابات المستأجر وسجل اختبار MFA | شهري | مدير الهوية السحابية |\n\n'
             f'#### دليل تقييم المؤشر رقم {guide_id or idx}{label}\n\n{STEPS}\n\n'
             f'**الصيغة:** {guide_formula}')
    return source, original, guides, plan, reply


def test_ccc_delta_requests_id_only_and_binds_exact_new_name_without_changing_old_guides():
    source, original, guides, plan, reply = case()
    prompt = coverage_delta_prompt(plan, 'سياق اصطناعي', 'CCC:measurable_kpi')
    assert 'CCC_KPI_JSON:\n' in prompt
    assert 'اكتب الصيغة مرة واحدة في row.formula' in prompt
    result = merge_coverage_delta(plan, reply)
    assert result.startswith(original + '\n| 13 |')
    for guide in guides:
        assert result.count(guide) == 1
    assert result.count(f'#### دليل تقييم المؤشر رقم 13: {INDICATOR}') == 1
    assert plan.source == source


FAILURES = [
    (': نسبة مراجعة حسابات أخرى', None, FORMULA, 'kpi_guide_name_mismatch'),
    ('', '12', FORMULA, 'kpi_guide_unrequested_or_duplicate'),
    ('', None, 'صيغة مختلفة', 'kpi_guide_content_or_formula_invalid'),
]
class CoverageDeltaGuideIdentityTest(unittest.TestCase):
    def test_id_only(self):
        test_ccc_delta_requests_id_only_and_binds_exact_new_name_without_changing_old_guides()

    def test_conflicting_replies(self):
        for label, guide_id, formula, error in FAILURES:
            with self.subTest(error=error):
                source, _, _, plan, reply = case(label, guide_id=guide_id, guide_formula=formula)
                with self.assertRaisesRegex(ValueError, error):
                    merge_coverage_delta(plan, reply)
                self.assertEqual(plan.source, source)


def ccc_payload():
    return {'row': {'row_num': '13', 'indicator': INDICATOR, 'type': 'KPI',
                    'target': '≥ 95%', 'formula': FORMULA,
                    'source': 'جرد حسابات المستأجر وسجل اختبار MFA',
                    'frequency': 'شهري', 'owner': 'مدير الهوية السحابية'},
            'steps': [dict(zip(('step', 'action', 'system', 'owner', 'output'),
                               (value.strip() for value in line.strip('|').split('|'))))
                      for line in STEPS.splitlines()[2:]]}


class TypedCoverageDeltaTest(unittest.TestCase):
    def test_single_formula_and_exact_prior_guides(self):
        _, original, guides, plan, _ = case()
        result = merge_coverage_delta(plan, json.dumps(ccc_payload(), ensure_ascii=False))
        self.assertTrue(result.startswith(original + '\n| 13 |'))
        self.assertEqual(result.count(FORMULA), 2)
        self.assertIn('#### دليل تقييم المؤشر رقم 13: ' + INDICATOR, result)
        self.assertTrue(all(result.count(guide) == 1 for guide in guides))

    def test_rejects_extra_formula_wrong_id_duplicate_steps_and_injection(self):
        for name, changes in (
                ('shape', lambda p: p.update(guide_formula='صيغة مختلفة')),
                ('row', lambda p: p['row'].update(row_num='12')),
                ('step', lambda p: p['steps'][1].update(step='1')),
                ('cell', lambda p: p['row'].update(source='سجل | قيمة دخيلة'))):
            _, _, _, plan, _ = case()
            data = ccc_payload()
            changes(data)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'ccc_delta_json_' + name):
                merge_coverage_delta(plan, json.dumps(data, ensure_ascii=False))
