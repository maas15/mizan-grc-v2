"""Parts of one strategy, English strategies kept as written, own indicators."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('ADMIN_PASSWORD', 'x')
os.environ.setdefault('SECRET_KEY', 'y' * 40)

import app as A  # noqa: E402
from release_engine_v3 import written_strategy as W  # noqa: E402
from release_engine_v3.strategy_prompt_rules import (  # noqa: E402
    PARTS, join_parts, part_prompt)


def _table(head, rows):
    n = head.count('|') - 1
    return head + '\n' + '|---' * n + '|\n' + '\n'.join(rows)


def _english():
    r = lambda n, text: [f'| {i} | {text} {i} | value {i} | done {i} | 6 months |'
                         for i in range(1, n + 1)]
    pad = 'The hospital closes the gaps found in its own clinics first. ' * 4
    return {
        'vision': '## 1. Vision & Objectives\n\n**Vision:**\n\n' + pad + '\n\n'
        + _table('| # | Objective | Target Metric | Justification | Timeframe |', r(5, 'Register models')),
        'pillars': '## 2. Strategic Pillars\n\n' + pad + '\n\n'
        + _table('| # | Initiative | Description | Expected Deliverable | Time |', r(6, 'Review')),
        'environment': '## 3. Business Environment & Regulatory Context\n\n' + pad,
        'gaps': '## 4. Gap Analysis\n\n'
        + _table('| # | Gap | Description | Priority | Status |', r(3, 'No model register'))
        + '\n\n' + _table('| Activity | Responsible | Accountable | Timeline | Output |', r(3, 'Build')),
        'roadmap': '## 5. Implementation Roadmap\n\n'
        + _table('| # | Activity | Owner | Timeline | Deliverable |', r(6, 'Build')),
        'kpis': '## 6. Key Performance Indicators\n\n'
        + _table('| # | KPI Description | Target | Formula | Owner |', r(4, 'Rate')),
        'confidence': '## 7. Confidence Assessment & Risks\n\n**Confidence Score:** 70%\n\n'
        + _table('| # | Factor | Description | Importance | Note |', r(3, 'Support')) + '\n\n'
        + _table('| # | Risk | Likelihood | Impact | Plan |', r(4, 'Delay')),
    }


class Parts(unittest.TestCase):
    def test_every_section_is_asked_for_once(self):
        keys = [k for part in PARTS for k in part]
        self.assertEqual(sorted(keys), sorted(W.ORDER))
        self.assertIn('الأقسام 5 و6 فقط', part_prompt('x', ('roadmap', 'kpis'), 'ar'))
        self.assertIn('only section 4 of', part_prompt('x', ('gaps',), 'en'))

    def test_a_section_from_another_part_is_left_out(self):
        s = _english()
        text = join_parts(
            [(('gaps',), s['vision'] + '\n[SECTION]\n' + s['gaps']),
             (('vision', 'pillars', 'environment'),
              '\n\n[SECTION]\n\n'.join(s[k] for k in PARTS[0]))],
            A._section_of_heading)
        self.assertEqual(text.count('## 1. Vision'), 1)
        self.assertLess(text.index('## 1.'), text.index('## 4.'))

    def test_the_hidden_data_block_is_no_longer_requested(self):
        src = open(A.__file__, encoding='utf-8').read()
        self.assertNotIn('end your response with <json_sync>', src)


class WrittenEnglish(unittest.TestCase):
    def test_complete_answer_is_accepted_as_it_is(self):
        s = _english()
        got = W.split('\n\n[SECTION]\n\n'.join(s.values()), A._section_of_heading)
        self.assertEqual(W.problems(got), {})
        self.assertIn('No model register 2', got['gaps'])

    def test_unusable_sections_are_named(self):
        s = _english()
        s['kpis'] = s['kpis'][:-20]
        s['roadmap'] = ''
        s['gaps'] += '\n\nنص عربي'
        bad = W.problems(s)
        self.assertEqual(set(bad), {'kpis', 'roadmap', 'gaps'})

    def test_the_drafting_notice_is_not_part_of_the_document(self):
        s = _english()
        s['vision'] = s['vision'].replace(
            '\n\n**Vision', '\n\n> **DRAFT DOCUMENT**\n> generated\n\n**Vision', 1)
        self.assertNotIn('DRAFT', W.cleaned(s)['vision'])

    def test_only_marked_records_are_exported_as_written(self):
        self.assertTrue(W.is_as_written({'_contract_meta': {'as_written': True}}))
        self.assertFalse(W.is_as_written({'vision': 'x'}))
        self.assertIsNone(A._written_strategy_sections({'sections_json': None}))


class Indicators(unittest.TestCase):
    HEAD = ('| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | '
            'مصدر | التكرار | المالك |\n|---|---|---|---|---|---|---|---|\n')

    def _merge(self, rows):
        from release_engine_v3.generated_kpis import merge_generated_kpis
        from release_engine_v3.rel32_registries import (
            DT_KPI_CANONICAL_REGISTRY as R)
        return merge_generated_kpis(self.HEAD + rows, R, list(R), domain='dt')

    def test_own_indicators_come_first_and_replace_their_subject(self):
        out = self._merge(
            '| 1 | مستوى تكامل نظام المختبر مع الملف الطبي | KPI | 100% | '
            '(الطلبات المرسلة رقمياً ÷ إجمالي الطلبات) × 100 | نظام المختبر | شهري | مدير التكامل |\n')
        self.assertIn('المختبر', out[0]['name'])
        names = [r['name'] for r in out]
        self.assertNotIn('نسبة تكامل الأنظمة عبر API', names)
        self.assertLessEqual(len(out), 12)

    def test_a_row_shifted_by_one_cell_is_not_an_indicator(self):
        out = self._merge(
            '| 1 | نسبة إغلاق الفجوات | KPI | (المغلق ÷ الإجمالي) × 100 | '
            'نضج Digital | خلال 9 أشهر | ربع سنوي | مدير |\n')
        self.assertNotIn('نسبة إغلاق الفجوات', [r['name'] for r in out])

    def test_a_guide_is_about_its_indicator_and_target(self):
        from release_engine_v3.rel32_kpi_assessment_guides import (
            _defaults_for_row)
        g = _defaults_for_row({'name': 'نسبة توثيق بيانات التدريب', 'target': '100%',
                               'family': 'awareness_phishing'}, 'ar')
        self.assertNotIn('التصيد', g['method'])
        g = _defaults_for_row({'name': 'نسبة تصنيف البيانات', 'target': '100%',
                               'family': 'data_classification'}, 'ar')
        self.assertIn('100%', g['interpret'])
        self.assertNotIn('90', g['interpret'])
        g = _defaults_for_row({'name': 'DLP coverage', 'target': '90%',
                               'family': 'dlp'}, 'en')
        self.assertNotRegex(' '.join(g.values()), '[\u0600-\u06ff]')


class Texts(unittest.TestCase):
    def test_a_cut_text_does_not_end_on_half_a_phrase(self):
        from release_engine_v3.org_sections import _clause, _cut
        t = ('لا يوجد سجل رسمي يوثق النماذج المستخدمة في المستشفى (جهة المورد، '
             'الإصدار، نطاق التطبيق، تاريخ النشر)، مما يتعارض مع مبدأ الشفافية')
        out = _cut(t, 90)
        self.assertEqual(out.count('('), out.count(')'))
        self.assertFalse(out.endswith(('دون', 'مما', 'مع')))
        self.assertEqual(_clause('كلمة ' * 40, 60), '')

    def test_a_gap_without_steps_gets_a_guide_to_its_closure(self):
        from release_engine_v3.generated_gaps import _closing_steps
        s = _closing_steps('اعتماد نقاط مراجعة', 'غياب المراجعة', 'المدير')
        self.assertEqual(len(s), 3)
        self.assertEqual(s[0]['action'], 'اعتماد نقاط مراجعة')
        self.assertIn('غياب المراجعة', s[-1]['output'])

    def test_a_conditional_page_break_survives_the_story_check(self):
        from reportlab.platypus import CondPageBreak
        out = A._sanitize_pdf_story([CondPageBreak(200)])
        self.assertIsInstance(out[0], CondPageBreak)


class Tasks(unittest.TestCase):
    def test_a_gap_is_one_task_with_its_owner_and_steps(self):
        from release_engine_v3.strategy_task_rows import (
            gap_tasks, initiative_tasks, roadmap_tasks)
        gaps = ('| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                '| 1 | غياب سجل النماذج | لا سجل | عالية | مفتوحة |\n\n'
                '#### دليل تطبيق الفجوة 1: غياب سجل النماذج\n'
                '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n'
                '| 1 | حصر النماذج | مدير البيانات | شهر | قائمة |\n')
        t = gap_tasks(gaps)[0]
        self.assertEqual(t['owner'], 'مدير البيانات')
        self.assertIn('الخطوات: حصر النماذج', t['description'])
        road = ('| المرحلة | الفترة | المبادرة | المسؤول | المخرج المتوقع |\n|---|---|---|---|---|\n'
                '| 1 | 1-6 أشهر | إغلاق فجوة: غياب سجل النماذج | أ | ب |\n'
                '| 1 | 1-6 أشهر | اعتماد السياسة | أ | ب |\n')
        self.assertEqual([x['title'] for x in roadmap_tasks(road)], ['اعتماد السياسة'])
        pil = ('| المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|\n'
               '| معالجة فجوة «غياب سجل النماذج» | وصف | تقرير |\n')
        self.assertEqual(initiative_tasks(pil), [])


class IntegratedPlan(unittest.TestCase):
    def test_sections_are_joined_in_order_from_their_own_part(self):
        import re
        from unittest import mock
        text = {n: f'## {n}. قسم {n}\n\nنص {n}' for n in range(1, 6)}

        def fake(prompt, lang, kind, user_id=None, rounds=3):
            want = re.search('أقسام الوثيقة (?:القسم|القسمين) ([\\d و]+) فقط', prompt)
            nums = [int(x) for x in re.findall(r'\d', want.group(1))]
            # a part that also repeats section 1 does not duplicate it
            return '\n[SECTION]\n'.join([text[1]] * (1 not in nums)
                                        + [text[n] for n in nums]), True
        with mock.patch.object(A, '_generate_document', fake):
            out, complete = A._generate_master_text('طلب', 'ar', 1)
        self.assertTrue(complete)
        self.assertEqual(re.findall(r'(?m)^## (\d)', out), list('12345'))


class GlossaryAndGate(unittest.TestCase):
    def test_glossary_names_only_the_selected_standard(self):
        rows = A._build_appendices_block(['ISO 22301'], 'ar', {'vision': 'نص'},
                                         'global')
        labels = ' '.join(r[0] for r in rows)
        self.assertIn('ISO 22301', labels)
        self.assertNotIn('27001', labels)

    def test_a_standard_the_text_cites_stays(self):
        rows = A._build_appendices_block(
            ['ISO 22301'], 'ar', {'vision': 'يتوافق مع ISO 27001'}, 'global')
        self.assertIn('ISO 27001', ' '.join(r[0] for r in rows))

    def test_derived_report_is_not_held_by_the_strategy_mode(self):
        def ok(kind):
            return A._enforce_export_gate(kind, None, 'نص', 'consulting', 1)['allowed']
        self.assertTrue(ok('derived_report'))
        self.assertFalse(ok('strategy'))


class ControlNames(unittest.TestCase):
    def test_a_lesson_on_the_nca_is_told_what_each_code_means(self):
        from release_engine_v3.document_prompts import nca_names
        self.assertIn('CSCC ضوابط الأنظمة الحساسة', nca_names('أطر NCA', 'ar'))
        self.assertIn('CCC cloud', nca_names('NCA frameworks', 'en'))
        self.assertEqual(nca_names('ISO 42001', 'en'), '')


if __name__ == '__main__':
    unittest.main()
