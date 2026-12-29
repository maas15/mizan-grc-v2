"""Arabic strategies kept as written, their traceability, and Arabic joins."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('ADMIN_PASSWORD', 'x')
os.environ.setdefault('SECRET_KEY', 'y' * 40)

import app as A  # noqa: E402
import professional_strategy_render as P  # noqa: E402
from release_engine_v3 import written_strategy as W  # noqa: E402


def _table(head, n, text):
    cols = head.count('|') - 1
    rows = [f'| {i} | {text} {i} |' + ' قيمة معتمدة |' * (cols - 2)
            for i in range(1, n + 1)]
    return '\n'.join([head, '|---' * cols + '|', *rows])


def arabic():
    pad = 'يغلق المستشفى الفجوات التي ظهرت في عياداته أولاً ثم يقيس أثر ذلك. ' * 4
    return {
        'vision': '## 1. الرؤية والأهداف الاستراتيجية\n\n# استراتيجية البيانات\n\n'
        '**الرؤية الاستراتيجية:**\n\n' + pad + '\n\n'
        + _table('| # | الهدف الاستراتيجي | المؤشر المستهدف | المبرر | الإطار الزمني |', 6, 'حصر السجلات'),
        'pillars': '## 2. الركائز الاستراتيجية\n\n' + pad + '\n\n'
        + _table('| # | المبادرة | الوصف | المخرج المتوقع |', 6, 'سجل ملفات المرضى'),
        'environment': '## 3. البيئة التنظيمية والتهديدات\n\n' + pad,
        'gaps': '## 4. تحليل الفجوات\n\n'
        + _table('| # | الفجوة | الوصف | الأولوية | الحالة |', 3, 'غياب سجل الملفات')
        + '\n\n#### دليل تنفيذ الفجوة رقم 1\n\n'
        + _table('| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |', 5, 'حصر'),
        'roadmap': '## 5. خارطة الطريق التنفيذية\n\n'
        + _table('| # | النشاط | المسؤول | الجدول الزمني | المخرجات |', 12, 'اعتماد السجل'),
        'kpis': '## 6. مؤشرات الأداء الرئيسية\n\n'
        + _table('| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب |', 6, 'نسبة السجلات')
        + '\n\n#### دليل تقييم المؤشر رقم 1\n\n'
        + _table('| الخطوة | الإجراء | الأداة | المسؤول | المخرج |', 4, 'جمع'),
        'confidence': '## 7. تقييم الثقة والمخاطر\n\n**درجة الثقة:** 70%\n\n'
        + _table('| # | العامل | الوصف | الأهمية |', 5, 'دعم الإدارة') + '\n\n'
        + _table('| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة | المالك |', 6, 'تأخر المورد'),
    }


class Written(unittest.TestCase):
    def setUp(self):
        self.s = W.split('\n\n[SECTION]\n\n'.join(arabic().values()),
                         A._section_of_heading)

    def test_complete_arabic_answer_is_the_document(self):
        self.assertEqual(W.problems(self.s, 'ar'), {})
        self.assertIn('سجل ملفات المرضى 3', self.s['pillars'])
        self.assertNotIn('\n# ', self.s['vision'])

    def test_unusable_sections_are_named(self):
        bad = dict(self.s, roadmap='', kpis=self.s['kpis'][:-25],
                   environment='## 3. Context\n\n' + 'English prose here. ' * 20)
        self.assertEqual(set(W.problems(bad, 'ar')),
                         {'roadmap', 'kpis', 'environment'})

    def test_only_selected_standards_pass(self):
        text = 'وفق ISO 27001 وISO 22301 وPDPL'
        self.assertEqual(W.not_selected(text, 'ISO/IEC 27001:2022'),
                         ['ISO 22301', 'PDPL'])
        self.assertEqual(W.not_selected('ضوابط NCA ECC', 'NCA ECC (Essential)'), [])


class Trace(unittest.TestCase):
    def setUp(self):
        self.s = arabic()

    def test_rows_are_built_from_numbers(self):
        out = W.trace_section(
            '1 | 2 | 3 | 1 | 1 | جرد البيانات\n٢ | ٠ | ١ | ٢ | ١ | ملكية البيانات\n'
            '3 | 6 | 6 | 6 | 1 | جودة البيانات', self.s, ['NDMO'], 'ar')
        self.assertIn('| NDMO | جرد البيانات | غياب سجل الملفات 1 | '
                      'سجل ملفات المرضى 2 | نسبة السجلات 3 | تأخر المورد 1 |', out)
        self.assertIn('غياب سجل الملفات 2 | — |', out)
        self.assertEqual(W.trace_lists(self.s)['kpis'][-1], 'نسبة السجلات 6')

    def test_an_answer_that_leaves_a_gap_out_gives_no_matrix(self):
        self.assertEqual(W.trace_section(
            '1 | 2 | 3 | 1 | 1 | جرد البيانات', self.s, ['NDMO'], 'ar'), '')

    def test_the_matrix_is_part_of_the_document(self):
        s = dict(self.s, traceability='## 8. مصفوفة\n\nنص')
        self.assertIn('## 8. مصفوفة', W.document(W.cleaned(s)))


class Joins(unittest.TestCase):
    def test_two_whole_words_are_not_joined(self):
        for t in ('دليل معالجة الفجوة', 'كل معالجة لاحقة', 'أعمال معالجة'):
            self.assertEqual(P.normalize_arabic_for_render(t), t)
            self.assertEqual(P.find_arabic_concat_issues(t), [])
        self.assertEqual(P.normalize_arabic_for_render('خطة ل معالجة'),
                         'خطة لمعالجة')

    def test_the_label_of_a_written_plan_is_not_a_fragment(self):
        self.assertFalse(P.is_strategy_export_doc_type('خطة استراتيجية'))
        self.assertTrue(P.is_strategy_export_doc_type('وثيقة استراتيجية'))


class Pages(unittest.TestCase):
    def test_framework_groups_have_arabic_names(self):
        for groups in A.DOMAIN_FRAMEWORKS.values():
            for g in groups:
                self.assertRegex(A.region_label(g, 'ar'), '[\u0600-\u06ff]')
                self.assertEqual(A.region_label(g, 'en'), g)

    def test_the_page_policy_is_audited_only_when_ticked(self):
        path = os.path.join(os.path.dirname(A.__file__), 'templates', 'domain.html')
        src = open(path, encoding='utf-8').read()
        self.assertIn('_apc&&_apc.checked&&currentPolicyContent', src)


class RiskLevel(unittest.TestCase):
    def test_the_level_is_the_one_the_analysis_reaches(self):
        from release_engine_v3.risk_level import concluded
        for text, want in (
                ('**مستوى الخطر الأولي:** متوسط\n**مستوى الخطر المتأصل المحسوب:** حرج', 'CRITICAL'),
                ('| مستوى الخطر المتبقي المتوقع | متوسط |', ''),
                ('| Residual Risk Level | Low |\n| Inherent Risk Level | **High** |', 'HIGH'),
                ('| درجة الخطر المتأصل | 20 | 5×4 |', 'CRITICAL')):
            self.assertEqual(concluded(text), want, text)

    def test_a_level_nobody_entered_is_not_in_the_prompt(self):
        data = {'language': 'ar', 'domain': 'Global Standards', 'asset': 'مستودع',
                'threat': 'انقطاع التبريد'}
        data['_risk_level'] = A._classify_risk_level(data)
        self.assertEqual(data['_risk_level'], '')
        self.assertNotIn('مستوى الخطر الأولي', A._build_risk_prompt(data))
        self.assertNotIn('Initial Risk', A._build_risk_prompt(dict(data, language='en')))
        data['_risk_level'] = 'HIGH'
        self.assertIn('مستوى الخطر الأولي: HIGH', A._build_risk_prompt(data))

    def test_the_analysis_reaches_the_register_and_opens_a_task(self):
        with A.app.app_context():
            c = A.get_db()
            c.execute("insert or ignore into users(username,email,password_hash) "
                      "values('rr','rr@x','x')")
            c.commit()
            uid = c.execute("select id from users where username='rr'").fetchone()[0]
        text = ('# تحليل\n\n| المعيار | القيمة | المبرر |\n|---|---|---|\n'
                '| الاحتمالية | 5 | متكرر |\n| التأثير | 5 | تلف |\n'
                '| مستوى الخطر المتأصل | حرج | 25 |\n\n## 2. سجل المخاطر\n\n'
                'مالك الخطر: مدير المستودع. ' * 4
                + '\n\n## 3. خطة المعالجة\n\nتركيب مولد وإنذار حرارة. '
                + '\n\n## 4. مؤشرات المخاطر الرئيسية (KRI)\n\nعدد انحرافات الحرارة. '
                + '\n\n## 5. المخاطر المتبقية\n\nمنخفضة بعد الضوابط.')
        text = text.replace('## 2. سجل المخاطر', '\n## 2. سجل المخاطر', 1)
        real, A._generate_document = A._generate_document, lambda *a, **k: (text, True)
        A.create_background_task('risk-t', uid, 'Global Standards')
        try:
            A._run_risk_generation_task('risk-t', uid, {
                'language': 'ar', 'domain': 'Global Standards', 'asset': 'مستودع',
                'threat': 'انقطاع التبريد', 'category': 'مخاطر الجودة', '_prompt': 'x'})
        finally:
            A._generate_document = real
        with A.app.app_context():
            c = A.get_db()
            row = c.execute('select * from risk_register where user_id=?', (uid,)).fetchone()
            self.assertEqual((row['likelihood'], row['impact'], row['category']),
                             (5, 5, 'مخاطر الجودة'))
            task = c.execute('select title from project_tasks where user_id=?', (uid,)).fetchone()
            self.assertIn('انقطاع التبريد', task[0])
            self.assertEqual(c.execute('select risk_level from risks where user_id=?',
                                       (uid,)).fetchone()[0], 'CRITICAL')


class Assistants(unittest.TestCase):
    """Review, coaching and document chat use what the user gave them."""

    def setUp(self):
        self.client = A.app.test_client()
        with A.app.app_context():
            c = A.get_db()
            c.execute("insert or ignore into users(username,email,password_hash) "
                      "values('asst','asst@x','x')")
            c.commit()
            uid = c.execute("select id from users where username='asst'").fetchone()[0]
        with self.client.session_transaction() as s:
            s.update(user_id=uid, username='asst', role='user', csrf_token='T')
        self.seen = []
        self.answer = ''
        self._real = A.generate_ai_content

        def fake(prompt, *a, **k):
            self.seen.append((prompt, k.get('language') or (a[0] if a else '')))
            return self.answer
        A.generate_ai_content = fake

    def tearDown(self):
        A.generate_ai_content = self._real

    def post(self, url, **data):
        return self.client.post(url, json=data, headers={'X-CSRFToken': 'T'})

    def test_the_whole_document_is_reviewed_in_its_language(self):
        self.answer = ('```json\n{"overall_score": 82, "summary": "جيدة", '
                       '"recommendation": "management_review", "issues": []}\n```')
        text = 'سياسة معتمدة. ' * 2000 + 'آخر بند في الوثيقة'
        r = self.post('/api/review-document-v2', doc_type='policy', content=text,
                      domain='Global Standards', language='ar')
        self.assertEqual(r.get_json()['overall_score'], 82)
        self.assertIn('آخر بند في الوثيقة', self.seen[0][0])
        self.assertEqual(self.seen[0][1], 'ar')

    def test_an_unreadable_review_is_no_verdict(self):
        self.answer = 'I think it is fine'
        r = self.post('/api/review-document-v2', content='x' * 300, language='en')
        self.assertEqual(r.status_code, 502)
        self.assertFalse(r.get_json()['success'])

    def test_the_session_type_reaches_the_model(self):
        self.answer = 'ما الدليل؟'
        self.post('/api/coaching/message', role='CISO', session_mode='audit_interview',
                  domain='Global Standards', language='ar', message='نعم مستعد',
                  messages=[{'role': 'user', 'content': 'نعم مستعد'}])
        prompt = self.seen[0][0]
        self.assertIn('مدقق', prompt)
        self.assertIn('المعايير العالمية', prompt)
        self.assertEqual(prompt.count('نعم مستعد'), 1)

    def test_chat_reads_past_the_first_pages(self):
        self.answer = 'نعم'
        self.post('/api/chat-document', content='أ ' * 10000 + 'الخاتمة',
                  question='ما الخاتمة؟', language='ar')
        self.assertIn('الخاتمة\n---', self.seen[0][0])


if __name__ == '__main__':
    unittest.main()
