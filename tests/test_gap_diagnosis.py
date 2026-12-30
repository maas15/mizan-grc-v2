"""The strategy prompt carries the user's gaps, never a ready-made list."""
import json
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('ADMIN_PASSWORD', 'x')
os.environ.setdefault('SECRET_KEY', 'y' * 40)

import app as A  # noqa: E402
from release_engine_v3 import gap_diagnosis as G  # noqa: E402
from release_engine_v3.org_sections import _cut  # noqa: E402

AR = ('حجز المواعيد في العيادات ورقي، ونظام المختبر غير مرتبط بالملف الطبي، '
      'وثائق الموردين مبعثرة')
EN = 'Booking is on paper, and the lab system is not linked to the record'
READY_MADE = ('غياب السياسات |', 'ضعف التوعية |', 'غياب خطة الاستمرارية',
              'Policy Gap |', 'Continuity Gap', 'Digital Strategy Gap',
              'COSO', 'ISO 31000', 'NCA')


class Challenges(unittest.TestCase):
    def test_one_item_per_challenge_with_its_words_whole(self):
        self.assertEqual(G.challenges_of(AR), [
            'حجز المواعيد في العيادات ورقي', 'نظام المختبر غير مرتبط بالملف الطبي',
            'وثائق الموردين مبعثرة'])
        self.assertEqual(G.challenges_of(EN), [
            'Booking is on paper', 'the lab system is not linked to the record'])

    def test_nothing_stated(self):
        for text in ('', None, 'غير محدد', 'Not specified', 'None'):
            self.assertEqual(G.challenges_of(text), [])


class Diagnosis(unittest.TestCase):
    PROFILE = {'org_name': 'x', 'sector': 'رعاية صحية', 'challenges': AR,
               'technologies': ['تطبيقات الجوال']}

    def _run(self, answer):
        with mock.patch.object(A, 'generate_ai_content', side_effect=answer):
            return A.diagnose_org_gaps(self.PROFILE, 'التحول الرقمي', 'DGA', 'ar')

    def test_generic_names_are_dropped(self):
        rows = [{'name': n, 'description': 'وصف طويل بما يكفي للفجوة', 'priority': p}
                for n, p in (('غياب السياسات', 'high'), ('حجز ورقي في العيادات', 'CRITICAL'),
                             ('مختبر غير مرتبط بالملف', 'x'), ('تطبيق لا يستخدمه الأطباء', 'medium'))]
        got = self._run(lambda *a, **k: '```json\n' + json.dumps(rows, ensure_ascii=False) + '\n```')
        self.assertEqual([g['priority'] for g in got], ['critical', 'high', 'medium'])
        self.assertNotIn('غياب السياسات', [g['name'] for g in got])

    def test_a_failed_request_leaves_the_users_challenges(self):
        def boom(*a, **k):
            raise RuntimeError('provider down')
        for answer in (boom, lambda *a, **k: 'not json', lambda *a, **k: '[{"name": 1}]'):
            self.assertEqual([g['name'] for g in self._run(answer)], G.challenges_of(AR))


class Prompt(unittest.TestCase):
    """The whole route, with the model refusing the short request."""

    def _prompts(self, lang, challenges, domain='Digital Transformation',
                 framework='DGA Digital Transformation Standards', mode='drafting'):
        seen = []

        def fake(prompt, *a, **k):
            seen.append(prompt)
            if len(prompt) < 9000:
                return ''
            raise RuntimeError('stop here')
        with A.app.app_context():
            c = A.get_db()
            c.execute("insert or ignore into users(username,email,password_hash)"
                      " values('gapu','gapu@x','x')")
            c.commit()
            uid = c.execute("select id from users where username='gapu'").fetchone()[0]
        cl = A.app.test_client()
        with cl.session_transaction() as s:
            s.update(user_id=uid, username='gapu', role='user', lang=lang, csrf_token='T')
        with mock.patch.object(A, 'generate_ai_content', side_effect=fake), \
                mock.patch.object(A, 'check_generation_rate_limit',
                                  lambda *a, **k: (True, 0)):
            cl.post('/api/generate-strategy', headers={'X-CSRFToken': 'T'}, json=dict(
                domain=domain, language=lang, org_name='Oasis',
                sector='Healthcare', frameworks=[framework],
                maturity_level='initial', generation_mode=mode,
                doc_subtype='technical', size='medium', budget='1-5M',
                org_structure='central', technologies=[], challenges=challenges))
        return [p for p in seen if len(p) > 9000]

    def test_no_ready_made_gap_reaches_the_model(self):
        for lang, text in (('ar', AR), ('en', EN)):
            for challenges in (text, ''):
                prompts = self._prompts(lang, challenges)
                self.assertTrue(prompts, lang)
                for name in READY_MADE:
                    self.assertNotIn(name, prompts[0], (lang, name))
                for item in G.challenges_of(challenges):
                    self.assertIn(f'| {item} |', prompts[0])

    def test_no_framework_that_was_not_selected_is_named(self):
        names = r'\b(?:NCA|COSO|NIST|COBIT|PDPL|NDMO|SAMA|DGA|SDAIA|ISO \d+|SIEM|40%)\b'
        for domain, framework in (
                ('Digital Transformation', 'DGA Digital Transformation Standards'),
                ('Artificial Intelligence', 'SDAIA AI Ethics Principles'),
                ('Data Management', 'NDMO Data Management Standards'),
                ('Enterprise Risk Management', 'ISO 31000'),
                ('Global Standards', 'ISO 9001')):
            for lang in ('ar', 'en'):
                for mode in ('drafting', 'consulting', 'assurance'):
                    text = self._prompts(lang, '', domain, framework, mode)[0]
                    other = [m for m in re.findall(names, text) if m not in framework]
                    self.assertEqual(other, [], (domain, lang, mode))


class Memory(unittest.TestCase):
    def test_one_organisation_is_not_told_about_another(self):
        with A.app.app_context():
            c = A.get_db()
            c.execute("insert into users(id, username, email, password_hash)"
                      " values(990, 'memu', 'memu@x', 'x')")
            c.execute("insert into org_memory(user_id, domain, org_name, key_constraints)"
                      " values(990, 'dm', 'Bank A', 'no cloud')")
            self.assertIn('no cloud', A._get_org_memory_context(990, 'dm', 'en', 'Bank A'))
            self.assertIn('no cloud', A._get_org_memory_context(990, 'dm', 'en'))
            self.assertEqual(A._get_org_memory_context(990, 'dm', 'en', 'Hospital B'), '')
            c.rollback()


class Tasks(unittest.TestCase):
    def test_mitigation_task_in_the_language_of_the_risk(self):
        with A.app.app_context():
            got = []
            for name in ('تأخر توريد الأدوية الحرجة ' * 6, 'Late supply'):
                tid = A.auto_create_mitigation_task(1, None, name, 20)
                got.append(A.get_db().execute(
                    'select title, description from project_tasks where id=?',
                    (tid,)).fetchone())
        self.assertRegex(got[0][0], '^معالجة الخطر: .*…$')
        self.assertNotRegex(got[0][0] + got[0][1], '[A-Za-z]')
        self.assertEqual(got[1][0], 'Mitigate Risk: Late supply')


class Cut(unittest.TestCase):
    def test_no_half_clause_is_left(self):
        text = ('حجز المواعيد في العيادات الثلاث ورقي كامل، مما يتعارض مع معايير '
                'هيئة الحكومة الرقمية للخدمات الموجهة إلى المستفيدين كافة')
        self.assertEqual(_cut(text, 90), 'حجز المواعيد في العيادات الثلاث ورقي كامل')


class SavedPdf(unittest.TestCase):
    """Row counts guessed from the text of a PDF give way to the check of
    every cell; any other finding still refuses the file."""

    def _run(self, findings, verify=lambda *a, **k: None, state='preserve'):
        import types
        from release_engine_v3 import rel31_authority as R
        evidence = types.SimpleNamespace(
            blocking_errors=list(findings), export_return_allowed=False,
            evidence_passed=False)
        export = types.SimpleNamespace(bytes_data=b'%PDF', blocking_errors=[])
        with mock.patch.object(R, 'evaluate_saved_source_fidelity',
                               lambda art: state), \
                mock.patch('release_engine_v3.exporters.saved_pdf_verification'
                           '.verify_saved_pdf', side_effect=verify):
            R._accept_verified_saved_pdf({'final_markdown': 'x'}, 'pdf', export,
                                         evidence, {})
        return evidence

    COUNTS = ['roadmap_preview_docx_pdf_drift', 'roadmap_row_count:10']

    def test_counts_are_dropped_when_every_cell_is_found(self):
        got = self._run(self.COUNTS)
        self.assertTrue(got.export_return_allowed)
        self.assertEqual(got.blocking_errors, [])

    def test_a_missing_cell_still_refuses(self):
        def missing(*a, **k):
            raise ValueError('cell not painted')
        got = self._run(self.COUNTS, missing)
        self.assertFalse(got.export_return_allowed)
        self.assertIn('saved_pdf_cell_check_failed:cell not painted',
                      got.blocking_errors)

    def test_other_findings_and_unsaved_sources_stay_refused(self):
        for args in ((self.COUNTS + ['trace_gap_mismatch'],),
                     (self.COUNTS, lambda *a, **k: None, 'absent')):
            self.assertFalse(self._run(*args).export_return_allowed)


if __name__ == '__main__':
    unittest.main()


def test_missing_department_is_not_repeated_in_other_words():
    """An AI strategy listed «غياب هيكل حوكمة الذكاء الاصطناعي» and, as the next
    gap, «غياب هيكل حوكمة AI رسمي في بنك الواحة الرقمي»."""
    def named(*names):
        return [{'name': n} for n in names]
    rest = named('تحيز في نموذج منح التمويل', 'تسرب بيانات العملاء عبر أدوات عامة',
                 'غياب لجنة تغيير لأنظمة المختبر', 'غياب إدارة هويات للموردين')
    for name in ('غياب هيكل حوكمة AI رسمي في بنك الواحة الرقمي',
                 'غياب إدارة مختصة بالمخاطر', 'عدم وجود مكتب التحول الرقمي'):
        assert G.without_structure(named(name) + rest) == rest, name
    other = named('No access review for suppliers', 'Loan model bias',
                  'No department-level backup test')
    for name in ('No formal AI governance structure',
                 'Absence of a dedicated cybersecurity department',
                 'Lack of a digital transformation office'):
        assert G.without_structure(named(name) + other) == other, name
    two = named('غياب هيكل حوكمة رسمي', 'أ', 'ب')
    assert G.without_structure(two) == two
