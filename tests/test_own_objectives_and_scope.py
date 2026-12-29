"""Objectives, gaps and roadmap follow the organisation, not the catalogue."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('ADMIN_PASSWORD', 'x')
os.environ.setdefault('SECRET_KEY', 'y' * 40)

import app as A  # noqa: E402
from release_engine import arabic_language_gate as LG  # noqa: E402
from release_engine_v3 import generated_gaps as GG  # noqa: E402
from release_engine_v3 import org_facts, org_sections as O  # noqa: E402
from release_engine_v3.domain_codes import min_objectives  # noqa: E402
from release_engine_v3.rel32_registries import (  # noqa: E402
    required_roadmap_families, resolve_gap_family_registry,
    resolve_roadmap_families, resolve_strategic_objective_registry,
    roadmap_families_wanted)

HEAD = ('| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |\n'
        '|---|---|---|---|---|\n')
OWN = ['تشغيل الحجز الرقمي في العيادات الثلاث', 'ربط نظام المختبر بالملف الطبي',
       'رفع استخدام الأطباء لتطبيق الجوال', 'توحيد دخول المرضى إلى الخدمات',
       'قياس رضا المرضى عن الحجز ونتائج المختبر']


def _table(names):
    return HEAD + '\n'.join(
        f'| {i} | {n} | 90% من الحالات خلال سنة | يعالج الفجوة {i} | خلال 12 شهراً |'
        for i, n in enumerate(names, 1))


class Objectives(unittest.TestCase):
    REG = resolve_strategic_objective_registry('dt')

    def test_the_written_objectives_are_kept(self):
        rows = O.written_objectives(_table(OWN), self.REG, 'dt')
        self.assertEqual([c[0] for _f, c in rows], OWN)
        self.assertEqual(rows[0][1][3], '12 شهراً')
        full = O.with_alignment(rows, ['DGA Digital Transformation Standards'])
        self.assertEqual(len(full), 6)
        self.assertIn('DGA', full[-1][1][0])
        again = O.with_alignment(O.written_objectives(
            _table([c[0] for _f, c in full]), self.REG, 'dt'), ['DGA'])
        self.assertEqual([c[0] for _f, c in again][:5], OWN)

    def test_catalogue_or_too_few_objectives_are_not_the_users(self):
        catalogue = [c[0] for c in self.REG.values()]
        self.assertEqual(O.written_objectives(_table(catalogue), self.REG, 'dt'), [])
        self.assertEqual(O.written_objectives(_table(OWN[:4]), self.REG, 'dt'), [])
        self.assertEqual(O.written_objectives(_table(OWN), self.REG, 'cyber'), [])

    def test_minimum(self):
        self.assertEqual([min_objectives(d) for d in ('cyber', 'dt', 'erm', '')],
                         [8, 6, 6, 8])


class Gaps(unittest.TestCase):
    def _merge(self, names, **facts):
        order, reg = resolve_gap_family_registry('dt')
        text = ('| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                + '\n'.join(f'| {i} | {n} | وصف | عالية | مفتوحة |'
                            for i, n in enumerate(names, 1)))
        with A.app.app_context():
            if facts:
                org_facts.remember(**facts)
            return [r['name'] for r in GG.merge_generated_gaps(
                text, reg, order, domain='dt')]

    GAPS = ['حجز المواعيد في ثلاث عيادات على الورق',
            'انفصال نظام المختبر عن الملف الطبي', 'عزوف الأطباء عن تطبيق الجوال',
            'غياب قياس رضا المرضى', 'تأخر مشاريع الرقمنة عن مواعيدها']

    def test_five_own_gaps_are_not_followed_by_the_whole_catalogue(self):
        got = self._merge(self.GAPS, challenges='حجز ورقي',
                          topics=['الخدمات الرقمية', 'التشغيل البيني'])
        self.assertEqual(got[:5], self.GAPS)
        self.assertLessEqual(len(got), 7)
        self.assertFalse([n for n in got if 'سحاب' in n])

    def test_a_saved_document_keeps_the_rows_it_has(self):
        cloud = 'ضعف تبني الحوسبة السحابية للأعباء المؤهلة'
        self.assertIn(cloud, self._merge(self.GAPS + [cloud]))
        self.assertNotIn(cloud, self._merge(self.GAPS))

    def test_few_own_gaps_are_completed_as_before(self):
        self.assertGreater(len(self._merge(self.GAPS[:2], challenges='x')), 8)


class Roadmap(unittest.TestCase):
    def test_optional_subjects(self):
        dga, ndmo = ['DGA'], ['NDMO Data Management Standards']
        self.assertNotIn('cloud_adoption', roadmap_families_wanted('dt', dga, 'حجز ورقي'))
        self.assertIn('cloud_adoption', roadmap_families_wanted('dt', dga, 'ترحيل سحابي متعثر'))
        self.assertNotIn('privacy_pdpl', roadmap_families_wanted('data', ndmo, 'جودة'))
        self.assertIn('privacy_pdpl', roadmap_families_wanted(
            'data', ndmo + ['PDPL (Personal Data Protection Law)'], ''))
        self.assertEqual(roadmap_families_wanted('data', [], ''),
                         resolve_roadmap_families('data'))
        self.assertEqual(required_roadmap_families('erm'),
                         resolve_roadmap_families('erm'))

    def test_never_fewer_than_ten_rows(self):
        from release_engine_v3.rel32_compiler import _build_roadmap_section
        for domain, selected in (('data', ['NDMO']), ('dt', ['DGA']), ('erm', ['ISO 31000'])):
            _text, rows = _build_roadmap_section(
                '', lang='ar', domain=domain,
                backend={'selected_frameworks': selected}, org_gaps=())
            self.assertGreaterEqual(len(rows), 10, domain)


class Words(unittest.TestCase):
    def test_two_words_stay_two(self):
        for text in ('سجل معالجة شخصية', 'خدمات ورقية لم ترقمن'):
            self.assertEqual(LG._repair_text(text).replace('\u00a0', ' '), text)
        self.assertEqual(LG._repair_text('خطة ل معالجة الفجوات'), 'خطة لمعالجة الفجوات')

    def test_short_words_of_an_objective(self):
        src = open(os.path.join(os.path.dirname(A.__file__), 'app.py'),
                   encoding='utf-8').read()
        self.assertRegex(src, r'if m\.group\(2\) in _AR_SHORT_WORDS')
        for w in ('في', 'من', 'لم', 'كل', 'عن'):
            self.assertIn(w, A._AR_SHORT_WORDS)
        self.assertNotIn('اء', A._AR_SHORT_WORDS)


class Analytics(unittest.TestCase):
    def test_documents_saved_with_the_arabic_name_are_counted(self):
        with A.app.app_context():
            c = A.get_db()
            c.execute("insert into users(id, username, email, password_hash)"
                      " values(991, 'anu', 'anu@x', 'x')")
            c.execute("insert into policies(user_id, domain, policy_name, framework,"
                      " content) values(991, 'التحول الرقمي', 'س', 'DGA', 'x')")
            got = A.calculate_domain_compliance(991)
            c.rollback()
        self.assertEqual((got['dt']['policies'], got['dt']['score']), (1, 10))
        self.assertEqual(got['data']['policies'], 0)


if __name__ == '__main__':
    unittest.main()
