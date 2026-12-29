"""The traceability matrix names the gaps of the document, for every domain."""
import json
import unittest

from release_engine_v3.document_traceability import (
    OWN_GAP, section_from_document, traces_every_gap,
)

SECTIONS = {
    'gaps': '| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
            '| 1 | غياب سجل للنماذج المستخدمة | و | عالية | مفتوحة |\n'
            '| 2 | ضعف الرقابة على مورد النموذج الخارجي | و | عالية | مفتوحة |\n',
    'roadmap': '| المرحلة | الإطار الزمني | المبادرة | المالك | المخرج | الإطار |\n'
               '|---|---|---|---|---|---|\n'
               '| م1 | 1-6 | جرد نماذج الذكاء الاصطناعي الإنتاجية | م | سجل معتمد | SDAIA |\n'
               '| م1 | 1-6 | إغلاق فجوة: ضعف الرقابة على مورد النموذج الخارجي | م | محضر إغلاق | SDAIA |\n',
    'kpis': '| # | وصف المؤشر | النوع |\n|---|---|---|\n'
            '| 1 | نسبة إنجاز معالجة غياب سجل للنماذج المستخدمة | KPI |\n',
    'confidence': '| # | المخاطر | الاحتمالية |\n|---|---|---|\n'
                  '| 1 | استمرار فجوة «غياب سجل للنماذج المستخدمة» | عالٍ |\n',
}


def rows(text):
    return [[c.strip() for c in l.strip('|').split('|')]
            for l in text.split('\n') if l.startswith('|')][2:]


class DocumentTraceability(unittest.TestCase):
    def setUp(self):
        self.text = section_from_document(SECTIONS, 'ai', ['SDAIA'], 'ar')

    def test_one_row_per_gap_of_the_document(self):
        got = rows(self.text)
        self.assertEqual([r[2] for r in got], [
            'غياب سجل للنماذج المستخدمة',
            'ضعف الرقابة على مورد النموذج الخارجي'])
        self.assertEqual({r[0] for r in got}, {'SDAIA'})

    def test_linked_to_what_the_document_says(self):
        first, second = rows(self.text)
        self.assertEqual(first[3], 'جرد نماذج الذكاء الاصطناعي الإنتاجية')
        self.assertIn('غياب سجل للنماذج', first[4])
        self.assertIn('غياب سجل للنماذج', first[5])
        self.assertEqual(second[1], OWN_GAP)
        # nothing written for another gap is used for this one
        self.assertEqual(second[4], 'إنجاز: محضر إغلاق')
        self.assertNotIn('—', [c for r in (first, second) for c in r])

    def test_coverage_check(self):
        self.assertTrue(traces_every_gap(
            dict(SECTIONS, traceability=self.text)))
        self.assertFalse(traces_every_gap(
            dict(SECTIONS, traceability=self.text.rsplit('\n', 1)[0])))

    def test_cyber_and_english_are_left_to_their_own_path(self):
        self.assertEqual(
            section_from_document(SECTIONS, 'cyber', ['ECC'], 'ar'), '')
        self.assertEqual(
            section_from_document(SECTIONS, 'ai', ['SDAIA'], 'en'), '')

    def test_registry_rows_only_for_the_selection(self):
        import app
        out = app._registry_traceability_matrix(['ECC'], 'ar', 'cyber')
        self.assertTrue(out['rows'])
        self.assertNotIn('DCC', json.dumps(out, ensure_ascii=False))


if __name__ == '__main__':
    unittest.main()
