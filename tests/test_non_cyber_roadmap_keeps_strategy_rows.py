"""The PDF/DOCX roadmap of a non-cyber strategy must show the strategy's rows.

``build_roadmap_render_spec`` judged every roadmap row with NCA ECC/DCC
keyword lists (SOC, IAM, CSIRT, ...). In an English AI-domain strategy most
real initiatives and deliverables failed those checks and were replaced by
Arabic catalogue text; rows that received the same catalogue text were then
dropped as duplicates, at most three rows per phase were kept, and long
cells were cut in the middle of a word. A 12-row roadmap came out as 6 rows,
several of them in Arabic.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import professional_strategy_render as psr  # noqa: E402

_ARABIC = re.compile('[\u0600-\u06ff]')
_OWNERS = ['Head of AI Governance', 'AI Ethics Officer',
           'Model Risk Manager', 'AI Compliance Lead']
_SOURCE = [
    ('Establish AI Governance Committee and appoint AI Ethics Officer; '
     'define AI governance charter aligned to SDAIA AI Governance Framework',
     'Month 1–2', 'AI Governance Charter and Committee Terms of Reference'),
    ('Conduct enterprise-wide AI system discovery and build a structured '
     'model inventory', 'Month 2–3', 'Certified Model Inventory Register'),
    ('Perform AI ethics risk assessment across all inventoried models',
     'Month 3–4', 'AI Ethics Risk Assessment Report'),
    ('Design and implement fairness and bias testing protocols',
     'Month 4–5', 'Bias Testing Framework and Baseline Fairness Metrics'),
    ('Develop transparency and explainability standards',
     'Month 5–6', 'Explainability Standards Guide'),
    ('Establish human oversight and accountability mechanisms',
     'Month 6–7', 'Human Oversight Policy and Accountability Framework'),
    ('Implement training-data quality processes',
     'Month 7–8', 'Training-Data Quality Policy and Validation Checklist'),
    ('Deploy model monitoring infrastructure',
     'Month 8–9', 'Model Monitoring Dashboard and Re-validation Schedule'),
    ('Operationalise AI incident management process',
     'Month 9–10', 'AI Incident Management Playbook'),
    ('Conduct organisation-wide AI ethics literacy programme',
     'Month 10–11', 'Training Completion Records'),
]


def _rows():
    return [
        [psr._phase_label(psr._phase_bucket(period), 'en'), period, init,
         _OWNERS[i % 4], deliverable, 'SDAIA']
        for i, (init, period, deliverable) in enumerate(_SOURCE)]


def _build(domain='Artificial Intelligence', lang='en', rows=None):
    out, _meta = psr.build_roadmap_render_spec(
        rows if rows is not None else _rows(), lang, domain=domain)
    return out


class NonCyberRoadmapKeepsRowsTests(unittest.TestCase):
    def test_every_strategy_row_is_kept(self):
        out = _build()
        initiatives = ' | '.join(r[2] for r in out)
        for init, _period, _deliv in _SOURCE:
            self.assertIn(init[:40], initiatives)

    def test_no_arabic_text_in_an_english_roadmap(self):
        for row in _build():
            for cell in row:
                self.assertIsNone(_ARABIC.search(str(cell)), row)

    def test_deliverables_are_the_strategy_deliverables(self):
        out = _build()
        deliverables = ' | '.join(r[4] for r in out)
        self.assertIn('Certified Model Inventory Register', deliverables)
        self.assertIn('AI Incident Management Playbook', deliverables)

    def test_missing_phase_gets_an_english_row(self):
        out = _build()
        phase3 = [r for r in out if 'Phase 3' in r[0]]
        self.assertEqual(len(phase3), 1)
        self.assertEqual(phase3[0][1], '19-24 months')
        self.assertIsNone(_ARABIC.search(' '.join(phase3[0])))

    def test_long_cell_is_cut_at_a_word_and_marked(self):
        out = _build()
        cell = out[0][2]
        self.assertLessEqual(len(cell), psr.ROADMAP_CELL_MAX_LEN)
        self.assertTrue(cell.endswith('...'), cell)
        self.assertNotIn('…', cell)
        self.assertTrue(_SOURCE[0][0].startswith(cell[:-3]), cell)
        # The cut is on a word boundary of the source text.
        self.assertIn(_SOURCE[0][0][len(cell) - 3], ' ;,')

    def test_empty_period_defaults_to_english_months(self):
        rows = [['Phase 2: Enable & Operate (7-18 months)', '—',
                 'Deploy model monitoring infrastructure',
                 'Model Risk Manager', 'Model Monitoring Dashboard', 'SDAIA']]
        row = [r for r in _build(rows=rows)
               if r[2] == 'Deploy model monitoring infrastructure'][0]
        self.assertEqual(row[1], '7-18 months')

    def test_arabic_non_cyber_still_uses_the_domain_catalogue(self):
        rows = [['المرحلة 1: تأسيس (1-6 أشهر)', '1-6 أشهر', '—',
                 '—', '—', 'SDAIA']]
        out, _ = psr.build_roadmap_render_spec(
            rows, 'ar', domain='Artificial Intelligence')
        self.assertTrue(any(_ARABIC.search(r[2]) for r in out))


class ShortenedRowsAreNotDuplicatesTests(unittest.TestCase):
    _A = ('Establish enterprise-wide AI governance standards for '
          'institutionalisation across every business unit')
    _B = ('Establish enterprise-wide AI governance standards for '
          'operationalisation across every business unit')

    def _rows(self, domain_fw):
        return [
            ['Phase 1: Establish (1-6 months)', 'Month 1–2', self._A,
             'Head of AI Governance', 'Approved governance standards',
             domain_fw],
            ['Phase 1: Establish (1-6 months)', 'Month 3–4', self._B,
             'Head of AI Governance', 'Operating governance standards',
             domain_fw],
        ]

    def test_rows_that_differ_after_the_cut_are_both_kept(self):
        out = _build(rows=self._rows('SDAIA'))
        periods = [r[1] for r in out]
        self.assertIn('Month 1–2', periods)
        self.assertIn('Month 3–4', periods)

    def test_same_for_the_cyber_domain(self):
        out = _build(domain='cyber', rows=self._rows('NCA ECC'))
        periods = [r[1] for r in out]
        self.assertIn('Month 1–2', periods)
        self.assertIn('Month 3–4', periods)

    def test_true_duplicates_are_still_dropped(self):
        rows = self._rows('SDAIA')
        rows[1][2] = rows[0][2]
        out = _build(rows=rows)
        self.assertEqual(
            len([r for r in out if r[2].startswith('Establish enterprise')]),
            1)


class TruncationHelperTests(unittest.TestCase):
    def test_short_text_is_unchanged(self):
        self.assertEqual(psr._truncate_roadmap_text('Short', 20, 'en'),
                         'Short')

    def test_arabic_keeps_the_ellipsis_character(self):
        text = 'تأسيس مكتب حوكمة الذكاء الاصطناعي وتعيين المسؤولين'
        out = psr._truncate_roadmap_text(text, 20, 'ar')
        self.assertEqual(len(out), 20)
        self.assertTrue(out.endswith('…'))

    def test_english_never_exceeds_the_limit(self):
        text = 'Establish governance ' * 10
        for limit in (8, 24, 48, 72):
            self.assertLessEqual(
                len(psr._truncate_roadmap_text(text, limit, 'en')), limit)


class CyberRoadmapUnchangedTests(unittest.TestCase):
    def test_cyber_keeps_three_rows_per_phase(self):
        rows = [
            ['Phase 1: Establish (1-6 months)', f'Month {i}',
             f'SOC and SIEM governance stream {i}', 'CISO',
             f'SOC monitoring coverage report {i}', 'NCA ECC']
            for i in range(1, 6)]
        out = _build(domain='cyber', rows=rows)
        self.assertLessEqual(
            len([r for r in out if 'Phase 1' in r[0]]), 3)


if __name__ == '__main__':
    unittest.main()
