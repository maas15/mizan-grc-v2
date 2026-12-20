"""Confidence-factor labels follow the document language.

``normalize_confidence_risk`` always wrote the six Arabic factor labels, so
an English strategy's confidence table showed Arabic text. The label gate
(``confidence_factor_labels_intact``) only knew the Arabic list.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import professional_strategy_render as psr  # noqa: E402

_ARABIC = re.compile('[\u0600-\u06ff]')
_SECTION_EN = (
    '**Confidence Score:** 52%\n\n### Key Risks\n\n'
    '| # | Risk | Likelihood | Impact | Mitigation Plan | Owner |\n'
    '|---|---|---|---|---|---|\n'
    '| 1 | Undetected bias in production models | High | High | '
    'Mandate pre-deployment bias audits | AI Ethics Officer |\n'
)


class ConfidenceFactorLanguageTests(unittest.TestCase):
    def test_english_document_gets_english_labels(self):
        out = psr.normalize_confidence_risk(
            _SECTION_EN, 'en', domain='Artificial Intelligence')
        rows = out['factor_table']['rows']
        self.assertEqual(
            [r[0] for r in rows],
            [f[0] for f in psr.CANONICAL_CONFIDENCE_FACTORS_EN])
        for row in rows:
            self.assertIsNone(_ARABIC.search(' '.join(row)), row)

    def test_arabic_document_keeps_arabic_labels(self):
        out = psr.normalize_confidence_risk(_SECTION_EN, 'ar', domain='cyber')
        self.assertEqual(
            [r[0] for r in out['factor_table']['rows']],
            [f[0] for f in psr.CANONICAL_CONFIDENCE_FACTORS_AR])

    def test_same_factors_and_weights_in_both_languages(self):
        self.assertEqual(
            [w for _n, w in psr.CANONICAL_CONFIDENCE_FACTORS_EN],
            [w for _n, w in psr.CANONICAL_CONFIDENCE_FACTORS_AR])

    def test_label_gate_accepts_either_whole_list(self):
        for factors in (psr.CANONICAL_CONFIDENCE_FACTORS_AR,
                        psr.CANONICAL_CONFIDENCE_FACTORS_EN):
            tbl = [{'rows': [[n, w, '3', '10%'] for n, w in factors]}]
            self.assertTrue(psr.confidence_factor_labels_intact(tbl))

    def test_label_gate_rejects_broken_or_mixed_labels(self):
        en = [[n, w, '3', '10%']
              for n, w in psr.CANONICAL_CONFIDENCE_FACTORS_EN]
        broken = [list(r) for r in en]
        broken[0][0] = 'Input'
        self.assertFalse(psr.confidence_factor_labels_intact(
            [{'rows': broken}]))
        mixed = [list(r) for r in en]
        mixed[1][0] = psr.CANONICAL_CONFIDENCE_FACTORS_AR[1][0]
        self.assertFalse(psr.confidence_factor_labels_intact(
            [{'rows': mixed}]))
        self.assertFalse(psr.confidence_factor_labels_intact(
            [{'rows': en[:3]}]))


if __name__ == '__main__':
    unittest.main()
