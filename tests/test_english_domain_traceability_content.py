"""English documents show the domain catalogues in English.

The traceability content and default owners of each domain are Arabic
(``rel33_domain_substance``). An English strategy export printed them as is:
an Arabic traceability matrix and Arabic risk owners inside an English
document. ``domain_substance_en`` carries the English wording and
``localize_catalog_text_in_model`` applies it to the visible tables of a
non-Arabic document.
"""

from __future__ import annotations

import copy
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import professional_strategy_render as psr  # noqa: E402
from release_engine_v3 import rel33_domain_substance as substance  # noqa: E402
from release_engine_v3.domain_substance_en import (  # noqa: E402
    CATALOG_TEXT_EN,
    COVERED_DOMAINS,
    catalog_text_for_language,
)

_ARABIC = re.compile('[\u0600-\u06ff]')
_TRACE_FIELDS = ('capability', 'expected_gap', 'initiative', 'metric', 'risk')


class CatalogueCoverageTests(unittest.TestCase):
    def test_every_trace_string_of_a_covered_domain_has_english(self):
        missing = []
        for domain in COVERED_DOMAINS:
            registry = substance.DOMAIN_TRACE_REGISTRIES[domain]
            for family, spec in registry.items():
                for field in _TRACE_FIELDS:
                    if spec[field] not in CATALOG_TEXT_EN:
                        missing.append((domain, family, field))
        self.assertEqual(missing, [])

    def test_every_owner_of_a_covered_domain_has_english(self):
        from release_engine_v3.rel35_domain_framework_fidelity import (
            default_owner_for_domain,
        )
        for domain in COVERED_DOMAINS:
            owners = list(substance.DOMAIN_GAP_OWNERS[domain].values())
            owners.append(default_owner_for_domain(domain))
            for owner in owners:
                self.assertIn(owner, CATALOG_TEXT_EN, (domain, owner))

    def test_english_wording_has_no_arabic_and_is_not_empty(self):
        for arabic, english in CATALOG_TEXT_EN.items():
            self.assertTrue(english.strip(), arabic)
            self.assertIsNone(_ARABIC.search(english), (arabic, english))

    def test_percentage_indicators_read_percent_of(self):
        # Product owner's wording: "% of governed AI models", never
        # "Share of ...".
        self.assertEqual(
            CATALOG_TEXT_EN['نسبة النماذج الخاضعة للحوكمة'],
            '% of governed AI models')
        for arabic, english in CATALOG_TEXT_EN.items():
            self.assertNotIn('share of', english.lower(), (arabic, english))

    def test_ai_wording_uses_sdaia_ai_ethics_principles_terms(self):
        expected = {
            'اختبار الانحياز والعدالة':
                'Fairness Assessment and bias detection',
            'الإشراف البشري': 'Human oversight',
            'قابلية التفسير': 'Explainability',
            'تطبيق أدوات قابلية التفسير للحالات الحرجة':
                'Apply explanation methods to critical use cases',
            'دورة حياة النماذج MLOps': 'AI System Lifecycle (MLOps)',
        }
        for arabic, english in expected.items():
            self.assertEqual(CATALOG_TEXT_EN[arabic], english)

    def test_framework_names_are_kept(self):
        for arabic, english in CATALOG_TEXT_EN.items():
            for name in ('SDAIA', 'NDMO', 'PDPL', 'DGA', 'MLOps', 'RoPA',
                         'MDM', 'API'):
                if name in arabic:
                    self.assertIn(name, english, (arabic, english))


class TextLookupTests(unittest.TestCase):
    def test_catalogue_string_is_translated_for_english(self):
        self.assertEqual(
            catalog_text_for_language('جرد النماذج', 'en'), 'Model inventory')
        self.assertEqual(
            catalog_text_for_language(' جرد النماذج ', 'en'),
            'Model inventory')

    def test_arabic_document_is_unchanged(self):
        self.assertEqual(
            catalog_text_for_language('جرد النماذج', 'ar'), 'جرد النماذج')

    def test_other_text_is_unchanged(self):
        for text in ('Certified Model Inventory Register', 'SDAIA', '—', '',
                     'نص عربي كتبه المستخدم في استراتيجيته'):
            self.assertEqual(catalog_text_for_language(text, 'en'), text)

    def test_text_that_only_contains_a_catalogue_string_is_unchanged(self):
        text = 'جرد النماذج في جميع الإدارات'
        self.assertEqual(catalog_text_for_language(text, 'en'), text)


class ModelLocalizationTests(unittest.TestCase):
    def _model(self):
        spec = substance.AI_TRACE_REGISTRY['model_inventory']
        return {'blocks': {
            'traceability_matrix': {'tables': [
                {'schema': 'trace_fw_gap', 'header': ['Framework',
                                                      'Capability', 'Gap'],
                 'rows': [['SDAIA', spec['capability'],
                           spec['expected_gap']]]},
                {'schema': 'trace_fw_init',
                 'rows': [('SDAIA', spec['initiative'], spec['metric'],
                           spec['risk'])]},
            ]},
            'confidence_risk_register': {'tables': [
                {'schema': 'risk_register',
                 'rows': [['1', 'Undetected bias in production models',
                           'High', 'High', 'Mandate bias audits',
                           'رئيس حوكمة الذكاء الاصطناعي']]}]},
            'roadmap': {'tables': [{'rows': [[
                'Phase 1', 'Month 1', 'Build the model inventory',
                'AI Compliance Lead', 'Model inventory register',
                'SDAIA']]}]},
        }}

    def test_english_model_has_no_arabic_catalogue_cells(self):
        out = psr.localize_catalog_text_in_model(self._model(), 'en')
        self.assertIsNone(_ARABIC.search(repr(out)))
        trace = out['blocks']['traceability_matrix']['tables']
        self.assertEqual(trace[0]['rows'][0], [
            'SDAIA', 'Model inventory', 'No complete inventory of AI models'])
        self.assertEqual(trace[1]['rows'][0], (
            'SDAIA', 'Build the inventory register of production AI models',
            '% of registered AI models', 'Risk of untracked AI models'))
        risks = out['blocks']['confidence_risk_register']['tables'][0]
        self.assertEqual(risks['rows'][0][-1], 'Head of AI Governance')

    def test_strategy_text_and_structure_are_untouched(self):
        before = self._model()
        out = psr.localize_catalog_text_in_model(copy.deepcopy(before), 'en')
        self.assertEqual(out['blocks']['roadmap'], before['blocks']['roadmap'])
        self.assertEqual(
            out['blocks']['traceability_matrix']['tables'][0]['header'],
            ['Framework', 'Capability', 'Gap'])

    def test_arabic_model_is_returned_unchanged(self):
        before = self._model()
        out = psr.localize_catalog_text_in_model(copy.deepcopy(before), 'ar')
        self.assertEqual(out, before)

    def test_non_dict_model_is_returned_as_is(self):
        self.assertIsNone(psr.localize_catalog_text_in_model(None, 'en'))


if __name__ == '__main__':
    unittest.main()
