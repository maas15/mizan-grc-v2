"""Cross-domain forbidden terms are matched as whole words.

The AI-domain forbidden list contains ``' SOC '``. Both the section
isolation check and the AI-repair output check stripped the spaces and
matched "soc" as a substring, so "associated", "social" or "society" counted
as cyber contamination. On staging every section of an English AI strategy
was sent for repair and two generations in a row were refused with
``forbidden cross-domain terms in AI output: [' SOC ']``.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.mkdtemp(prefix='test_forbidden_word_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault(
    'DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as app_module  # noqa: E402

_CLEAN_VISION = (
    '## 1. Vision & Strategic Objectives\n\n'
    '**Vision:** A trusted government AI institution whose models serve '
    'society fairly, with the risks associated with automated decisions '
    'managed and their social impact measured.\n\n'
    '| # | Objective | Target Metric | Justification | Timeframe |\n'
    '|---|---|---|---|---|\n'
    '| 1 | Establish the AI Governance Office | Office staffed | '
    'Prerequisite for all associated controls | 9 months |\n'
)


def _ctx():
    return app_module.get_strategy_domain_context(
        'Artificial Intelligence', 'en', [])


class ForbiddenTermHelperTests(unittest.TestCase):
    def test_word_inside_another_word_is_not_a_hit(self):
        for text in ('risks associated with models', 'social impact',
                     'serve society', 'email campaign', 'spam filtering'):
            for term in (' SOC ', ' PAM ', 'MFA', ' EDR', ' XDR'):
                self.assertFalse(
                    app_module._forbidden_term_found(term, text),
                    (term, text))

    def test_whole_word_is_a_hit(self):
        cases = {
            ' SOC ': ('build a soc team', 'the soc.', '(soc)', 'soc/siem',
                      'soc'),
            ' SIEM': ('deploy siem', 'siem, soar'),
            'MFA': ('enforce mfa for admins',),
            'CISO': ('the ciso approves',),
            'Security Operations Center': (
                'a security operations center is built',),
            'NCA ECC': ('aligned with nca ecc controls',),
        }
        for term, texts in cases.items():
            for text in texts:
                self.assertTrue(
                    app_module._forbidden_term_found(term, text),
                    (term, text))

    def test_arabic_term_keeps_substring_match(self):
        self.assertTrue(app_module._forbidden_term_found(
            'التصيد', 'حملات التصيد الاحتيالي'))
        self.assertTrue(app_module._forbidden_term_found(
            'الأمن السيبراني', 'إدارة الأمن السيبراني'))

    def test_empty_term_is_never_a_hit(self):
        self.assertFalse(app_module._forbidden_term_found('  ', 'anything'))
        self.assertFalse(app_module._forbidden_term_found(None, 'anything'))


class SectionIsolationCheckTests(unittest.TestCase):
    def test_ordinary_english_prose_is_not_contamination(self):
        self.assertEqual(app_module.validate_domain_isolation(
            {'vision': _CLEAN_VISION}, _ctx(), keys_to_check=['vision']), [])

    def test_real_cyber_term_is_still_reported(self):
        text = _CLEAN_VISION + '\nThe SOC monitors models around the clock.\n'
        hits = app_module.validate_domain_isolation(
            {'vision': text}, _ctx(), keys_to_check=['vision'])
        self.assertEqual(len(hits), 1)
        self.assertIn('SOC', hits[0]['found_terms'])


class AiRepairOutputCheckTests(unittest.TestCase):
    def _repair(self, answers):
        calls = []

        def _fake_ai(prompt, *args, **kwargs):
            calls.append(prompt)
            return answers[min(len(calls) - 1, len(answers) - 1)]

        with mock.patch.object(app_module, 'generate_ai_content', _fake_ai):
            out = app_module.ai_repair_strategy_section(
                section_key='vision',
                sections={'vision': ''},
                lang='en',
                domain_context=_ctx(),
                org_name='My Organization',
                sector='Government',
                maturity='initial',
                generation_mode='drafting',
                validation_error='vision_rows_insufficient',
                min_rows=1,
            )
        return out, calls

    def test_clean_answer_with_associated_and_social_is_accepted(self):
        out, calls = self._repair([_CLEAN_VISION])
        self.assertIn('associated', out)
        self.assertEqual(len(calls), 1, 'no corrective retry expected')

    def test_answer_with_a_real_soc_is_still_refused(self):
        dirty = _CLEAN_VISION + '\nThe SOC team monitors all models.\n'
        with self.assertRaises(app_module.RepairError):
            self._repair([dirty, dirty])


if __name__ == '__main__':
    unittest.main()
