"""The strategy prompt must not instruct a domain to write its forbidden terms.

Staging, AI domain: the pillars repair kept returning ' SOC ' / ' EDR' and the
strategy was refused. The shared prompt told the model to "copy this exact
format" from cyber-security examples (SOC, SIEM, EDR, CISO, NCA ECC ...) that
the AI domain's isolation gate forbids. Every non-cyber domain was affected,
in English and Arabic.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_prompt_examples_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402

QUOTA = "## ⚠️ Token Quota Exceeded\n\nstop here"
CASES = (
    ('Artificial Intelligence', ['SDAIA AI Governance Framework']),
    ('Data Management', ['PDPL (Personal Data Protection Law)']),
    ('Digital Transformation', ['DGA Digital Government Standards']),
    ('Enterprise Risk Management', ['ISO 31000']),
)


class StrategyPromptExampleTests(unittest.TestCase):
    def setUp(self):
        self._orig = app_mod.generate_ai_content

    def tearDown(self):
        app_mod.generate_ai_content = self._orig

    def _prompt(self, domain, frameworks, lang):
        seen = []

        def _fake(prompt, language='en', content_type=None, *a, **k):
            seen.append(prompt)
            return QUOTA
        app_mod.generate_ai_content = _fake
        client = app_mod.app.test_client()
        with client.session_transaction() as s:
            s['user_id'] = 1
            s['username'] = 'admin'
            s['role'] = 'admin'
        client.post('/api/generate-strategy', json={
            'domain': domain, 'language': lang, 'org_name': 'Org',
            'sector': 'Government', 'frameworks': frameworks,
            'maturity': 'initial', 'doc_subtype': 'technical',
            'generation_mode': 'drafting'})
        # one request per part of the document, same rules in each
        self.assertEqual(len(seen), 4, 'the main AI calls must be reached')
        return seen[0]

    def test_forbidden_terms_remain_only_in_prohibitions(self):
        for domain, fw in CASES:
            for lang in ('en', 'ar'):
                with self.subTest(domain=domain, lang=lang):
                    prompt = self._prompt(domain, fw, lang)
                    ctx = app_mod.get_strategy_domain_context(domain, lang, fw)
                    left = [
                        (t, ln[:80]) for ln in prompt.split('\n')
                        if not app_mod._PROMPT_PROHIBITION_LINE_RE.search(ln)
                        for t in ctx['forbidden_terms'] if t.lower() in ln.lower()]
                    self.assertEqual(left, [])

    def test_prohibition_sentence_is_left_verbatim(self):
        en = self._prompt(*CASES[0], 'en')
        self.assertIn('Do NOT mention CISO, Cybersecurity Department, SOC, or '
                      'cybersecurity gaps as fixes.', en)
        ar = self._prompt('Data Management', CASES[1][1], 'ar')
        self.assertIn('لا تذكر CISO أو إدارة الأمن السيبراني أو SOC أو CSIRT.', ar)
        self.assertNotIn('إدارة إدارة البيانات', ar)

    def test_selected_framework_replaces_the_cyber_framework_example(self):
        prompt = self._prompt(*CASES[0], 'en')
        self.assertNotIn('NCA ECC', prompt)
        self.assertIn('SDAIA AI Governance Framework Domain 2', prompt)

    def test_a_framework_the_user_selected_is_kept(self):
        prompt = self._prompt('Artificial Intelligence',
                              ['SDAIA AI Governance Framework',
                               'NCA ECC (Essential Cybersecurity Controls)'], 'en')
        self.assertIn('NCA ECC', prompt)
        self.assertNotIn(' SOC ', prompt)

    def test_cyber_prompt_keeps_its_cyber_examples(self):
        prompt = self._prompt('Cyber Security',
                              ['NCA ECC (Essential Cybersecurity Controls)'], 'en')
        for term in ('Security Operations Center', 'SIEM', 'CISO', 'NCA ECC'):
            self.assertIn(term, prompt)


class NeutralizeUnitTests(unittest.TestCase):
    def test_word_boundaries_and_case(self):
        ctx = {'forbidden_terms': [' SOC ', ' EDR', 'CISO'], 'selected_frameworks': []}
        text = "Deploy SOC, EDR and a CISO office. Associate members; federal use."
        out, terms = app_mod._neutralize_cross_domain_prompt_examples(text, ctx, 'en')
        self.assertEqual(
            out, "Deploy monitoring function, monitoring tooling and a "
                 "Information Security Lead office. Associate members; federal use.")
        self.assertEqual(sorted(terms), ['CISO', 'EDR', 'SOC'])

    def test_prohibition_lines_are_not_rewritten(self):
        ctx = {'forbidden_terms': [' SOC ', 'CISO'], 'selected_frameworks': []}
        text = ("DOMAIN ISOLATION: Do NOT mention CISO or SOC here.\n"
                "| 2 | Deploy SOC | owned by the CISO |")
        out, _ = app_mod._neutralize_cross_domain_prompt_examples(text, ctx, 'en')
        first, second = out.split('\n')
        self.assertEqual(first, "DOMAIN ISOLATION: Do NOT mention CISO or SOC here.")
        self.assertEqual(second, "| 2 | Deploy monitoring function | owned by the Information Security Lead |")

    def test_no_context_is_a_no_op(self):
        self.assertEqual(
            app_mod._neutralize_cross_domain_prompt_examples('x SOC y', None), ('x SOC y', []))


if __name__ == '__main__':
    unittest.main()
