"""ai_repair_strategy_section retries once when the answer has cross-domain terms.

Staging, AI domain (English): the pillars repair answer contained ' SOC ' and
' EDR'. That raised RepairError, marked ``synth_failed:pillars`` and the whole
strategy was refused after about nine minutes of generation.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_repair_retry_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402

CLEAN = ("## 2. Strategic Pillars\n\n### Pillar 1: AI Governance\n\n"
         "Institutionalise an AI Ethics Board and model-risk roles.\n\n"
         "| # | Initiative | Owner |\n|---|---|---|\n"
         "| 1 | Charter the AI Ethics Board | Chief AI Officer |\n"
         "| 2 | Adopt model cards | Model Risk Lead |\n"
         "| 3 | Bias audit cycle | AI Ethics Officer |\n")


class CrossDomainRetryTests(unittest.TestCase):
    def setUp(self):
        self._orig = app_mod.generate_ai_content
        self.ctx = app_mod.get_strategy_domain_context('Artificial Intelligence', 'en', [])
        terms = [t for t in (self.ctx.get('forbidden_terms') or []) if t.strip()]
        self.assertTrue(terms, 'AI domain must define forbidden terms')
        self.term = terms[0]
        self.dirty = (
            CLEAN + f"\nThe team will also run a {self.term.strip()} program.\n")
        self.prompts = []

    def tearDown(self):
        app_mod.generate_ai_content = self._orig

    def _run(self, replies):
        replies = list(replies)

        def _fake(prompt, language='en', task_type=None, content_type=None, *a, **k):
            self.prompts.append(prompt)
            return replies.pop(0)
        app_mod.generate_ai_content = _fake
        return app_mod.ai_repair_strategy_section(
            'pillars', {'pillars': ''}, 'en', self.ctx)

    def test_clean_answer_uses_one_call(self):
        out = self._run([CLEAN])
        self.assertIn('AI Ethics Board', out)
        self.assertEqual(len(self.prompts), 1)

    def test_contaminated_answer_is_retried_once_and_accepted_when_clean(self):
        out = self._run([self.dirty, CLEAN])
        self.assertEqual(len(self.prompts), 2)
        self.assertNotIn(self.term.strip().lower(), out.lower())
        self.assertIn('MANDATORY CORRECTION', self.prompts[1])
        self.assertIn(self.term.strip(), self.prompts[1])
        self.assertTrue(self.prompts[1].startswith(self.prompts[0]))

    def test_two_contaminated_answers_still_fail(self):
        with self.assertRaises(app_mod.RepairError) as cm:
            self._run([self.dirty, self.dirty])
        self.assertIn('forbidden cross-domain terms', str(cm.exception))
        self.assertEqual(len(self.prompts), 2)


if __name__ == '__main__':
    unittest.main()
