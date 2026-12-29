"""A quota / provider-unavailable advisory must stop strategy generation at once.

Seen on staging (2026-12-17): the account was over its token quota, so
generate_ai_content() returned the 146-character "Token Quota Exceeded"
notice. The strategy pipeline parsed it as content, ran every repair pass
(each got the same notice back and appended it to the KPI section) and
finally told the user that "Gap Implementation Guides, KPI Assessment
Guidelines" were missing — hiding the real cause.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_strategy_quota_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402

QUOTA_EN = ("## ⚠️ Token Quota Exceeded\n\nYou have used 2,097,550 of 2,081,000 "
            "tokens. Please contact your administrator to increase the limit."
            "\n\n**User ID:** 67")
UNAVAILABLE_EN = "## AI Service Currently Unavailable\n\nPlease try again later."


class StrategyAdvisoryTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._orig = app_mod.generate_ai_content
        self.client = app_mod.app.test_client()
        with self.client.session_transaction() as s:
            s['user_id'] = 1
            s['username'] = 'admin'
            s['role'] = 'admin'

    def tearDown(self):
        app_mod.generate_ai_content = self._orig

    def _post(self, reply, lang='en'):
        def _fake(prompt, language='en', content_type=None, *a, **k):
            self.calls.append(content_type)
            return reply
        app_mod.generate_ai_content = _fake
        return self.client.post('/api/generate-strategy', json={
            'domain': 'Artificial Intelligence', 'language': lang,
            'org_name': 'Org', 'sector': 'Government',
            'frameworks': ['SDAIA AI Governance Framework'],
            'doc_subtype': 'technical', 'generation_mode': 'drafting'})

    def test_quota_notice_is_reported_as_quota_and_not_repaired(self):
        r = self._post(QUOTA_EN)
        body = r.get_json()
        self.assertEqual(r.status_code, 503, body)
        self.assertFalse(body['success'])
        self.assertIn('quota', body['error'].lower())
        self.assertTrue(body.get('limit_reached'))
        self.assertNotIn('cannot be saved without', body['error'])
        self.assertEqual(len(self.calls), 5, 'the gaps and four parts; no repair call may follow the notice')

    def test_provider_unavailable_notice_is_reported_as_such(self):
        r = self._post(UNAVAILABLE_EN)
        body = r.get_json()
        self.assertEqual(r.status_code, 503, body)
        self.assertIn('unavailable', body['error'].lower())
        self.assertFalse(body.get('limit_reached'))
        self.assertEqual(len(self.calls), 5)


if __name__ == '__main__':
    unittest.main()
