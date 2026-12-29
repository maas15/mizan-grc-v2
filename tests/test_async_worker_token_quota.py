"""Token quota, usage tracking and provider preference in background workers.

generate_ai_content() takes the user from the Flask session. The policy,
audit, risk and training workers run in threads with no request context, so
for those document types the quota was never checked, usage was never
recorded, and the user's provider preference was ignored. The workers now call
_generate_ai_content_for_user(), which binds the task owner for the call.

The real generate_ai_content() runs here; only the provider transport
(_generate_anthropic) is stubbed.
"""

from __future__ import annotations

import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_async_quota_')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')
os.environ.setdefault('REL2_SKIP_EXPORT_EVIDENCE', '1')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402

DOC = ('# Access Control Policy\n\n## 1. Purpose\n\nDefine access control.\n\n'
       '## 2. Scope\n\nAll systems.\n\n## 3. Policy Statements\n\n'
       '| # | Statement | Owner |\n|---|---|---|\n| 1 | Least privilege | CISO |\n')

RISK_DOC = ('## Scenario Description\n\nLoss of a critical supplier.\n\n'
            '## Risk Register\n\n| # | Risk | Likelihood | Impact | Owner |\n'
            '|---|---|---|---|---|\n'
            '| 1 | Supplier insolvency | Medium | High | Chief Risk Officer |\n\n'
            '## Treatment Plan\n\n| # | Treatment | Owner |\n|---|---|---|\n'
            '| 1 | Qualify a second supplier | Procurement Manager |\n')

WORKERS = (
    ('policy', '_run_policy_generation_task', 'policies', DOC),
    ('audit', '_run_audit_generation_task', 'audits', DOC),
    ('risk', '_run_risk_generation_task', 'risks', RISK_DOC),
    ('training', '_run_training_generation_task', 'training_materials', DOC),
)


def _db():
    return sqlite3.connect(app_mod.get_db_direct().execute(
        'PRAGMA database_list').fetchone()[2])


class AsyncWorkerQuotaTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        con = _db()
        con.execute(
            "INSERT INTO users (username, email, password_hash, role) "
            "VALUES ('quota_user', 'q@example.test', 'x', 'user')")
        con.commit()
        cls.uid = con.execute(
            "SELECT id FROM users WHERE username='quota_user'").fetchone()[0]
        con.close()

    def setUp(self):
        self.provider_calls = []
        self._orig = {
            'provider': app_mod.get_ai_provider,
            'anthropic': app_mod._generate_anthropic,
        }
        app_mod.get_ai_provider = lambda task_type='generate': 'anthropic'

    def tearDown(self):
        app_mod.get_ai_provider = self._orig['provider']
        app_mod._generate_anthropic = self._orig['anthropic']

    def _set_quota(self, usage, limit):
        con = _db()
        con.execute('UPDATE users SET token_usage=?, token_limit=? WHERE id=?',
                    (usage, limit, self.uid))
        con.commit()
        con.close()

    def _usage(self):
        con = _db()
        n = con.execute('SELECT token_usage FROM users WHERE id=?',
                        (self.uid,)).fetchone()[0]
        con.close()
        return n or 0

    def _count(self, table):
        con = _db()
        n = con.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
        con.close()
        return n

    def _stub_provider(self, text):
        def _fake(system_prompt, prompt, language='en'):
            self.provider_calls.append(language)
            return text
        app_mod._generate_anthropic = _fake

    def _run(self, fn_name, tid, lang='en'):
        app_mod.create_background_task(tid, self.uid, 'Enterprise Risk Management')
        getattr(app_mod, fn_name)(tid, self.uid, {
            '_prompt': 'Write the document. ' * 40, 'language': lang,
            'domain': 'Enterprise Risk Management', 'policy_name': 'P',
            'framework': 'ISO 31000', 'asset': 'Onboarding',
            'threat': 'Supplier failure', '_risk_level': 'HIGH', 'topic': 'T'})
        return app_mod.get_background_task(tid)

    def test_over_quota_user_is_refused_before_any_provider_call(self):
        for name, fn_name, table, doc in WORKERS:
            with self.subTest(worker=name):
                self._set_quota(usage=1000, limit=10)
                self._stub_provider(doc)
                self.provider_calls.clear()
                before = self._count(table)
                task = self._run(fn_name, f'quota-over-{name}')
                self.assertEqual(task['status'], 'error', dict(task))
                self.assertIn('quota', (task['error'] or '').lower())
                self.assertEqual(self.provider_calls, [],
                                 'provider was called for an over-quota user')
                self.assertEqual(self._count(table), before)
                self.assertEqual(self._usage(), 1000)

    def test_over_quota_message_is_arabic_for_arabic_requests(self):
        self._set_quota(usage=1000, limit=10)
        self._stub_provider(DOC)
        task = self._run('_run_policy_generation_task', 'quota-over-ar', lang='ar')
        self.assertEqual(task['status'], 'error')
        self.assertIn('حد الاستخدام', task['error'])

    def test_usage_is_recorded_for_the_task_owner(self):
        for name, fn_name, table, doc in WORKERS:
            with self.subTest(worker=name):
                self._set_quota(usage=0, limit=10_000_000)
                self._stub_provider(doc)
                self.provider_calls.clear()
                before = self._count(table)
                task = self._run(fn_name, f'quota-ok-{name}')
                self.assertEqual(task['status'], 'done', dict(task))
                self.assertEqual(len(self.provider_calls), 1)
                self.assertEqual(self._count(table), before + 1)
                self.assertGreater(self._usage(), 0,
                                   'token usage was not recorded')

    def test_user_exactly_at_limit_is_refused(self):
        self._set_quota(usage=10, limit=10)
        self._stub_provider(DOC)
        task = self._run('_run_audit_generation_task', 'quota-at-limit')
        self.assertEqual(task['status'], 'error')
        self.assertEqual(self.provider_calls, [])

    def test_helper_binds_user_and_does_not_leak_context(self):
        seen = {}

        def _fake(prompt, language='en', task_type='generate', content_type=None):
            from flask import session
            seen['user_id'] = session.get('user_id')
            seen['args'] = (language, task_type, content_type)
            return 'ok'
        orig = app_mod.generate_ai_content
        app_mod.generate_ai_content = _fake
        try:
            out = app_mod._generate_ai_content_for_user(
                self.uid, 'p', 'ar', content_type='audit')
        finally:
            app_mod.generate_ai_content = orig
        self.assertEqual(out, 'ok')
        self.assertEqual(seen['user_id'], self.uid)
        self.assertEqual(seen['args'], ('ar', 'generate', 'audit'))
        from flask import has_request_context
        self.assertFalse(has_request_context())

    def test_helper_without_user_does_not_bind_a_user(self):
        seen = {}

        def _fake(prompt, language='en', task_type='generate', content_type=None):
            from flask import session
            seen['user_id'] = session.get('user_id')
            return 'ok'
        orig = app_mod.generate_ai_content
        app_mod.generate_ai_content = _fake
        try:
            app_mod._generate_ai_content_for_user(None, 'p')
        finally:
            app_mod.generate_ai_content = orig
        self.assertIsNone(seen['user_id'])

    def test_all_document_workers_use_the_helper(self):
        src = (ROOT / 'app.py').read_text(encoding='utf-8')
        for _name, fn_name, _table, _doc in WORKERS:
            start = src.index(f'def {fn_name}(task_id, user_id, data):')
            body = src[start:start + 3000]
            self.assertTrue(
                '_generate_ai_content_for_user(' in body
                or re.search(r'_generate_document\([^)]*user_id=user_id', body),
                fn_name)
            self.assertNotIn('content = generate_ai_content(', body, fn_name)


if __name__ == '__main__':
    unittest.main()
