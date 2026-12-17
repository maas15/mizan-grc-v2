"""Admins can change a user's token limit from the dashboard."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_admin_tokens_')
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402


class AdminTokenLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_mod.app.config['WTF_CSRF_ENABLED'] = False
        with app_mod.app.app_context():
            conn = app_mod.get_db()
            conn.execute("DELETE FROM users WHERE username = 'admin_token_limit_user'")
            conn.execute(
                "INSERT INTO users (username, email, password_hash, role, is_active, "
                "token_usage, token_limit) VALUES "
                "('admin_token_limit_user', 'admin-token-limit@example.test', 'x', 'user', 1, 2097550, 2081000)")
            conn.commit()
            cls.uid = conn.execute(
                "SELECT id FROM users WHERE username = 'admin_token_limit_user'").fetchone()[0]
            cls.admin_id = conn.execute(
                "SELECT id FROM users WHERE role = 'admin' LIMIT 1").fetchone()[0]

    @classmethod
    def tearDownClass(cls):
        with app_mod.app.app_context():
            conn = app_mod.get_db()
            conn.execute("DELETE FROM users WHERE username = 'admin_token_limit_user'")
            conn.commit()

    def _client(self, role='admin'):
        c = app_mod.app.test_client()
        with c.session_transaction() as s:
            s['user_id'] = self.admin_id if role == 'admin' else self.uid
            s['username'] = 'admin' if role == 'admin' else 'admin_token_limit_user'
            s['role'] = role
        return c

    def _row(self):
        with app_mod.app.app_context():
            r = app_mod.get_db().execute(
                'SELECT token_usage, token_limit FROM users WHERE id = ?',
                (self.uid,)).fetchone()
            return r['token_usage'], r['token_limit']

    def test_1_raising_the_limit_keeps_usage_and_unblocks_the_user(self):
        with app_mod.app.app_context():
            self.assertFalse(app_mod.check_token_quota(self.uid)[0])
        r = self._client().post(f'/admin/set-token-limit/{self.uid}',
                                data={'new_limit': '10,000,000'})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self._row(), (2097550, 10000000))
        with app_mod.app.app_context():
            self.assertTrue(app_mod.check_token_quota(self.uid)[0])

    def test_2_reset_usage_zeroes_the_counter(self):
        self._client().post(f'/admin/set-token-limit/{self.uid}',
                            data={'new_limit': '5000000', 'reset_usage': '1'})
        self.assertEqual(self._row(), (0, 5000000))

    def test_3_invalid_values_change_nothing(self):
        before = self._row()
        for bad in ('', 'abc', '0', '-5', '99999999999'):
            self._client().post(f'/admin/set-token-limit/{self.uid}',
                                data={'new_limit': bad})
            self.assertEqual(self._row(), before, bad)

    def test_4_non_admin_cannot_change_a_limit(self):
        before = self._row()
        r = self._client(role='user').post(
            f'/admin/set-token-limit/{self.uid}', data={'new_limit': '900000000'})
        self.assertIn(r.status_code, (302, 401, 403))
        self.assertEqual(self._row(), before)

    def test_5_dashboard_shows_usage_and_the_form(self):
        html = self._client().get('/admin').get_data(as_text=True)
        self.assertIn(f'/admin/set-token-limit/{self.uid}', html)
        self.assertIn('0 / 5,000,000', html)


if __name__ == '__main__':
    unittest.main()
