"""Sign-in throttling that does not depend on a client-controlled header.

The login limiter keyed on the raw X-Forwarded-For header. A client sets that
header, so changing it on every request gave unlimited password guesses.
Now:
  * failed attempts are also counted per username (address-independent);
  * the per-IP key comes from _client_ip(), which can be pinned to the entry
    written by a trusted proxy via TRUSTED_PROXY_HOPS.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_login_rate_limit_')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402

PW = 'Correct-Horse-1!'
BLOCKED = b'Too many failed sign-in attempts'
INVALID = b'Invalid username or password'


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        con = app_mod.get_db_direct()
        for name in ('alice', 'bob'):
            con.execute(
                'INSERT OR IGNORE INTO users (username, email, password_hash, role) '
                'VALUES (?, ?, ?, ?)',
                (name, f'{name}@example.test', app_mod.hash_password(PW), 'user'))
        con.commit()
        con.close()

    def setUp(self):
        app_mod.rate_limit_store.clear()
        app_mod._rate_limit_last_prune[0] = None
        os.environ.pop('TRUSTED_PROXY_HOPS', None)
        self.client = app_mod.app.test_client()
        self._n = 0

    def tearDown(self):
        app_mod.rate_limit_store.clear()
        os.environ.pop('TRUSTED_PROXY_HOPS', None)

    def _login(self, username, password, xff=None):
        if xff is None:  # a fresh spoofed address on every request
            self._n += 1
            xff = f'10.{(self._n >> 8) & 255}.{self._n & 255}.7'
        return self.client.post(
            '/login', data={'username': username, 'password': password},
            headers={'X-Forwarded-For': xff}, follow_redirects=False)


class UsernameFailureLimitTests(_Base):

    def test_rotating_the_header_no_longer_gives_unlimited_guesses(self):
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT):
            r = self._login('alice', 'wrong')
            self.assertIn(INVALID, r.data)
        for _ in range(5):
            r = self._login('alice', 'wrong')
            self.assertIn(BLOCKED, r.data)
            self.assertNotIn(INVALID, r.data)

    def test_correct_password_is_refused_while_throttled(self):
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT):
            self._login('alice', 'wrong')
        r = self._login('alice', PW)
        self.assertEqual(r.status_code, 200)
        self.assertIn(BLOCKED, r.data)
        with self.client.session_transaction() as s:
            self.assertNotIn('user_id', s)

    def test_other_accounts_are_not_affected(self):
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT + 2):
            self._login('alice', 'wrong')
        r = self._login('bob', PW)
        self.assertEqual(r.status_code, 302)

    def test_username_match_is_case_insensitive(self):
        for i in range(app_mod.LOGIN_FAILURE_LIMIT):
            self._login('ALICE' if i % 2 else 'alice', 'wrong')
        self.assertIn(BLOCKED, self._login('Alice', 'wrong').data)

    def test_successful_login_resets_the_count(self):
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT - 1):
            self._login('alice', 'wrong')
        self.assertEqual(self._login('alice', PW).status_code, 302)
        self.client = app_mod.app.test_client()
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT - 1):
            self.assertIn(INVALID, self._login('alice', 'wrong').data)
        self.assertEqual(self._login('alice', PW).status_code, 302)

    def test_unknown_usernames_are_throttled_the_same_way(self):
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT):
            self.assertIn(INVALID, self._login('nosuchuser', 'x').data)
        self.assertIn(BLOCKED, self._login('nosuchuser', 'x').data)

    def test_window_expires(self):
        for _ in range(app_mod.LOGIN_FAILURE_LIMIT):
            self._login('alice', 'wrong')
        key = app_mod._login_failure_key('alice')
        old = datetime.now() - timedelta(
            seconds=app_mod.LOGIN_FAILURE_WINDOW_SECONDS + 5)
        app_mod.rate_limit_store[key] = [old] * app_mod.LOGIN_FAILURE_LIMIT
        self.assertEqual(self._login('alice', PW).status_code, 302)

    def test_normal_login_still_works(self):
        r = self._login('alice', PW)
        self.assertEqual(r.status_code, 302)
        self.assertIn('/dashboard', r.headers.get('Location', ''))

    def test_per_ip_limit_still_applies(self):
        seen_ip_block = False
        for i in range(8):
            r = self._login(f'user{i}', 'wrong', xff='203.0.113.9')
            if b'Too many login attempts' in r.data:
                seen_ip_block = True
        self.assertTrue(seen_ip_block)


class ClientIpTests(_Base):

    def _ip(self, xff, remote='198.51.100.1'):
        headers = {'X-Forwarded-For': xff} if xff is not None else {}
        with app_mod.app.test_request_context(
                '/', headers=headers, environ_base={'REMOTE_ADDR': remote}):
            return app_mod._client_ip()

    def test_default_uses_first_entry(self):
        self.assertEqual(self._ip('1.1.1.1, 2.2.2.2, 3.3.3.3'), '1.1.1.1')
        self.assertEqual(self._ip(' 1.1.1.1 '), '1.1.1.1')

    def test_no_header_uses_remote_addr(self):
        self.assertEqual(self._ip(None), '198.51.100.1')
        self.assertEqual(self._ip(''), '198.51.100.1')
        self.assertEqual(self._ip(' , '), '198.51.100.1')

    def test_trusted_hops_pick_the_proxy_written_entry(self):
        os.environ['TRUSTED_PROXY_HOPS'] = '1'
        self.assertEqual(self._ip('6.6.6.6, 9.9.9.9, 203.0.113.5'), '203.0.113.5')
        os.environ['TRUSTED_PROXY_HOPS'] = '2'
        self.assertEqual(self._ip('6.6.6.6, 203.0.113.5, 10.0.0.2'), '203.0.113.5')

    def test_spoofed_prefix_does_not_change_the_key_with_trusted_hops(self):
        os.environ['TRUSTED_PROXY_HOPS'] = '1'
        keys = {self._ip(f'10.0.0.{i}, 203.0.113.5') for i in range(20)}
        self.assertEqual(keys, {'203.0.113.5'})

    def test_hops_larger_than_list_and_bad_values_are_safe(self):
        os.environ['TRUSTED_PROXY_HOPS'] = '5'
        self.assertEqual(self._ip('1.1.1.1, 2.2.2.2'), '1.1.1.1')
        os.environ['TRUSTED_PROXY_HOPS'] = 'abc'
        self.assertEqual(self._ip('1.1.1.1, 2.2.2.2'), '1.1.1.1')
        os.environ['TRUSTED_PROXY_HOPS'] = '-3'
        self.assertEqual(self._ip('1.1.1.1, 2.2.2.2'), '1.1.1.1')


class RateLimitStoreTests(_Base):

    def test_window_uses_total_seconds(self):
        key = 'k'
        day_old = datetime.now() - timedelta(days=1, seconds=10)
        app_mod.rate_limit_store[key] = [day_old] * 5
        self.assertTrue(
            app_mod.check_rate_limit(key, max_requests=5, window_seconds=60))

    def test_limit_and_recovery(self):
        for _ in range(3):
            self.assertTrue(app_mod.check_rate_limit('a', 3, 60))
        self.assertFalse(app_mod.check_rate_limit('a', 3, 60))
        self.assertTrue(app_mod.check_rate_limit('b', 3, 60))

    def test_store_is_pruned_when_it_grows(self):
        stale = datetime.now() - timedelta(
            seconds=app_mod._RATE_LIMIT_MAX_AGE_SECONDS + 60)
        for i in range(app_mod._RATE_LIMIT_MAX_KEYS + 50):
            app_mod.rate_limit_store[f'stale{i}'] = [stale]
        app_mod.rate_limit_store['fresh'] = [datetime.now()]
        app_mod.check_rate_limit('new', 5, 60)
        self.assertLess(len(app_mod.rate_limit_store), 10)
        self.assertIn('fresh', app_mod.rate_limit_store)
        self.assertIn('new', app_mod.rate_limit_store)

    def test_full_store_of_recent_keys_is_not_rescanned_on_every_check(self):
        # Review finding: with more than the cap of *recent* keys nothing is
        # stale, so a scan per check did O(n) work and removed nothing.
        now = datetime.now()
        for i in range(app_mod._RATE_LIMIT_MAX_KEYS + 500):
            app_mod.rate_limit_store[f'recent{i}'] = [now]
        scans = {'n': 0}

        class _CountingStore(dict):
            def keys(self):
                scans['n'] += 1
                return super().keys()
        counting = _CountingStore(app_mod.rate_limit_store)
        orig = app_mod.rate_limit_store
        app_mod.rate_limit_store = counting
        try:
            for i in range(200):
                app_mod.check_rate_limit(f'client{i}', 5, 60)
                app_mod._record_login_failure(f'user{i}')
        finally:
            app_mod.rate_limit_store = orig
        self.assertEqual(scans['n'], 1)

    def test_recent_keys_over_the_cap_are_evicted_oldest_first(self):
        now = datetime.now()
        for i in range(app_mod._RATE_LIMIT_MAX_KEYS + 500):
            app_mod.rate_limit_store[f'recent{i}'] = [now]
        app_mod.check_rate_limit('newest', 5, 60)
        self.assertLessEqual(
            len(app_mod.rate_limit_store), app_mod._RATE_LIMIT_MAX_KEYS + 1)
        self.assertNotIn('recent0', app_mod.rate_limit_store)
        self.assertIn(
            f'recent{app_mod._RATE_LIMIT_MAX_KEYS + 499}',
            app_mod.rate_limit_store)
        self.assertIn('newest', app_mod.rate_limit_store)

    def test_prune_runs_again_after_the_interval(self):
        stale = datetime.now() - timedelta(
            seconds=app_mod._RATE_LIMIT_MAX_AGE_SECONDS + 60)
        app_mod._rate_limit_last_prune[0] = datetime.now() - timedelta(
            seconds=app_mod._RATE_LIMIT_PRUNE_INTERVAL_SECONDS + 1)
        for i in range(app_mod._RATE_LIMIT_MAX_KEYS + 50):
            app_mod.rate_limit_store[f'stale{i}'] = [stale]
        app_mod.check_rate_limit('k', 5, 60)
        self.assertLess(len(app_mod.rate_limit_store), 10)

    def test_small_store_is_never_scanned(self):
        app_mod.check_rate_limit('a', 5, 60)
        self.assertIsNone(app_mod._rate_limit_last_prune[0])


if __name__ == '__main__':
    unittest.main()
