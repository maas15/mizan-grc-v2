"""Error toasts must stay on screen and must not render the message as HTML.

A strategy generation that failed after eight minutes showed its reason for
three seconds only (seen on staging); the page then looked as if nothing had
happened.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ToastSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, 'static', 'js', 'main.js'), encoding='utf-8') as fh:
            src = fh.read()
        cls.toast = src[src.index('const Toast = {'):src.index('// Toast + theme transition')]

    def test_error_toasts_are_sticky(self):
        self.assertRegex(self.toast, r"error\(message\)\s*\{\s*this\.show\(message,\s*'error',\s*0\);")
        self.assertIn('toast-close', self.toast)

    def test_message_is_never_assigned_as_html(self):
        self.assertNotIn('innerHTML', self.toast)
        self.assertIn('body.textContent = String(', self.toast)

    def test_other_toasts_still_expire(self):
        self.assertRegex(self.toast, r"show\(message, type = 'info', duration = 3000\)")
        self.assertIn('if (duration > 0) setTimeout(dismiss, duration);', self.toast)


if __name__ == '__main__':
    unittest.main()
