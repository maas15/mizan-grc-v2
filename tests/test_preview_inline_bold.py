"""The preview renderer must keep bold emphasis inside a sentence inline.

Seen live on staging in an AI risk analysis: a sentence such as
"classified under the **Model Bias** category with a level of **Medium**"
was rendered as five separate paragraphs because any paragraph holding two
bold spans was treated as a run of callout labels.
"""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, 'tests', 'js', 'render_md.js')


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class PreviewInlineBoldTests(unittest.TestCase):
    def _render(self, md):
        return subprocess.run(['node', HARNESS], input=md.encode('utf-8'),
                              stdout=subprocess.PIPE, check=True).stdout.decode('utf-8')

    def test_emphasis_inside_a_sentence_stays_in_one_paragraph(self):
        html = self._render(
            "The threat is classified under the **Model Bias** category with "
            "a level of **Medium**, reflecting harm.\n")
        self.assertEqual(html.count('<p'), 1)
        self.assertNotIn('callout-label', html)
        self.assertIn('<strong>Model Bias</strong> category', html)

    def test_bold_after_a_comma_is_not_a_label(self):
        html = self._render(
            "First, **direct loss**: transactions. Second, **remediation cost**: when found.\n")
        self.assertEqual(html.count('<p'), 1)

    def test_arabic_emphasis_stays_inline(self):
        html = self._render("يُصنَّف الخطر ضمن فئة **تحيّز النموذج** بمستوى **متوسط** حاليًا.\n")
        self.assertEqual(html.count('<p'), 1)

    def test_label_led_paragraph_is_still_split(self):
        html = self._render(
            "**Strategic Mandate** The Organization confronts change. "
            "**Compliance North Star** Full alignment by 2027.\n")
        self.assertEqual(html.count('class="callout-label"'), 2)
        self.assertIn('<p>The Organization confronts change.</p>', html)


if __name__ == '__main__':
    unittest.main()
