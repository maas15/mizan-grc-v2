"""Regression tests for content lost between AI output and the saved policy.

Found on staging (Access Control Policy / NCA ECC, English):
  * ``_repair_and_revalidate`` dropped every H2 that was directly followed
    by its own H3 ("## 2. Purpose and Objectives" / "### 2.1 Purpose").
  * ``ensure_markdown_formatting`` split ``**Label:** value`` metadata onto
    two paragraphs.
  * The preview's "orphaned pipe row" rule in ``cleanAILeaks`` matched across
    a newline and swallowed the paragraph before a table into its header row.
"""
import os
import re
import unittest

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

import app as mizan  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class OrphanHeadingTests(unittest.TestCase):
    def _repair(self, md):
        out, _ = mizan._repair_and_revalidate(md, 'policy', 'en')
        return out

    def test_parent_heading_followed_by_subheading_is_kept(self):
        md = ("## 2. Purpose and Objectives\n\n### 2.1 Purpose\n\nBody text.\n\n"
              "## 3. Scope\n### 3.1 Applicability\n\nMore text.\n")
        out = self._repair(md)
        for h in ('## 2. Purpose and Objectives', '### 2.1 Purpose',
                  '## 3. Scope', '### 3.1 Applicability'):
            self.assertIn(h, out)

    def test_three_level_chain_is_kept(self):
        md = "## 4. Controls\n\n### 4.1 Access\n\n#### 4.1.1 Privileged\n\nText.\n"
        out = self._repair(md)
        for h in ('## 4. Controls', '### 4.1 Access', '#### 4.1.1 Privileged'):
            self.assertIn(h, out)

    def test_same_level_empty_heading_is_still_removed(self):
        md = "## 5. Empty Section\n\n## 6. Real Section\n\nText.\n"
        out = self._repair(md)
        self.assertNotIn('## 5. Empty Section', out)
        self.assertIn('## 6. Real Section', out)

    def test_empty_subheading_before_shallower_heading_is_still_removed(self):
        md = "## 7. A\n\nText.\n\n### 7.1 Empty\n\n## 8. B\n\nText.\n"
        out = self._repair(md)
        self.assertNotIn('### 7.1 Empty', out)
        self.assertIn('## 8. B', out)


class InlineLabelTests(unittest.TestCase):
    def test_label_value_pairs_stay_on_one_line(self):
        md = "**Classification:** Internal\n**Owner:** CISO\n\n## 1. Purpose\n\nText.\n"
        out = mizan.ensure_markdown_formatting(md)
        self.assertIn('**Classification:** Internal', out)
        self.assertIn('**Owner:** CISO', out)

    def test_arabic_label_value_pair_stays_on_one_line(self):
        md = "**التصنيف:** داخلي\n\n## 1. الغرض\n\nنص.\n"
        out = mizan.ensure_markdown_formatting(md)
        self.assertIn('**التصنيف:** داخلي', out)

    def test_callout_label_without_colon_is_still_split(self):
        md = "**Strategic Mandate** The Organization confronts a transformation.\n"
        out = mizan.ensure_markdown_formatting(md)
        self.assertRegex(out, r'\*\*Strategic Mandate\*\*\n\nThe Organization')


class PreviewOrphanPipeRuleTests(unittest.TestCase):
    """The JS rule must only repair a row on ONE line."""

    def _rule(self):
        with open(os.path.join(ROOT, 'templates', 'domain.html'), encoding='utf-8') as fh:
            src = fh.read()
        i = src.index('/* Fix orphaned pipe rows missing leading pipe */')
        line = src[i:].split('\n')[1]
        m = re.search(r"t=t\.replace\(/(.+)/gm,'\| \$1 \| \$2'\);", line)
        self.assertIsNotNone(m, line)
        return m.group(1)

    def test_rule_cannot_match_across_newline(self):
        pat = self._rule()
        self.assertNotIn(r')\s*\|\s*(', pat)
        rx = re.compile(pat.replace('\\u0600-\\u06FF', '\u0600-\u06FF'), re.M)
        md = "The policy pursues the following objectives:\n| # | Objective | KPI |\n|---|---|---|\n| 1 | A | B |\n"
        self.assertEqual(rx.sub(r'| \1 | \2', md), md)
        md2 = "Intro paragraph:\n\n| # | Objective |\n|---|---|\n"
        self.assertEqual(rx.sub(r'| \1 | \2', md2), md2)

    def test_rule_still_repairs_single_line_row(self):
        rx = re.compile(self._rule().replace('\\u0600-\\u06FF', '\u0600-\u06FF'), re.M)
        self.assertEqual(rx.sub(r'| \1 | \2', "Drafting | IT Security | Draft |"),
                         "| Drafting | IT Security | Draft |")


class RiskPromptDateTests(unittest.TestCase):
    def test_prompt_carries_assessment_date_in_both_languages(self):
        for lang in ('en', 'ar'):
            p = mizan._build_risk_prompt({'language': lang, 'asset': 'A',
                                          'threat': 'T', '_today': '2026-12-17'})
            self.assertIn('2026-12-17', p)

    def test_prompt_defaults_to_today(self):
        from datetime import datetime
        p = mizan._build_risk_prompt({'language': 'en'})
        self.assertIn(datetime.now().strftime('%Y-%m'), p)


class LegendLineTests(unittest.TestCase):
    """A RACI legend uses pipes as separators and must stay one prose line."""

    LEGEND = "*R = Responsible | A = Accountable | C = Consulted | I = Informed*"

    def test_legend_is_not_split_into_a_table(self):
        md = ("| Activity | CCO |\n|---|---|\n| Reporting | R |\n\n"
              + self.LEGEND + "\n\n## 7. Compliance\n\nText.\n")
        self.assertIn(self.LEGEND, mizan.ensure_markdown_formatting(md))

    def test_arabic_legend_is_not_split(self):
        leg = "R = مسؤول | A = مساءل | C = مستشار | I = مُبلَّغ"
        self.assertIn(leg, mizan.ensure_markdown_formatting("نص.\n\n" + leg + "\n\nنص.\n"))

    def test_text_followed_by_inline_table_is_still_split(self):
        md = "Immediate Actions : | Step | Action | Owner |\n"
        out = mizan.ensure_markdown_formatting(md)
        self.assertRegex(out, r"Immediate Actions :\n\n\| ?Step")

    def test_preview_rule_skips_legend(self):
        import re as _re
        with open(os.path.join(ROOT, 'templates', 'domain.html'), encoding='utf-8') as fh:
            src = fh.read()
        i = src.index('/* Fix orphaned pipe rows missing leading pipe */')
        pat = _re.search(r"t=t\.replace\(/(.+)/gm,'\| \$1 \| \$2'\);", src[i:].split('\n')[1]).group(1)
        rx = _re.compile(pat.replace('\\u0600-\\u06FF', '\u0600-\u06FF'), _re.M)
        leg = "R = Responsible | A = Accountable | C = Consulted | I = Informed"
        self.assertEqual(rx.sub(r'| \1 | \2', leg), leg)


class ClosedBoldLineTests(unittest.TestCase):
    """'**Label: VALUE**' is already closed and must not gain a second '**'."""

    def test_closed_bold_line_is_left_alone(self):
        for line in ("**Inherent Risk Rating: HIGH**", "**Residual Risk Score: 12 — MEDIUM**"):
            out = mizan.ensure_markdown_formatting("Before.\n\n" + line + "\n\nAfter.\n")
            self.assertIn(line, out)
            self.assertNotIn(":** ", out)

    def test_unclosed_bold_label_is_still_closed(self):
        out = mizan.ensure_markdown_formatting("Before.\n\n**Owner: CISO\n\nAfter.\n")
        self.assertIn("**Owner:** CISO", out)

    def test_preview_rule_matches_server_rule(self):
        with open(os.path.join(ROOT, 'templates', 'domain.html'), encoding='utf-8') as fh:
            src = fh.read()
        i = src.index('/* Fix unclosed bold:')
        self.assertIn(r"(?!\*)(?![^\n]*\*\*[ \t]*$)/gm,'**$1:**')", src[i:i + 200])


if __name__ == '__main__':
    unittest.main()
